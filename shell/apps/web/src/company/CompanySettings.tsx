import { CheckIcon, CopyIcon, EllipsisIcon, LaptopIcon, MonitorIcon, RefreshCwIcon } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore, type FormEvent, type MouseEvent, type ReactNode } from "react";
import type { DesktopDebugLogSnapshot } from "../../../../packages/contracts/src/index.ts";
import { canRenameWorkspace } from "../../../../packages/runtime/src/index.ts";
import {
  parseOwnerControlKeyRow,
  revokeClientControlKey,
  revokeOwnerHostDevice,
  type CloudOwnerControlKeyDescriptor,
} from "../../../../packages/session-client/src/owner-pairing.ts";
import {
  detectDesktopOnboardingBridge,
  readScopedLocalHost,
  type DesktopLocalHostStatusSnapshot,
} from "../agents/desktop-onboarding.ts";
import { Button, Input, SettingsGroup, StatusPill, Switch } from "../kit/index.ts";
import { copySanitizedDebugLog, rendererDebugLog } from "../lib/debug-log.ts";
import { renameActiveSettingsWorkspace } from "../settings/workspace-settings-model.ts";
import { copyTextToClipboard } from "../shell/clipboard.ts";
import { hostMenu } from "../shell/nav-menus.ts";
import { NavConfirmDialog } from "../shell/NavRowDialogs.tsx";
import { releaseStockSeat } from "../upstream-shims/lib/stock-ipc.ts";
import {
  observeRemoteStock,
  remoteStockEnvironments,
  requestStockDirectoryRefresh,
} from "../upstream-shims/lib/stock-remote.ts";
import { buildDebugSettingsView } from "./debug-settings-model.ts";
import {
  useCompanyShellActions,
  useOptionalOwnerHostDirectory,
  type CompanySettingsSectionId,
} from "./host-directory-context.tsx";
import { EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT } from "./host-directory-view.ts";
import { AgentConnectionDialog, verificationTitle } from "./AgentConnectionDialog.tsx";
import {
  formatShortOpaqueId,
  mapLocalOwnerActionError,
  presentHostRemovalConfirm,
  presentLocalHostingCard,
  presentOwnerHostRow,
  selectOwnedInstallationKeyId,
  type LocalOwnerActionKind,
} from "./hosts-settings-model.ts";
import { LocalStockPairing, StockPairingSettings } from "./StockPairingSettings.tsx";
import { LocalProvidersSettings } from "./LocalProvidersSettings.tsx";
import { useCompanyContextScopeKey, useCompanyWorkspace } from "./workspace.tsx";

export type CompanySettingsSection = CompanySettingsSectionId;

function Section({
  title,
  actions,
  children,
}: {
  readonly title: string;
  readonly actions?: ReactNode;
  readonly children: ReactNode;
}) {
  return (
    <section className="min-h-0 flex-1 overflow-auto p-6">
      <div className="mx-auto flex w-full max-w-3xl flex-col gap-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h1 className="text-xl font-semibold text-ink-strong">{title}</h1>
          {actions ? <div className="flex items-center gap-2">{actions}</div> : null}
        </div>
        {children}
      </div>
    </section>
  );
}

function GroupBlock({
  title,
  count,
  children,
}: {
  readonly title: string;
  readonly count?: number;
  readonly children: ReactNode;
}) {
  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center justify-between gap-2 px-1">
        <h2 className="font-semibold text-ink-strong text-sm">{title}</h2>
        {typeof count === "number" ? (
          <span className="text-ink-muted text-xs tabular-nums">{count}</span>
        ) : null}
      </div>
      {children}
    </div>
  );
}

function useAction() {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState(false);
  const run = async (action: () => Promise<unknown>) => {
    setPending(true);
    setError(false);
    try {
      await action();
    } catch {
      setError(true);
    } finally {
      setPending(false);
    }
  };
  return { pending, error, run };
}

function useFencedLocalHostStatus(refreshTick: number) {
  const { runtime } = useCompanyWorkspace();
  const scopeKey = useCompanyContextScopeKey();
  const bridge = useMemo(() => detectDesktopOnboardingBridge(), []);
  const [state, setState] = useState<{
    readonly scopeKey: string;
    readonly status: DesktopLocalHostStatusSnapshot | null;
  }>({ scopeKey, status: null });

  useEffect(() => {
    if (!bridge || !scopeKey) return;
    const context = runtime.accounts.pinContext();
    if (!context?.workspaceId) return;
    const workspaceId = context.workspaceId;
    let active = true;
    let revision = 0;
    const read = async () => {
      const current = ++revision;
      const status = await readScopedLocalHost(bridge, runtime.desktopAuth, context, () => active && current === revision);
      if (status !== undefined && active && current === revision && context.isCurrent(workspaceId)) {
        setState({ scopeKey, status });
      }
    };
    const refresh = () => {
      void read().catch(() => {
        if (active && context.isCurrent(workspaceId)) {
          setState({ scopeKey, status: null });
        }
      });
    };
    refresh();
    const stop = bridge.onLocalHostStatusChanged(refresh);
    return () => {
      active = false;
      stop();
    };
  }, [bridge, runtime, scopeKey, refreshTick]);

  return {
    bridge,
    scopeKey,
    status: state.scopeKey === scopeKey ? state.status : null,
    scopedEntry: state.scopeKey === scopeKey ? state : { scopeKey, status: null },
  };
}

function WorkspaceSettings() {
  const { runtime, state } = useCompanyWorkspace();
  const workspace = state.workspaces.find(({ workspaceId }) => workspaceId === state.activeWorkspaceId);
  const [draft, setDraft] = useState<string>();
  const action = useAction();
  if (!workspace || !state.activeAccount) return null;
  const name = draft ?? workspace.name;
  const rename = canRenameWorkspace(workspace);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    const pinned = runtime.accounts.pinContext();
    if (!rename || !pinned) return;
    void action.run(async () => {
      await renameActiveSettingsWorkspace({
        expected: {
          loginId: pinned.loginId,
          workspaceId: workspace.workspaceId,
          viewGeneration: pinned.viewGeneration,
        },
        name: name.trim(),
        pinContext: () => runtime.accounts.pinContext(),
        getActiveWorkspaceId: () => runtime.controller.getState().activeWorkspaceId,
        renameWorkspace: (id, next, options) => runtime.controller.renameWorkspace(id, next, options),
      });
      setDraft(undefined);
    });
  };
  return (
    <Section title="Workspace">
      <SettingsGroup>
        <form onSubmit={submit} className="flex flex-wrap items-end gap-3 p-4">
          <label className="flex min-w-56 flex-1 flex-col gap-1.5 font-medium text-ink-secondary text-xs">
            Name
            <Input
              required
              readOnly={!rename}
              value={name}
              onChange={(event) => setDraft(event.target.value)}
            />
          </label>
          {rename ? (
            <Button
              type="submit"
              tone="primary"
              size="sm"
              disabled={action.pending || !name.trim() || name.trim() === workspace.name}
            >
              Save
            </Button>
          ) : null}
        </form>
      </SettingsGroup>
      {action.error && (
        <p role="alert" className="text-needs-you-ink text-sm">
          Could not rename the workspace.
        </p>
      )}
    </Section>
  );
}

function AccountsSettings() {
  const { runtime, state } = useCompanyWorkspace();
  const action = useAction();
  const [confirm, setConfirm] = useState<string>();
  return (
    <Section title="Accounts">
      <SettingsGroup>
        {state.accounts.map((account) => {
          const isActive = account.loginId === state.activeAccount?.loginId;
          return (
            <div
              key={account.loginId}
              className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
            >
              <div className="flex min-w-0 items-center gap-2.5">
                <span className="truncate font-medium text-ink text-sm">
                  {account.email ?? account.label ?? account.userId}
                </span>
                {isActive ? <StatusPill tone="brand">Active</StatusPill> : null}
              </div>
              <div className="flex items-center gap-2">
                {!isActive ? (
                  <Button
                    type="button"
                    tone="secondary"
                    size="xs"
                    disabled={action.pending}
                    onClick={() => void action.run(() => runtime.accounts.switchAccount(account.loginId))}
                  >
                    Switch
                  </Button>
                ) : null}
                {runtime.signOutAccount ? (
                  confirm === account.loginId ? (
                    <>
                      <Button
                        type="button"
                        tone="danger"
                        size="xs"
                        disabled={action.pending}
                        onClick={() =>
                          void action.run(async () => {
                            await runtime.signOutAccount?.(account.loginId);
                            setConfirm(undefined);
                          })
                        }
                      >
                        Confirm sign out
                      </Button>
                      <Button
                        type="button"
                        tone="quiet"
                        size="xs"
                        disabled={action.pending}
                        onClick={() => setConfirm(undefined)}
                      >
                        Cancel
                      </Button>
                    </>
                  ) : (
                    <Button
                      type="button"
                      tone="quiet"
                      size="xs"
                      disabled={action.pending}
                      onClick={() => setConfirm(account.loginId)}
                    >
                      Sign out
                    </Button>
                  )
                ) : null}
              </div>
            </div>
          );
        })}
      </SettingsGroup>
      {action.error && (
        <p role="alert" className="text-needs-you-ink text-sm">
          Could not update the account.
        </p>
      )}
    </Section>
  );
}

function HostsAndDevicesSettings() {
  const { runtime, state } = useCompanyWorkspace();
  const shellActions = useCompanyShellActions();
  const directoryCtx = useOptionalOwnerHostDirectory();
  const [localRefreshTick, setLocalRefreshTick] = useState(0);
  const { bridge, scopeKey, status } = useFencedLocalHostStatus(localRefreshTick);

  const [uiState, setUiState] = useState<{
    readonly scopeKey: string;
    readonly errorMessage: string | null;
    readonly statusMessage: string | null;
    readonly confirmStopLocal: boolean;
    readonly confirmRemoveDeviceId: string | null;
    readonly manualPairingOpen: boolean;
  }>({
    scopeKey,
    errorMessage: null,
    statusMessage: null,
    confirmStopLocal: false,
    confirmRemoveDeviceId: null,
    manualPairingOpen: false,
  });
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [verifyingScope, setVerifyingScope] = useState<string | null>(null);

  const scopedUi =
    uiState.scopeKey === scopeKey
      ? uiState
      : {
          scopeKey,
          errorMessage: null,
          statusMessage: null,
          confirmStopLocal: false,
          confirmRemoveDeviceId: null,
          manualPairingOpen: false,
        };

  const patchUi = (
    patch: Partial<{
      readonly errorMessage: string | null;
      readonly statusMessage: string | null;
      readonly confirmStopLocal: boolean;
      readonly confirmRemoveDeviceId: string | null;
      readonly manualPairingOpen: boolean;
    }>,
  ) => {
    setUiState((prev) => {
      const base =
        prev.scopeKey === scopeKey
          ? prev
          : {
              scopeKey,
              errorMessage: null,
              statusMessage: null,
              confirmStopLocal: false,
              confirmRemoveDeviceId: null,
              manualPairingOpen: false,
            };
      return { ...base, ...patch, scopeKey };
    });
  };

  const directorySnapshot =
    directoryCtx && directoryCtx.snapshot.scopeKey === scopeKey
      ? directoryCtx.snapshot
      : EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT;

  const refreshAll = useCallback(() => {
    setLocalRefreshTick((n) => n + 1);
    if (directoryCtx) directoryCtx.refresh();
    else requestStockDirectoryRefresh();
  }, [directoryCtx]);

  const currentUserId = state.activeAccount?.userId ?? null;
  const serverAccountAutoActive = useMemo(() => {
    if (!directorySnapshot.directoryLoaded || directorySnapshot.keyStatusKind === "manual_pairing_required") {
      return false;
    }
    const localDeviceId = (status?.hosting?.deviceId ?? status?.deviceId)?.toLowerCase() ?? null;
    const localDeviceGen = status?.hosting?.deviceGeneration ?? status?.deviceGeneration;
    if (!localDeviceId || localDeviceGen == null) return false;
    const dirHost = directorySnapshot.hosts.find(
      (host) =>
        host.deviceId.toLowerCase() === localDeviceId &&
        host.deviceGeneration === localDeviceGen,
    );
    return Boolean(dirHost && dirHost.pairingMode !== null);
  }, [directorySnapshot, status]);
  const localCard = useMemo(
    () => presentLocalHostingCard(status, currentUserId, { serverAccountAutoActive }),
    [currentUserId, serverAccountAutoActive, status],
  );

  const runLocalOwnerAction = async (
    actionKind: LocalOwnerActionKind,
    key: string,
    executor: (context: {
      readonly loginId: string;
      readonly workspaceId: string;
      readonly viewGeneration: number;
    }) => Promise<{ readonly ok: boolean; readonly error?: { readonly code: string; readonly message: string } }>,
    onSuccess?: () => void,
  ) => {
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId || busyAction) return;
    const workspaceId = pinned.workspaceId;
    const context = {
      loginId: pinned.loginId,
      workspaceId,
      viewGeneration: pinned.viewGeneration,
    };
    setBusyAction(key);
    patchUi({ errorMessage: null, statusMessage: null });
    try {
      await runtime.desktopAuth?.waitForPendingSync();
      if (!pinned.isCurrent(workspaceId)) return;
      const result = await executor(context);
      if (!pinned.isCurrent(workspaceId)) return;
      if (!result.ok) {
        const mapped = mapLocalOwnerActionError(result.error, actionKind);
        if (!mapped.cancelled && mapped.message) {
          patchUi({ errorMessage: mapped.message });
        }
        setLocalRefreshTick((n) => n + 1);
        return;
      }
      onSuccess?.();
      refreshAll();
    } catch {
      if (pinned.isCurrent(workspaceId)) {
        const mapped = mapLocalOwnerActionError(null, actionKind);
        if (mapped.message) patchUi({ errorMessage: mapped.message });
      }
    } finally {
      setBusyAction(null);
    }
  };

  /** Rejects with what to tell the person; the question that asked shows it. */
  const handleRemoveHost = async (deviceId: string, isLocalMac: boolean) => {
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId || busyAction) throw new Error("Could not remove the host.");
    const workspaceId = pinned.workspaceId;
    setBusyAction(`remove:${deviceId}`);
    patchUi({ errorMessage: null, statusMessage: null });
    try {
      await runtime.desktopAuth?.waitForPendingSync();
      if (!pinned.isCurrent(workspaceId)) return;
      await revokeOwnerHostDevice({
        apiUrl: runtime.config.apiUrl,
        anonKey: runtime.config.anonKey,
        pinned,
        expectedWorkspaceId: workspaceId,
        accountCommand: (command) =>
          runtime.connection.command<Record<string, unknown>>(pinned, {
            commandId: globalThis.crypto.randomUUID(),
            workspaceId: "account",
            scope: "account",
            command,
          }),
        deviceId,
      });
      if (!pinned.isCurrent(workspaceId)) return;
      // This Mac hosts nothing now, so the registration of its open thread has nothing behind it.
      if (isLocalMac) releaseStockSeat();
      patchUi({ confirmRemoveDeviceId: null, statusMessage: "Host removed." });
      refreshAll();
    } catch {
      if (pinned.isCurrent(workspaceId)) throw new Error("Could not remove the host.");
    } finally {
      setBusyAction(null);
    }
  };

  const remotePresenceByHost = directoryCtx?.remotePresenceByHost;
  const hostRows = useMemo(
    () =>
      directorySnapshot.hosts.map((host) =>
        presentOwnerHostRow(host, {
          directoryLoaded: directorySnapshot.directoryLoaded,
          remotePresence: remotePresenceByHost?.get(host.deviceId) ?? null,
        })),
    [directorySnapshot, remotePresenceByHost],
  );

  const localHostRow = hostRows.find((row) => row.isLocalMac) ?? null;
  const remoteRows = hostRows.filter((row) => !row.isLocalMac);
  const otherRows = bridge ? remoteRows : hostRows;
  const oldInstallations = otherRows.filter((row) => row.presenceKind === "older_installation");
  const visibleRows = otherRows.filter((row) => row.presenceKind !== "older_installation");
  const verifyClient = visibleRows.some((row) => row.actionKind === "verify_client");
  useEffect(() => {
    if (!verifyClient || verifyingScope !== scopeKey) setVerifyingScope(null);
  }, [verifyClient, verifyingScope, scopeKey]);
  /** This Mac is removed only by the account that hosts on it. */
  const mayRemove = (row: (typeof hostRows)[number]) =>
    row.canRemove && (!(bridge && row.isLocalMac) || Boolean(localCard?.ownedByThisAccount));

  // The question names the agents of this workspace that lose the host, and says it is permanent.
  const removalRow = scopedUi.confirmRemoveDeviceId
    ? (hostRows.find((row) => row.deviceId === scopedUi.confirmRemoveDeviceId && mayRemove(row)) ?? null)
    : null;
  const installationAgents = (deviceId: string) => {
    const host = directorySnapshot.hosts.find((item) => item.deviceId === deviceId);
    const bindings = host?.bindings.filter((binding) => !binding.revokedAt) ?? [];
    const agentNames = bindings.flatMap((binding) => {
      const name = state.roster.find((agent) => agent.ownerUserId === currentUserId &&
        agent.principalId.toLowerCase() === binding.principalId.toLowerCase())?.name;
      return name ? [name] : [];
    });
    return { agentNames, agentCount: bindings.length };
  };
  const removalView = removalRow
    ? presentHostRemovalConfirm({
        hostLabel: removalRow.presenceKind === "older_installation"
          ? `${removalRow.label} (older installation)` : removalRow.label,
        ...installationAgents(removalRow.deviceId),
      })
    : null;

  const scopeRef = useRef(scopeKey);
  scopeRef.current = scopeKey;
  /** A host's right-click menu, when the shell has a menu to show. */
  const hostMenuFor = (row: (typeof hostRows)[number]) => {
    const showMenu = shellActions?.showMenu;
    if (!showMenu) return undefined;
    return (event: MouseEvent<HTMLElement>) => {
      event.preventDefault();
      const scope = scopeKey;
      const trigger = event.type === "click" ? event.currentTarget.getBoundingClientRect() : null;
      void showMenu(hostMenu({ canRemove: mayRemove(row) }), {
        position: trigger ? { x: trigger.left, y: trigger.bottom } : { x: event.clientX, y: event.clientY },
        source: event.button === -1 || (trigger && !event.detail) ? "keyboard" : "mouse",
      })
        .then((picked) => {
          // A menu left open across an account or workspace switch answers for nothing.
          if (scopeRef.current !== scope) return;
          if (picked === "copy-id") {
            void copyTextToClipboard(row.deviceId).then((copied) => {
              if (scopeRef.current !== scope) return;
              patchUi(copied ? { statusMessage: "Copied host ID.", errorMessage: null } : { errorMessage: "Could not copy the host ID." });
            });
          }
          if (picked === "remove") patchUi({ confirmRemoveDeviceId: row.deviceId, errorMessage: null });
        })
        .catch(() => {});
    };
  };

  const moreActions = (row: (typeof hostRows)[number]) => {
    const showMenu = hostMenuFor(row);
    return showMenu ? (
      <Button tone="quiet" iconOnly size="xs" aria-label={`Manage ${row.label}`} aria-haspopup="menu"
        disabled={busyAction !== null} onClick={showMenu}>
        <EllipsisIcon className="size-4" aria-hidden="true" />
      </Button>
    ) : mayRemove(row) ? (
      <Button tone="quiet" size="xs" disabled={busyAction !== null}
        onClick={() => patchUi({ confirmRemoveDeviceId: row.deviceId, errorMessage: null })}>Remove</Button>
    ) : null;
  };

  return (
    <Section
      title="Hosts & devices"
      actions={
        <Button type="button" tone="quiet" size="xs" onClick={refreshAll}>
          <RefreshCwIcon className="size-3.5" aria-hidden="true" />
          Refresh
        </Button>
      }
    >
      {scopedUi.errorMessage ? (
        <p role="alert" data-slot="hosts-settings-error" className="rounded-control border border-approval-border bg-needs-you-surface px-3 py-2 text-needs-you-ink text-xs">
          {scopedUi.errorMessage}
        </p>
      ) : null}

      {scopedUi.statusMessage ? (
        <p role="status" data-slot="hosts-settings-status" className="rounded-control border border-hairline bg-raised px-3 py-2 text-ink-secondary text-xs">
          {scopedUi.statusMessage}
        </p>
      ) : null}

      {bridge && localCard ? (
        <GroupBlock title="This Mac">
          <SettingsGroup
            data-slot="local-host-card"
            data-hosting-state={localCard.state}
            onContextMenu={localCard.ownedByThisAccount && localHostRow ? hostMenuFor(localHostRow) : undefined}
          >
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
              <div className="flex min-w-0 items-center gap-3">
                <LaptopIcon className="size-4 shrink-0 text-ink-muted" aria-hidden="true" />
                <div className="flex min-w-0 flex-col gap-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="truncate font-medium text-ink text-sm">{localHostRow?.label ?? "This Mac"}</span>
                    <StatusPill tone={localCard.badgeTone}>{localCard.badgeLabel}</StatusPill>
                  </div>
                  {localCard.message ? (
                    <span data-slot="local-host-message" className="text-ink-muted text-xs">
                      {localCard.message}
                    </span>
                  ) : localHostRow ? (
                    <span className="text-ink-muted text-xs">
                      {localHostRow.agentCount === 1 ? "1 agent" : `${localHostRow.agentCount} agents`}
                    </span>
                  ) : null}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {localCard.canStop && bridge.stopHostingOnThisMac ? (
                  scopedUi.confirmStopLocal ? (
                    <>
                      <Button
                        type="button"
                        tone="danger"
                        size="xs"
                        data-action="confirm-stop-hosting"
                        disabled={busyAction !== null}
                        onClick={() =>
                          void runLocalOwnerAction(
                            "stop",
                            "stop",
                            (context) => bridge.stopHostingOnThisMac!({ context }),
                            () => patchUi({ confirmStopLocal: false }),
                          )
                        }
                      >
                        Confirm stop
                      </Button>
                      <Button
                        type="button"
                        tone="quiet"
                        size="xs"
                        disabled={busyAction !== null}
                        onClick={() => patchUi({ confirmStopLocal: false })}
                      >
                        Cancel
                      </Button>
                    </>
                  ) : (
                    <Button
                      type="button"
                      tone="secondary"
                      size="xs"
                      data-action="stop-hosting"
                      disabled={busyAction !== null}
                      onClick={() => patchUi({ confirmStopLocal: true, errorMessage: null })}
                    >
                      Stop hosting
                    </Button>
                  )
                ) : null}

                {localCard.canResume && bridge.resumeHostingOnThisMac ? (
                  <Button
                    type="button"
                    tone="primary"
                    size="xs"
                    data-action="resume-hosting"
                    disabled={busyAction !== null}
                    onClick={() =>
                      void runLocalOwnerAction("resume", "resume", (context) =>
                        bridge.resumeHostingOnThisMac!({ context }),
                      )
                    }
                  >
                    {localCard.state === "stopped" ? "Try again" : "Resume hosting"}
                  </Button>
                ) : null}

                {localCard.canSetup && localCard.setupLabel ? (
                  <Button
                    type="button"
                    tone="primary"
                    size="xs"
                    data-action="setup-local-host"
                    disabled={busyAction !== null}
                    onClick={() =>
                      void runLocalOwnerAction("setup", "setup", (context) =>
                        bridge.setupLocalHost({
                          context,
                          ...(localCard.setupFreshIdentity ? { freshIdentity: true as const } : {}),
                        }),
                      )
                    }
                  >
                    {localCard.setupLabel}
                  </Button>
                ) : null}

                {localHostRow && localCard.ownedByThisAccount && moreActions(localHostRow)}
              </div>
            </div>

            {localCard.showPairingModeRow && bridge.setLocalPairingMode && localCard.pairingMode ? (
              <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                <div className="flex min-w-0 flex-col gap-0.5">
                  <span className="font-medium text-ink text-sm">Automatic connection</span>
                  <span className="text-ink-muted text-xs" data-slot="local-pairing-mode-description">
                    {!localCard.serverAccountAutoActive
                      ? "Manual verification code required while automatic connection is off on the server."
                      : localCard.pairingMode === "account_auto"
                        ? "Your other devices can open agents on this Mac."
                        : "Require a manual verification code for new clients."}
                  </span>
                </div>
                <Switch
                  aria-label="Automatic connection"
                  data-slot="local-pairing-mode-switch"
                  data-effective-pairing-mode={localCard.pairingMode}
                  checked={localCard.serverAccountAutoActive && localCard.pairingMode === "account_auto"}
                  disabled={!localCard.canTogglePairingMode || busyAction !== null}
                  onCheckedChange={(checked) => {
                    if (!localCard.canTogglePairingMode) return;
                    const nextMode = checked ? "account_auto" : "manual_sas";
                    void runLocalOwnerAction("pairing_mode", "pairing_mode", (context) =>
                      bridge.setLocalPairingMode!({ context, pairingMode: nextMode }),
                    );
                  }}
                />
              </div>
            ) : null}
          </SettingsGroup>
        </GroupBlock>
      ) : null}

      <GroupBlock title={bridge ? "Other computers" : "Your computers"} count={visibleRows.length}>
        {verifyClient && (
          <div data-slot="verify-client" className="flex flex-wrap items-center gap-3 px-1 pb-2">
            <p className="min-w-0 flex-1 basis-48 text-sm text-ink-secondary">Confirm your account once to open these agents.</p>
            <Button size="sm" tone="primary" onClick={() => setVerifyingScope(scopeKey)}>
              {verificationTitle(Boolean(runtime.desktopAuth))}
            </Button>
          </div>
        )}
        {verifyClient && verifyingScope === scopeKey && (
          <AgentConnectionDialog key={scopeKey} onClose={() => setVerifyingScope(null)}
            onRefresh={refreshAll} refreshing={Boolean(directoryCtx?.pending)} />
        )}
        {visibleRows.length > 0 ? (
          <SettingsGroup data-slot="owner-hosts-list">
            {visibleRows.map((row) => (
              <div
                key={row.deviceId}
                data-slot="owner-host-row"
                data-device-id={row.deviceId}
                data-presence={row.presenceKind}
                className="flex flex-col gap-2 px-4 py-3"
                onContextMenu={hostMenuFor(row)}
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-3">
                    {row.isLocalMac ? (
                      <LaptopIcon className="size-4 shrink-0 text-ink-muted" aria-hidden="true" />
                    ) : (
                      <MonitorIcon className="size-4 shrink-0 text-ink-muted" aria-hidden="true" />
                    )}
                    <div className="flex min-w-0 flex-col gap-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate font-medium text-ink text-sm">{row.label}</span>
                        <StatusPill tone={row.badgeTone}>{row.badgeLabel}</StatusPill>
                      </div>
                      <span className="text-ink-muted text-xs">
                        {row.agentCount === 1 ? "1 agent" : `${row.agentCount} agents`}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {row.actionKind === "pair" || row.actionKind === "pair_manual_warning" ? (
                      <Button
                        type="button"
                        tone={row.actionKind === "pair" ? "primary" : "secondary"}
                        size="xs"
                        onClick={() => patchUi({ manualPairingOpen: true })}
                      >
                        {row.actionKind === "pair" ? "Pair" : "Pair manually"}
                      </Button>
                    ) : null}

                    {row.actionKind === "control_keys" && shellActions?.openSettingsSection ? (
                      <Button
                        type="button"
                        tone="secondary"
                        size="xs"
                        onClick={() => shellActions.openSettingsSection?.("control-keys")}
                      >
                        Control keys
                      </Button>
                    ) : null}

                    {moreActions(row)}
                  </div>
                </div>
                {row.note ? (
                  <p className="pl-7 text-ink-secondary text-xs">{row.note}</p>
                ) : null}
              </div>
            ))}
          </SettingsGroup>
        ) : (
          <SettingsGroup>
            <div className="px-4 py-4 text-ink-muted text-sm">
              {directorySnapshot.directoryLoaded
                ? "No other computers connected."
                : "Checking connected computers."}
            </div>
          </SettingsGroup>
        )}
        {oldInstallations.length > 0 && (
          <details className="text-sm text-ink-muted">
            <summary className="cursor-pointer p-1">Older installations ({oldInstallations.length})</summary>
            <SettingsGroup>
              {oldInstallations.map((row) => {
                const { agentNames } = installationAgents(row.deviceId);
                const seen = directorySnapshot.hosts.find((host) => host.deviceId === row.deviceId)?.lastSeenAt;
                const lastSeen = seen && Number.isFinite(Date.parse(seen))
                  ? new Date(seen).toLocaleDateString(undefined, { dateStyle: "medium" }) : null;
                return (
                  <div key={row.deviceId} onContextMenu={hostMenuFor(row)} className="flex items-center gap-3 px-4 py-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-baseline gap-x-2">
                        <span className="truncate font-medium text-ink">{row.label}</span>
                        {lastSeen && <span className="text-xs">Last seen {lastSeen}</span>}
                      </div>
                      <div className="break-words text-xs">
                        {row.agentCount === 0 ? "No agents here" : agentNames.length === row.agentCount
                          ? agentNames.join(", ") : row.agentCount === 1 ? "1 agent" : `${row.agentCount} agents`}
                      </div>
                    </div>
                    {moreActions(row)}
                  </div>
                );
              })}
            </SettingsGroup>
          </details>
        )}
      </GroupBlock>

      <div className="flex flex-col gap-1.5 border-t border-hairline/70 pt-3">
        {localCard?.canShowLocalManualPair && bridge?.pairStockClient ? (
          <LocalStockPairing
            pair={bridge.pairStockClient}
            identitySasFingerprint={localCard.ownedByThisAccount ? status?.identitySasFingerprint : null}
          />
        ) : null}
        <StockPairingSettings
          desktop={Boolean(bridge)}
          open={scopedUi.manualPairingOpen}
          onOpenChange={(next) => patchUi({ manualPairingOpen: next })}
          onPaired={refreshAll}
        />
      </div>

      <NavConfirmDialog
        request={
          removalRow && removalView
            ? {
                key: `host:${removalRow.deviceId}`,
                title: removalView.title,
                detail: removalView.detail,
                action: removalView.confirmLabel,
                onConfirm: () => handleRemoveHost(removalRow.deviceId, removalRow.isLocalMac),
              }
            : null
        }
        onClose={() => patchUi({ confirmRemoveDeviceId: null })}
      />
    </Section>
  );
}

export interface ControlKeysSettingsViewProps {
  readonly status: DesktopLocalHostStatusSnapshot | null;
  readonly currentUserId: string | null;
  readonly pendingRevocationsCount: number;
  readonly canRetryPendingRevocations: boolean;
  readonly canRevokeKeys: boolean;
  readonly loaded: boolean;
  readonly keys: readonly CloudOwnerControlKeyDescriptor[];
  readonly error: string | null;
  readonly confirmKeyId: string | null;
  readonly busyKeyId: string | null;
  readonly onRefresh: () => void;
  readonly onRetryPendingRevocations?: () => void;
  readonly onSelectConfirm: (keyId: string | null) => void;
  readonly onConfirmRevoke: (keyId: string) => void;
}

export function ControlKeysSettingsView({
  status,
  currentUserId,
  pendingRevocationsCount,
  canRetryPendingRevocations,
  canRevokeKeys,
  loaded,
  keys,
  error,
  confirmKeyId,
  busyKeyId,
  onRefresh,
  onRetryPendingRevocations,
  onSelectConfirm,
  onConfirmRevoke,
}: ControlKeysSettingsViewProps) {
  const ownedInstallationKeyId = selectOwnedInstallationKeyId(status, currentUserId);

  return (
    <Section
      title="Control keys"
      actions={
        <Button type="button" tone="quiet" size="xs" onClick={onRefresh}>
          <RefreshCwIcon className="size-3.5" aria-hidden="true" />
          Refresh
        </Button>
      }
    >
      {ownedInstallationKeyId ? (
        <GroupBlock title="This installation">
          <SettingsGroup>
            <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
              <span className="font-medium text-ink text-sm">Installation key</span>
              <code className="break-all font-mono text-ink-muted text-xs">
                {ownedInstallationKeyId}
              </code>
            </div>
          </SettingsGroup>
        </GroupBlock>
      ) : null}

      {pendingRevocationsCount > 0 && canRetryPendingRevocations && onRetryPendingRevocations ? (
        <SettingsGroup>
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
            <span className="text-needs-you-ink text-xs">
              {pendingRevocationsCount} pending key revocation{pendingRevocationsCount === 1 ? "" : "s"}
            </span>
            <Button
              type="button"
              tone="secondary"
              size="xs"
              disabled={busyKeyId !== null}
              onClick={onRetryPendingRevocations}
            >
              Retry
            </Button>
          </div>
        </SettingsGroup>
      ) : null}

      {error ? (
        <p role="alert" className="text-needs-you-ink text-xs">
          {error}
        </p>
      ) : null}

      <GroupBlock title="Active client keys" count={keys.length}>
        <SettingsGroup>
          {keys.length > 0 ? (
            keys.map((key) => (
              <div
                key={key.keyId}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
              >
                <div className="flex min-w-0 flex-col gap-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-ink text-sm">{key.label}</span>
                    {key.accountTrustedAt ? (
                      <StatusPill tone="working">Automatic</StatusPill>
                    ) : (
                      <StatusPill tone="idle">Manual</StatusPill>
                    )}
                  </div>
                  <span className="font-mono text-ink-muted text-xs">
                    {formatShortOpaqueId(key.keyId)} · {key.clientKind}
                  </span>
                </div>

                {canRevokeKeys ? (
                  <div className="flex items-center gap-2">
                    {confirmKeyId === key.keyId ? (
                      <>
                        <Button
                          type="button"
                          tone="danger"
                          size="xs"
                          disabled={busyKeyId !== null}
                          onClick={() => onConfirmRevoke(key.keyId)}
                        >
                          Confirm revoke
                        </Button>
                        <Button
                          type="button"
                          tone="quiet"
                          size="xs"
                          disabled={busyKeyId !== null}
                          onClick={() => onSelectConfirm(null)}
                        >
                          Cancel
                        </Button>
                      </>
                    ) : (
                      <Button
                        type="button"
                        tone="quiet"
                        size="xs"
                        disabled={busyKeyId !== null}
                        onClick={() => onSelectConfirm(key.keyId)}
                      >
                        Revoke
                      </Button>
                    )}
                  </div>
                ) : null}
              </div>
            ))
          ) : (
            <div className="px-4 py-4 text-ink-muted text-sm">
              {loaded ? "No active control keys." : "Loading control keys."}
            </div>
          )}
        </SettingsGroup>
      </GroupBlock>
    </Section>
  );
}

function ControlKeysSettings() {
  const { runtime, state } = useCompanyWorkspace();
  const [refreshTick, setRefreshTick] = useState(0);
  const { scopeKey, status } = useFencedLocalHostStatus(refreshTick);
  const [keysState, setKeysState] = useState<{
    readonly scopeKey: string;
    readonly loaded: boolean;
    readonly keys: readonly CloudOwnerControlKeyDescriptor[];
    readonly error: string | null;
    readonly confirmKeyId: string | null;
  }>({ scopeKey, loaded: false, keys: [], error: null, confirmKeyId: null });
  const [busyKeyId, setBusyKeyId] = useState<string | null>(null);

  const scoped =
    keysState.scopeKey === scopeKey
      ? keysState
      : { scopeKey, loaded: false, keys: [], error: null, confirmKeyId: null };

  useEffect(() => {
    if (!scopeKey) return;
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId) return;
    const workspaceId = pinned.workspaceId;
    const stop = new AbortController();
    const load = async () => {
      await runtime.desktopAuth?.waitForPendingSync();
      if (stop.signal.aborted || !pinned.isCurrent(workspaceId)) return;
      const result =
        refreshTick === 0 && typeof runtime.connection.readCached === "function"
          ? await runtime.connection.readCached<Record<string, unknown>>(
              pinned,
              { resource: "my_owner_control_keys" },
              10_000,
              stop.signal,
            )
          : await runtime.connection.read<Record<string, unknown>>(
              pinned,
              { resource: "my_owner_control_keys" },
              stop.signal,
            );
      if (stop.signal.aborted || !pinned.isCurrent(workspaceId)) return;
      const rows = result.keys ?? result.control_keys;
      const parsed = Array.isArray(rows)
        ? (await Promise.all(rows.map((row) => parseOwnerControlKeyRow(row)))).filter(
            (row): row is CloudOwnerControlKeyDescriptor =>
              row !== null && row.userId === pinned.userId.toLowerCase(),
          )
        : [];
      if (stop.signal.aborted || !pinned.isCurrent(workspaceId)) return;
      setKeysState({
        scopeKey,
        loaded: true,
        keys: parsed.filter((row) => row.revokedAt === null),
        error: null,
        confirmKeyId: null,
      });
    };
    void load().catch(() => {
      if (!stop.signal.aborted && pinned.isCurrent(workspaceId)) {
        setKeysState({ scopeKey, loaded: true, keys: [], error: "Could not load control keys.", confirmKeyId: null });
      }
    });
    return () => stop.abort();
  }, [runtime, scopeKey, refreshTick]);

  const userId = state.activeAccount?.userId ?? null;
  const pendingRevocations = userId ? (runtime.listPendingControlKeyRevocations?.(userId) ?? []) : [];

  const handleRevoke = async (keyId: string) => {
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId || !runtime.controlKeyStore || busyKeyId) return;
    const workspaceId = pinned.workspaceId;
    setBusyKeyId(keyId);
    try {
      await runtime.desktopAuth?.waitForPendingSync();
      if (!pinned.isCurrent(workspaceId)) return;
      await revokeClientControlKey({
        apiUrl: runtime.config.apiUrl,
        anonKey: runtime.config.anonKey,
        pinned,
        expectedWorkspaceId: workspaceId,
        controlKeyStore: runtime.controlKeyStore,
        accountCommand: (command) =>
          runtime.connection.command<Record<string, unknown>>(pinned, {
            commandId: globalThis.crypto.randomUUID(),
            workspaceId: "account",
            scope: "account",
            command,
          }),
        keyId,
      });
      if (!pinned.isCurrent(workspaceId)) return;
      setRefreshTick((n) => n + 1);
      requestStockDirectoryRefresh();
    } catch {
      if (pinned.isCurrent(workspaceId)) {
        setKeysState((prev) => ({
          ...(prev.scopeKey === scopeKey ? prev : { scopeKey, loaded: true, keys: [], confirmKeyId: null }),
          error: "Could not revoke the control key.",
        }));
      }
    } finally {
      setBusyKeyId(null);
    }
  };

  return (
    <ControlKeysSettingsView
      status={status}
      currentUserId={userId}
      pendingRevocationsCount={pendingRevocations.length}
      canRetryPendingRevocations={Boolean(runtime.retryPendingControlKeyRevocations)}
      canRevokeKeys={Boolean(runtime.controlKeyStore)}
      loaded={scoped.loaded}
      keys={scoped.keys}
      error={scoped.error}
      confirmKeyId={scoped.confirmKeyId}
      busyKeyId={busyKeyId}
      onRefresh={() => setRefreshTick((n) => n + 1)}
      onRetryPendingRevocations={() => {
        const pinned = runtime.accounts.pinContext();
        if (!pinned) return;
        void runtime.retryPendingControlKeyRevocations?.(pinned).finally(() =>
          setRefreshTick((n) => n + 1),
        );
      }}
      onSelectConfirm={(keyId) =>
        setKeysState((prev) => ({
          ...(prev.scopeKey === scopeKey ? prev : scoped),
          confirmKeyId: keyId,
        }))
      }
      onConfirmRevoke={(keyId) => void handleRevoke(keyId)}
    />
  );
}

function DebugSettings() {
  const { state } = useCompanyWorkspace();
  const directoryCtx = useOptionalOwnerHostDirectory();
  const remote = useSyncExternalStore(observeRemoteStock, remoteStockEnvironments);
  const [refreshTick, setRefreshTick] = useState(0);
  const { bridge, scopeKey, scopedEntry } = useFencedLocalHostStatus(refreshTick);
  const [desktopLogState, setDesktopLogState] = useState<{
    readonly scopeKey: string;
    readonly snapshot: DesktopDebugLogSnapshot | null;
  }>({ scopeKey, snapshot: null });
  const [copied, setCopied] = useState(false);
  const [copying, setCopying] = useState(false);

  useEffect(() => {
    if (!bridge?.getDebugLog || !scopeKey) return;
    let active = true;
    void bridge
      .getDebugLog()
      .then((res) => {
        if (active) {
          setDesktopLogState({ scopeKey, snapshot: res.ok ? res.data : null });
        }
      })
      .catch(() => {
        if (active) setDesktopLogState({ scopeKey, snapshot: null });
      });
    return () => {
      active = false;
    };
  }, [bridge, scopeKey, refreshTick]);

  const rendererEntries = useMemo(() => rendererDebugLog.snapshot(), [refreshTick, scopeKey]);
  const directorySnapshot =
    directoryCtx && directoryCtx.snapshot.scopeKey === scopeKey
      ? directoryCtx.snapshot
      : EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT;

  const currentUserId = state.activeAccount?.userId ?? null;
  const view = useMemo(
    () =>
      buildDebugSettingsView({
        scopeKey,
        currentUserId,
        isDesktop: Boolean(bridge),
        desktopLogSnapshot: desktopLogState.scopeKey === scopeKey ? desktopLogState.snapshot : null,
        localHostStatus: scopedEntry,
        hostDirectory: directorySnapshot,
        remoteEnvironments: remote,
        rendererEntries,
      }),
    [bridge, currentUserId, desktopLogState, directorySnapshot, remote, rendererEntries, scopeKey, scopedEntry],
  );

  const handleRefresh = () => {
    setRefreshTick((n) => n + 1);
    if (directoryCtx) directoryCtx.refresh();
    else requestStockDirectoryRefresh();
  };

  const handleCopyDiagnostics = async () => {
    if (copying) return;
    setCopying(true);
    try {
      const result = await copySanitizedDebugLog({
        appVersion: view.appVersion,
        desktopBridge: bridge,
      });
      if (result.copied) {
        setCopied(true);
        setTimeout(() => setCopied(false), 2_000);
      }
    } finally {
      setCopying(false);
    }
  };

  return (
    <Section
      title="Debug"
      actions={
        <>
          <Button type="button" tone="quiet" size="xs" onClick={handleRefresh}>
            <RefreshCwIcon className="size-3.5" aria-hidden="true" />
            Refresh
          </Button>
          <Button
            type="button"
            tone="secondary"
            size="xs"
            data-action="copy-diagnostics"
            disabled={copying}
            onClick={() => void handleCopyDiagnostics()}
          >
            {copied ? (
              <>
                <CheckIcon className="size-3.5" aria-hidden="true" />
                Copied
              </>
            ) : (
              <>
                <CopyIcon className="size-3.5" aria-hidden="true" />
                Copy diagnostics
              </>
            )}
          </Button>
        </>
      }
    >
      <GroupBlock title="Connection">
        <SettingsGroup data-slot="debug-connection-summary">
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm">
            <span className="text-ink-muted">Runtime</span>
            <span className="font-mono text-ink text-xs">
              {view.runtime} · {view.appVersion}
              {view.platform ? ` (${view.platform}${view.arch ? ` ${view.arch}` : ""})` : ""}
            </span>
          </div>
          <div className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm">
            <span className="text-ink-muted">Account key</span>
            <span className="font-mono text-ink text-xs">{view.keyStatusLabel}</span>
          </div>
          {view.localHost ? (
            <>
              <div className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm">
                <span className="text-ink-muted">Local host</span>
                <span data-slot="debug-local-host-state" className="font-mono text-ink text-xs">
                  {view.localHost.state} · {view.localHost.hostProfile}
                  {view.localHost.shortDeviceId ? ` · ${view.localHost.shortDeviceId}` : ""}
                  {view.localHost.deviceGeneration !== null ? ` · gen ${view.localHost.deviceGeneration}` : ""}
                </span>
              </div>
              {view.localHost.ownedByThisAccount ? (
                <>
                  <div className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm">
                    <span className="text-ink-muted">Connection mode</span>
                    <span className="font-mono text-ink text-xs">
                      {view.localHost.pairingMode ?? "unset"}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-3 px-4 py-2.5 text-sm">
                    <span className="shrink-0 text-ink-muted">Subsystems</span>
                    <span className="flex flex-wrap justify-end gap-x-2.5 gap-y-0.5 font-mono text-ink text-xs">
                      <span className="whitespace-nowrap">engine:{view.localHost.engineReady ? "ready" : "down"}</span>
                      <span className="whitespace-nowrap">broker:{view.localHost.brokerReady ? "ready" : "down"}</span>
                      <span className="whitespace-nowrap">relay:{view.localHost.relayReady ? "ready" : "down"}</span>
                    </span>
                  </div>
                </>
              ) : null}
            </>
          ) : null}
        </SettingsGroup>
      </GroupBlock>

      <GroupBlock title="Host telemetry" count={view.hosts.length}>
        <SettingsGroup data-slot="debug-hosts-table">
          {view.hosts.length > 0 ? (
            view.hosts.map((host) => (
              <div
                key={host.deviceId}
                data-slot="debug-host-row"
                className="flex flex-col gap-1 px-4 py-2.5"
              >
                <div className="flex items-baseline justify-between gap-2">
                  <span className="truncate font-medium text-ink text-sm">{host.label}</span>
                  <span className="shrink-0 font-mono text-ink-muted text-xs">
                    {host.shortDeviceId} · gen {host.deviceGeneration}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-ink-muted text-[11px]">
                  <span>{host.presenceKind}</span>
                  <span>·</span>
                  <span>{host.pairingMode}</span>
                  <span>·</span>
                  <span>trust:{host.trustSource}</span>
                  {!host.isLocalMac ? (
                    <>
                      <span>·</span>
                      <span>relay:{host.relayPresence}</span>
                    </>
                  ) : null}
                  <span>·</span>
                  <span>{host.boundAgentCount === 1 ? "1 agent" : `${host.boundAgentCount} agents`}</span>
                </div>
              </div>
            ))
          ) : (
            <div className="px-4 py-3 text-ink-muted text-sm">
              {view.directoryLoaded ? "No hosts in directory." : "Waiting for host directory."}
            </div>
          )}
        </SettingsGroup>
      </GroupBlock>

      <GroupBlock title="Recent events" count={view.entries.length}>
        <SettingsGroup data-slot="debug-events-list">
          {view.entries.length > 0 ? (
            view.entries.map((entry, idx) => (
              <div
                key={`${entry.timestamp}:${entry.source}:${entry.action}:${idx}`}
                data-slot="debug-event-row"
                className="flex flex-col gap-0.5 px-4 py-2.5"
              >
                <div className="flex items-baseline justify-between gap-3 font-mono text-[11px]">
                  <span className="min-w-0 truncate text-ink">
                    [{entry.source}/{entry.category}] {entry.action}
                    {entry.code ? ` (${entry.code})` : ""}
                    {entry.status !== undefined ? ` ${entry.status}` : ""}
                  </span>
                  <span className="shrink-0 text-ink-muted tabular-nums">
                    {entry.timestamp.replace("T", " ").replace(".000Z", "Z")}
                  </span>
                </div>
                <span className="text-ink-secondary text-xs">{entry.summary}</span>
              </div>
            ))
          ) : (
            <div className="px-4 py-3 text-ink-muted text-sm">No recent diagnostic events.</div>
          )}
        </SettingsGroup>
      </GroupBlock>
    </Section>
  );
}

export function CompanySettingsPage({ section }: { readonly section: CompanySettingsSection }) {
  switch (section) {
    case "workspace":
      return <WorkspaceSettings />;
    case "accounts":
      return <AccountsSettings />;
    case "hosts":
      return <HostsAndDevicesSettings />;
    case "local-providers":
      return <LocalProvidersSettings />;
    case "control-keys":
      return <ControlKeysSettings />;
    case "debug":
      return <DebugSettings />;
  }
}
