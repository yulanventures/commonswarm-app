import { ChevronDownIcon, ChevronRightIcon, FolderOpenIcon } from "lucide-react";
import { type ComponentType, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WebShellRuntime } from "../bootstrap.ts";
import { useLocalProviderSetup } from "../company/useLocalProviderSetup.ts";
import {
  Button,
  Dialog,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  Input,
} from "../kit/index.ts";
import {
  selectDefaultInstalledProvider,
  type DesktopLocalHostStatusSnapshot,
  type DesktopOnboardingBridgeLike,
  type DetectedLocalProviderInfo,
  type LaunchNativeAgentResult,
} from "./desktop-onboarding.ts";
import {
  isPrimaryNewAgentProvider,
  NATIVE_ENGINE_PROVIDERS,
  newAgentAdditionalProviderRows,
  newAgentProviderRows,
  newAgentProviderView,
  readyProviderIds,
  selectNewAgentProvider,
  type NewAgentProviderRow,
} from "./new-agent-providers.ts";

export interface NewNativeAgentDialogProps {
  readonly providerIcon?: ComponentType<{ kind: string; label: string; className?: string }>;
  readonly open: boolean;
  readonly onClose: () => void;
  readonly bridge: DesktopOnboardingBridgeLike;
  readonly hostStatus: DesktopLocalHostStatusSnapshot | null;
  readonly runtime: Pick<WebShellRuntime, "accounts" | "desktopAuth">;
  readonly contextScopeKey: string;
  readonly workspaceId: string | null;
  readonly workspaceName: string | null;
  readonly onLaunched: (result: LaunchNativeAgentResult) => Promise<void> | void;
}

type EffortChoice = "low" | "medium" | "high" | "xhigh";

const EFFORT_OPTIONS: readonly { readonly id: EffortChoice; readonly label: string }[] = [
  { id: "low", label: "Low" },
  { id: "medium", label: "Medium" },
  { id: "high", label: "High" },
  { id: "xhigh", label: "Extra" },
];

function folderBasename(path: string): string {
  const trimmed = path.replace(/\/+$/, "");
  const idx = trimmed.lastIndexOf("/");
  return idx >= 0 ? trimmed.slice(idx + 1) || trimmed : trimmed;
}

function ProviderSetup({
  row, setup, disabled, onAction, error,
}: {
  row: NewAgentProviderRow;
  setup: ReturnType<typeof useLocalProviderSetup>;
  disabled: boolean;
  onAction: (instanceId: string | null) => void;
  error: string | null;
}) {
  const { summary, instanceId, action, status } = row;
  const run = () => {
    if (!summary) return;
    onAction(action === "Check" ? null : instanceId);
    switch (action) {
      case "Install": return setup.startInstall(summary);
      case "Turn on": return setup.enableProvider(instanceId);
      case "Sign in": return setup.startAuth(summary);
      case "Check": return void setup.loadProviders(true, instanceId);
      case "Cancel": return row.state === "installing" ? setup.cancelInstall(summary) : setup.cancelAuth(summary);
    }
  };
  const auth = row.state === "signing-in" ? row : null;
  const failure = error ?? ("failure" in row ? row.failure : null);
  const url = auth?.url;

  return (
    <>
      <div className="ml-auto flex flex-wrap items-center justify-end gap-1 text-xs text-ink-muted">
        {status && <span>{status}</span>}
        {url && summary && (
          <Button type="button" size="xs" disabled={disabled} onClick={() => {
            onAction(instanceId);
            setup.openSignInUrl(summary, url);
          }}>Open browser</Button>
        )}
        {action && (
          <Button type="button" size="xs" tone={action === "Cancel" ? "quiet" : "secondary"}
            disabled={disabled || ("canCancel" in row && !row.canCancel)} onClick={run}>
            {action}
          </Button>
        )}
      </div>
      {auth?.pasteOnly && <p className="w-full text-xs text-ink-secondary">This sign-in can’t be finished in the app yet.</p>}
      {auth?.deviceCode && <code className="w-full font-mono text-sm">{auth.deviceCode}</code>}
      {auth?.fields && summary && (
        <form className="flex w-full flex-wrap items-end gap-2 pb-1" onSubmit={(event) => {
          event.preventDefault();
          onAction(instanceId);
          setup.submitCredentials(summary);
        }}>
          {auth.fields.map((field) => (
            <label className="flex min-w-0 flex-1 flex-col gap-1 text-xs text-ink-secondary" key={field.name}>
              {field.label}
              <Input required type={field.secret ? "password" : "text"} disabled={disabled}
                autoComplete="off" value={setup.fieldDrafts[instanceId]?.[field.name] ?? ""}
                onChange={(event) => setup.setFieldDraft(instanceId, field.name, event.currentTarget.value)} />
            </label>
          ))}
          <Button type="submit" size="sm" disabled={disabled}>Save</Button>
        </form>
      )}
      {failure && <p className="w-full text-xs text-danger-ink">{failure}</p>}
    </>
  );
}

// A new opening or workspace gets a fresh hook, subscriptions, drafts and operation ID.
export function NewNativeAgentDialog(props: NewNativeAgentDialogProps) {
  return props.open ? <OpenNewAgentDialog key={props.contextScopeKey} {...props} /> : null;
}

function OpenNewAgentDialog({
  onClose, bridge, hostStatus, runtime, contextScopeKey, workspaceId, onLaunched, providerIcon: ProviderIcon,
}: NewNativeAgentDialogProps) {
  const formId = useId();
  const nameInputId = useId();
  const [name, setName] = useState("");
  const [effort, setEffort] = useState<EffortChoice>("medium");
  const [moreProviders, setMoreProviders] = useState(false);
  const [more, setMore] = useState(false);
  const [pickedFolder, setPickedFolder] = useState<string | null>(null);
  const [pickingFolder, setPickingFolder] = useState(false);
  const [folderError, setFolderError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const operationIdRef = useRef<string | null>(null);
  const openingRef = useRef(0);
  useLayoutEffect(() => () => { openingRef.current += 1; }, []);

  const setup = useLocalProviderSetup(bridge, runtime, contextScopeKey, { refreshOnMount: true });
  const view = newAgentProviderView(Boolean(bridge.listLocalProviders), setup);
  const [actionId, setActionId] = useState<string | null>(null);
  const [detected, setDetected] = useState<readonly DetectedLocalProviderInfo[] | null>(null);
  const [provider, setProvider] = useState<string | null>(null);
  const rows = useMemo(() => newAgentProviderRows(
    view === "checking" ? null : setup.providers, setup.authById, setup.installById,
  ), [view, setup.providers, setup.authById, setup.installById]);
  const moreRows = useMemo(() => newAgentAdditionalProviderRows(
    view === "checking" ? null : setup.providers, setup.authById, setup.installById,
  ), [view, setup.providers, setup.authById, setup.installById]);

  const readyRef = useRef<ReadonlySet<string>>(new Set());
  useEffect(() => {
    if (view === "fallback") return;
    const wasReady = readyRef.current;
    readyRef.current = readyProviderIds(rows);
    setProvider((current) => selectNewAgentProvider(rows, current, wasReady, actionId));
  }, [view, rows, actionId]);

  useEffect(() => {
    if (view !== "fallback") return;
    const token = openingRef.current;
    const pinned = runtime.accounts.pinContext();
    void bridge.detectLocalProviders().then((res) => {
      if (openingRef.current !== token || !pinned?.isCurrent()) return;
      const native = res.ok ? res.data.providers.filter((item) => NATIVE_ENGINE_PROVIDERS.has(item.engineProvider)) : [];
      const installed = native.filter((item) => item.installed);
      setDetected(installed.length ? installed : native);
      setProvider(selectDefaultInstalledProvider(native) ?? native[0]?.engineProvider ?? "codex");
    }).catch(() => {
      if (openingRef.current !== token || !pinned?.isCurrent()) return;
      setDetected([]);
      setProvider("codex");
    });
  }, [bridge, runtime, view]);

  // Automatic selection changes rotate the launch operation just like explicit edits.
  const invalidateOperationId = () => { operationIdRef.current = null; };
  useLayoutEffect(invalidateOperationId, [provider]);

  const fallback = view === "fallback";
  const ready = rows.some((row) => row.instanceId === provider && row.state === "ready");
  const blocked = busy || pickingFolder || (!fallback && (setup.loading || setup.busyId !== null));
  const activeOptionalInDialog = moreRows.some(
    (row) => row.instanceId === actionId && (row.state === "installing" || row.state === "signing-in"),
  );
  const showMoreProviders = moreProviders || activeOptionalInDialog;
  const inProgress =
    rows.some((row) => row.state === "installing" || row.state === "signing-in") ||
    activeOptionalInDialog;
  const canCreate = Boolean(name.trim() && workspaceId && !busy &&
    (fallback || (ready && !blocked && !inProgress)));
  const alert = error ?? (!fallback && !actionId ? setup.error : null);
  const startSetup = (instanceId: string | null) => {
    setError(null);
    setActionId(instanceId);
  };
  const canPickFolder = Boolean(
    bridge.pickLocalProject &&
      hostStatus?.state === "running" &&
      hostStatus.deviceId &&
      hostStatus.deviceGeneration,
  );

  const handlePickFolder = async () => {
    if (!bridge.pickLocalProject || !hostStatus?.deviceId || !hostStatus.deviceGeneration || pickingFolder || busy) {
      return;
    }
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId) {
      setFolderError("Sign in first.");
      return;
    }
    const token = openingRef.current;
    setPickingFolder(true);
    setFolderError(null);
    try {
      const res = await bridge.pickLocalProject({
        context: {
          loginId: pinned.loginId,
          workspaceId: pinned.workspaceId,
          viewGeneration: pinned.viewGeneration,
        },
        deviceId: hostStatus.deviceId,
        deviceGeneration: hostStatus.deviceGeneration,
      });
      if (openingRef.current !== token || !pinned.isCurrent(pinned.workspaceId)) return;
      if (!res.ok) {
        setFolderError(res.error.message);
        return;
      }
      if (res.data?.workspaceRoot) {
        setPickedFolder(res.data.workspaceRoot);
        setMore(true);
        invalidateOperationId();
      }
    } catch {
      if (openingRef.current === token && pinned.isCurrent()) setFolderError("Could not choose folder.");
    } finally {
      if (openingRef.current === token) setPickingFolder(false);
    }
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    const trimmedName = name.trim();
    if (!canCreate || !workspaceId) return;
    const pinned = runtime.accounts.pinContext();
    if (!pinned || pinned.workspaceId !== workspaceId || !pinned.isCurrent(workspaceId)) {
      setError("Workspace changed. Try again.");
      return;
    }
    const token = openingRef.current;
    const launchProvider = provider ?? "codex"; // Legacy detection defaults to Codex even before it resolves.
    const operationId = operationIdRef.current ?? crypto.randomUUID();
    operationIdRef.current = operationId;
    setBusy(true);
    setError(null);
    try {
      const res = await bridge.launchNativeAgent({
        context: {
          loginId: pinned.loginId,
          workspaceId: pinned.workspaceId,
          viewGeneration: pinned.viewGeneration,
        },
        operationId,
        workspaceId,
        name: trimmedName,
        provider: launchProvider,
        effort,
        ...(pickedFolder ? { cwd: pickedFolder } : {}),
      });
      if (openingRef.current !== token) return;
      if (!pinned.isCurrent(workspaceId)) {
        setError("Workspace changed while creating agent.");
        return;
      }
      if (!res.ok) {
        if (res.error.code === "provider_not_ready" && !fallback) {
          // Desktop's message points to Settings; here the refreshed row carries the fix.
          const label = rows.find((row) => row.instanceId === launchProvider)?.label ?? "This provider";
          setError(`${label} isn’t ready.`);
          setActionId(null);
          if (!isPrimaryNewAgentProvider(launchProvider)) {
            setMoreProviders(true);
          }
          await setup.loadProviders(true, launchProvider);
          return;
        }
        setError(res.error.message);
        return;
      }
      operationIdRef.current = null;
      await onLaunched(res.data);
      if (openingRef.current === token && pinned.isCurrent(workspaceId)) onClose();
    } catch {
      if (openingRef.current === token && pinned.isCurrent(workspaceId)) {
        setError("Could not create agent.");
      }
    } finally {
      if (openingRef.current === token) setBusy(false);
    }
  };

  const options: readonly NewAgentProviderRow[] = fallback
    ? (detected ?? []).map(({ engineProvider, label }) => ({ instanceId: engineProvider, label, state: "ready", action: null }))
    : rows;

  return (
    <Dialog open onOpenChange={(next) => { if (!next && !busy) onClose(); }}>
      <DialogPopup showCloseButton={!busy} data-new-agent="">
        <DialogHeader>
          <DialogTitle>New agent</DialogTitle>
        </DialogHeader>
        <DialogPanel scrollFade={false}>
          <form id={formId} onSubmit={handleSubmit} className="flex flex-col gap-1.5">
            <label htmlFor={nameInputId} className="text-xs font-medium text-ink-secondary">Name</label>
            <Input id={nameInputId} autoFocus maxLength={80} value={name} disabled={busy}
              onChange={(event) => {
                setName(event.currentTarget.value);
                invalidateOperationId();
              }} />
          </form>
          <div className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-ink-secondary">{fallback ? "CLI" : "Provider"}</span>
            {fallback && !detected ? (
              <div className="text-xs text-ink-muted">Checking installed CLIs...</div>
            ) : (
              <div role="radiogroup" aria-label={fallback ? "Agent CLI" : "Provider"}
                className="divide-y divide-hairline rounded-panel border border-control-border bg-raised">
                {options.map((row) => {
                  const { instanceId, label } = row;
                  const title = (
                    <span className="flex shrink-0 items-center gap-2 text-sm font-medium text-ink-body">
                      {ProviderIcon && <ProviderIcon kind={instanceId} label={label} className="size-4 shrink-0" />}
                      {label}
                    </span>
                  );
                  return row.state === "ready" ? (
                    <label key={instanceId} className="flex min-h-12 cursor-pointer items-center justify-between px-3 py-2 first:rounded-t-panel last:rounded-b-panel hover:bg-subtle has-checked:bg-active">
                      {title}
                      <input type="radio" name="provider" value={instanceId} disabled={busy}
                        data-slot="new-agent-provider-option" data-provider={instanceId}
                        className="size-4 cursor-pointer appearance-none rounded-full border border-border-strong checked:border-4 checked:border-brand checked:bg-active focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand" checked={provider === instanceId}
                        onChange={() => { setProvider(instanceId); setError(null); }} />
                    </label>
                  ) : (
                    <div key={instanceId} className="flex min-h-12 flex-wrap items-center gap-2 px-3 py-2">
                      {title}
                      <ProviderSetup row={row} setup={setup} disabled={blocked}
                        onAction={startSetup} error={actionId === instanceId ? setup.error : null} />
                    </div>
                  );
                })}
              </div>
            )}
            {!fallback && moreRows.length > 0 && (
              <div className="flex flex-col gap-1.5">
                <Button
                  tone="quiet"
                  size="sm"
                  type="button"
                  className="-ml-2 self-start"
                  aria-expanded={showMoreProviders}
                  data-slot="new-agent-add-provider-toggle"
                  onClick={() => setMoreProviders((prev) => !prev)}
                >
                  {showMoreProviders ? <ChevronDownIcon aria-hidden /> : <ChevronRightIcon aria-hidden />} Add provider
                </Button>
                {showMoreProviders && (
                  <div
                    data-slot="new-agent-more-providers"
                    className="divide-y divide-hairline rounded-panel border border-control-border bg-raised"
                  >
                    {moreRows.map((row) => {
                      const { instanceId, label } = row;
                      return (
                        <div key={instanceId} data-provider={instanceId} className="flex min-h-12 flex-wrap items-center gap-2 px-3 py-2">
                          <span className="flex shrink-0 items-center gap-2 text-sm font-medium text-ink-body">
                            {ProviderIcon && <ProviderIcon kind={instanceId} label={label} className="size-4 shrink-0" />}
                            {label}
                          </span>
                          <ProviderSetup row={row} setup={setup} disabled={blocked}
                            onAction={startSetup} error={actionId === instanceId ? setup.error : null} />
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </div>
          <Button tone="quiet" size="sm" type="button" className="-ml-2" aria-expanded={more} onClick={() => setMore(!more)}>
            {more ? <ChevronDownIcon aria-hidden /> : <ChevronRightIcon aria-hidden />} More
          </Button>
          {more && (
            <>
              <div className="flex flex-col gap-1.5">
                <span className="text-xs font-medium text-ink-secondary">Effort</span>
                <div className="grid grid-cols-4 gap-1 rounded-panel bg-raised p-1" role="radiogroup" aria-label="Reasoning effort">
                  {EFFORT_OPTIONS.map((opt) => (
                    <Button key={opt.id} type="button" size="xs" tone={effort === opt.id ? "secondary" : "quiet"} className="max-sm:min-h-touch"
                      role="radio" aria-checked={effort === opt.id} disabled={busy}
                      data-effort={opt.id} onClick={() => {
                        setEffort(opt.id);
                        invalidateOperationId();
                      }}>
                      {opt.label}
                    </Button>
                  ))}
                </div>
              </div>
              <div className="flex flex-col gap-1.5">
                <span className="text-xs font-medium text-ink-secondary">Folder</span>
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-xs text-ink-secondary" title={pickedFolder ?? "Default workspace"}
                    data-slot="new-agent-folder-label">
                    {pickedFolder ? folderBasename(pickedFolder) : "Default workspace"}
                  </span>
                  <div className="flex shrink-0 items-center gap-1">
                    {pickedFolder && (
                      <Button tone="quiet" size="xs" type="button" disabled={blocked} onClick={() => {
                        setPickedFolder(null);
                        setFolderError(null);
                        invalidateOperationId();
                      }}>Reset</Button>
                    )}
                    {canPickFolder && (
                      <Button tone="secondary" size="xs" type="button" disabled={blocked} onClick={handlePickFolder}>
                        <FolderOpenIcon className="size-3.5" aria-hidden />
                        {pickingFolder ? "Choosing..." : "Choose folder"}
                      </Button>
                    )}
                  </div>
                </div>
                {folderError && <p className="text-xs text-danger-ink">{folderError}</p>}
              </div>
            </>
          )}
          {alert && <p role="alert" data-slot="new-agent-error" className="text-xs text-danger-ink">{alert}</p>}
        </DialogPanel>
        <DialogFooter variant="bare">
          <div className="flex items-center gap-2">
            <Button tone="quiet" size="sm" type="button" disabled={busy} onClick={onClose}>Cancel</Button>
            <Button tone="primary" size="sm" type="submit" form={formId} disabled={!canCreate}>
              {busy ? "Creating..." : "Create agent"}
            </Button>
          </div>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
