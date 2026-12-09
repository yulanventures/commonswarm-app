import { FolderOpenIcon, LaptopIcon } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import type { PinnedAccountContext } from "../../../../packages/contracts/src/index.ts";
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

export interface NewNativeAgentDialogProps {
  readonly open: boolean;
  readonly onClose: () => void;
  readonly bridge: DesktopOnboardingBridgeLike;
  readonly hostStatus: DesktopLocalHostStatusSnapshot | null;
  readonly pinActiveContext: () => PinnedAccountContext | null;
  readonly workspaceId: string | null;
  readonly workspaceName: string | null;
  readonly onLaunched: (result: LaunchNativeAgentResult) => Promise<void> | void;
  readonly onConnectExternal?: () => void;
}

type EffortChoice = "low" | "medium" | "high" | "xhigh";

const EFFORT_OPTIONS: readonly { readonly id: EffortChoice; readonly label: string }[] = [
  { id: "low", label: "Low" },
  { id: "medium", label: "Medium" },
  { id: "high", label: "High" },
  { id: "xhigh", label: "Extra" },
];

const NATIVE_ENGINE_PROVIDERS = new Set(["codex", "claudeAgent", "antigravity", "grok", "muse"]);

function folderBasename(path: string): string {
  const trimmed = path.replace(/\/+$/, "");
  const idx = trimmed.lastIndexOf("/");
  return idx >= 0 ? trimmed.slice(idx + 1) || trimmed : trimmed;
}

export function NewNativeAgentDialog({
  open,
  onClose,
  bridge,
  hostStatus,
  pinActiveContext,
  workspaceId,
  onLaunched,
  onConnectExternal,
}: NewNativeAgentDialogProps) {
  const nameInputId = useId();
  const [name, setName] = useState("");
  const [providers, setProviders] = useState<readonly DetectedLocalProviderInfo[]>([]);
  const [loadingProviders, setLoadingProviders] = useState(false);
  const [provider, setProvider] = useState<string>("codex");
  const [effort, setEffort] = useState<EffortChoice>("medium");
  const [pickedFolder, setPickedFolder] = useState<string | null>(null);
  const [pickingFolder, setPickingFolder] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const operationIdRef = useRef<string | null>(null);
  const openingRef = useRef(0);

  const visibleProviders = useMemo(() => {
    const native = providers.filter((item) => NATIVE_ENGINE_PROVIDERS.has(item.engineProvider));
    const installed = native.filter((item) => item.installed);
    return installed.length > 0 ? installed : native;
  }, [providers]);

  useEffect(() => {
    if (!open) {
      openingRef.current += 1;
      setBusy(false);
      setPickingFolder(false);
      setError(null);
      operationIdRef.current = null;
      return;
    }
    const token = ++openingRef.current;
    setName("");
    setEffort("medium");
    setPickedFolder(null);
    setError(null);
    operationIdRef.current = null;
    setLoadingProviders(true);
    void bridge
      .detectLocalProviders()
      .then((res) => {
        if (openingRef.current !== token) return;
        if (res.ok) {
          setProviders(res.data.providers);
          const native = res.data.providers.filter((item) => NATIVE_ENGINE_PROVIDERS.has(item.engineProvider));
          const preferred = selectDefaultInstalledProvider(native) ?? native[0]?.engineProvider ?? "codex";
          setProvider(preferred);
        }
      })
      .catch(() => {})
      .finally(() => {
        if (openingRef.current === token) setLoadingProviders(false);
      });
  }, [bridge, open]);

  // Any target input edit rotates the idempotent launch operationId.
  const invalidateOperationId = () => {
    operationIdRef.current = null;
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
    const pinned = pinActiveContext();
    if (!pinned?.workspaceId) {
      setError("Sign in first.");
      return;
    }
    setPickingFolder(true);
    setError(null);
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
      if (!pinned.isCurrent(pinned.workspaceId)) return;
      if (!res.ok) {
        setError(res.error.message);
        return;
      }
      if (res.data?.workspaceRoot) {
        setPickedFolder(res.data.workspaceRoot);
        invalidateOperationId();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not choose folder.");
    } finally {
      setPickingFolder(false);
    }
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName || !workspaceId || busy) return;
    const pinned = pinActiveContext();
    if (!pinned || pinned.workspaceId !== workspaceId) {
      setError("Workspace changed. Try again.");
      return;
    }
    const token = openingRef.current;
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
        provider,
        effort,
        ...(pickedFolder ? { cwd: pickedFolder } : {}),
      });
      if (openingRef.current !== token) return;
      if (!pinned.isCurrent(workspaceId)) {
        setError("Workspace changed while creating agent.");
        return;
      }
      if (!res.ok) {
        setError(res.error.message);
        return;
      }
      operationIdRef.current = null;
      await onLaunched(res.data);
      onClose();
    } catch (err) {
      if (openingRef.current === token) {
        setError(err instanceof Error ? err.message : "Could not create agent.");
      }
    } finally {
      if (openingRef.current === token) setBusy(false);
    }
  };

  const trimmedName = name.trim();

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && !busy) onClose();
      }}
    >
      <DialogPopup showCloseButton={!busy} data-slot="new-native-agent-dialog">
        <DialogHeader>
          <DialogTitle>New agent</DialogTitle>
        </DialogHeader>
        <form onSubmit={(event) => void handleSubmit(event)}>
          <DialogPanel scrollFade={false} className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <label htmlFor={nameInputId} className="text-xs font-medium text-ink-secondary">
                Name
              </label>
              <Input
                id={nameInputId}
                autoFocus
                maxLength={80}
                placeholder="e.g. Code Reviewer"
                value={name}
                disabled={busy}
                data-slot="new-agent-name-input"
                onChange={(event) => {
                  setName(event.currentTarget.value);
                  invalidateOperationId();
                }}
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium text-ink-secondary">CLI</span>
              {loadingProviders ? (
                <div className="text-xs text-ink-muted">Checking installed CLIs...</div>
              ) : (
                <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label="Agent CLI">
                  {visibleProviders.map((item) => {
                    const selected = provider === item.engineProvider;
                    return (
                      <button
                        key={item.engineProvider}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        disabled={busy}
                        data-slot="new-agent-provider-option"
                        data-provider={item.engineProvider}
                        onClick={() => {
                          setProvider(item.engineProvider);
                          invalidateOperationId();
                        }}
                        className={
                          selected
                            ? "inline-flex items-center gap-1.5 rounded-md border border-ink-primary bg-ink-primary/8 px-2.5 py-1.5 text-xs font-medium text-ink-primary"
                            : "inline-flex items-center gap-1.5 rounded-md border border-border bg-surface-raised px-2.5 py-1.5 text-xs text-ink-secondary hover:bg-surface-hover"
                        }
                      >
                        <LaptopIcon className="size-3.5" aria-hidden="true" />
                        <span>{item.label}</span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium text-ink-secondary">Effort</span>
              <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label="Reasoning effort">
                {EFFORT_OPTIONS.map((opt) => {
                  const selected = effort === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      disabled={busy}
                      data-slot="new-agent-effort-option"
                      data-effort={opt.id}
                      onClick={() => {
                        setEffort(opt.id);
                        invalidateOperationId();
                      }}
                      className={
                        selected
                          ? "rounded-md border border-ink-primary bg-ink-primary/8 px-2.5 py-1 text-xs font-medium text-ink-primary"
                          : "rounded-md border border-border bg-surface-raised px-2.5 py-1 text-xs text-ink-secondary hover:bg-surface-hover"
                      }
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="text-xs font-medium text-ink-secondary">Folder</span>
              <div className="flex items-center justify-between gap-2 rounded-md border border-border bg-surface-raised px-2.5 py-1.5">
                <span
                  className="truncate text-xs text-ink-secondary"
                  title={pickedFolder ?? "Default workspace"}
                  data-slot="new-agent-folder-label"
                >
                  {pickedFolder ? folderBasename(pickedFolder) : "Default workspace"}
                </span>
                <div className="flex shrink-0 items-center gap-1">
                  {pickedFolder ? (
                    <Button
                      tone="quiet"
                      size="xs"
                      type="button"
                      disabled={busy || pickingFolder}
                      onClick={() => {
                        setPickedFolder(null);
                        invalidateOperationId();
                      }}
                    >
                      Reset
                    </Button>
                  ) : null}
                  {canPickFolder ? (
                    <Button
                      tone="secondary"
                      size="xs"
                      type="button"
                      disabled={busy || pickingFolder}
                      data-slot="new-agent-pick-folder"
                      onClick={() => void handlePickFolder()}
                    >
                      <FolderOpenIcon className="size-3.5" aria-hidden="true" />
                      {pickingFolder ? "Choosing..." : "Choose folder"}
                    </Button>
                  ) : null}
                </div>
              </div>
            </div>

            {error ? (
              <p role="alert" data-slot="new-agent-error" className="text-xs text-danger-ink">
                {error}
              </p>
            ) : null}
          </DialogPanel>

          <DialogFooter variant="bare" className="flex items-center justify-between gap-2">
            <div>
              {onConnectExternal ? (
                <Button
                  tone="quiet"
                  size="sm"
                  type="button"
                  disabled={busy}
                  data-slot="new-agent-connect-external"
                  onClick={() => {
                    onClose();
                    onConnectExternal();
                  }}
                >
                  Connect external
                </Button>
              ) : null}
            </div>
            <div className="flex items-center gap-2">
              <Button tone="quiet" size="sm" type="button" disabled={busy} onClick={onClose}>
                Cancel
              </Button>
              <Button
                tone="primary"
                size="sm"
                type="submit"
                disabled={busy || !trimmedName || !workspaceId}
                data-slot="new-agent-submit"
              >
                {busy ? "Creating..." : "Create agent"}
              </Button>
            </div>
          </DialogFooter>
        </form>
      </DialogPopup>
    </Dialog>
  );
}
