import { useEffect, useMemo, useRef, useState } from "react";
import {
  RUNTIME_MODES,
  describeRemoteAgentLaunchStage,
  formatRuntimeModeLabel,
  isRuntimeModeAboveLimit,
  type HostDeviceDescriptor,
  type HostDeviceShellStore,
  type HostDeviceShellStoreState,
  type HostLaunchWorkspaceStrategy,
  type HostVcsRef,
  type HostProjectSummary,
  type ModelSelection,
  type RemoteAgentLaunchRecord,
  type RuntimeMode,
} from "../../../../packages/session-client/src/index.ts";
import {
  foldRefSearchText,
  sanitizeNewRefName,
} from "../../../../packages/upstream-orchestration/src/client-runtime.ts";
import {
  Button,
  Collapsible,
  CollapsiblePanel,
  CollapsibleTrigger,
  Dialog,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  Input,
  PickerRowContent,
  RefreshIcon,
  Select,
  SelectItem,
  SelectPopup,
  SelectTrigger,
  SelectValue,
  Textarea,
} from "../kit/index.ts";
import { isRuntimeModePolicyError } from "../agents/desktop-onboarding.ts";
import {
  buildProviderSwitcherCatalog,
  formatProviderDisplayName,
  formatRuntimeModeDescription,
  resolveDefaultLaunchRuntimeMode,
  sanitizeDisplayText,
  type ProviderReadinessInfo,
} from "./model.ts";

export { isRuntimeModePolicyError };

export interface LaunchAndBindAgentSubmitInput {
  readonly agentName: string;
  readonly channelIds: readonly string[];
  readonly projectId: string;
  readonly cwd: string | null;
  readonly workspaceStrategy: HostLaunchWorkspaceStrategy;
  readonly title: string | null;
  readonly prompt: string | null;
  readonly provider: string | null;
  readonly model: string | null;
  readonly runtimeMode: RuntimeMode;
}

export interface LaunchHostThreadDialogProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly hostShellStore: HostDeviceShellStore | null;
  readonly hostShellState: HostDeviceShellStoreState | null;
  readonly device: HostDeviceDescriptor | null;
  /** Selected identity is available while the registry hydrates its device descriptor. */
  readonly targetDeviceId?: string | null;
  /** Optional list of paired hosts for device-targeted launch. */
  readonly devices?: readonly HostDeviceDescriptor[];
  /** Called when the user picks a different target host device. */
  readonly onSelectDeviceId?: (deviceId: string) => void;
  readonly onPickProject?: () => Promise<{ projectId: string; workspaceRoot: string } | null>;
  readonly workspaceName?: string;
  readonly channels?: readonly { readonly channelId: string; readonly slug: string; readonly isGeneral?: boolean }[];
  readonly defaultProjectId?: string | null;
  readonly defaultModelSelection?: ModelSelection | null;
  readonly onLaunched: (threadId: string) => void | Promise<void>;
  /** When true, pre-selects binding the launched thread as a workspace agent. */
  readonly defaultBindAsAgent?: boolean;
  /** Workspace agent launch handler using the resumable journal + `binding.bind`. */
  readonly onLaunchAndBindAgent?: (input: LaunchAndBindAgentSubmitInput) => Promise<void>;
  /** Persisted incomplete remote agent launches for this account, workspace, and device. */
  readonly pendingLaunches?: readonly RemoteAgentLaunchRecord[];
  readonly onResumePendingLaunch?: (record: RemoteAgentLaunchRecord, finishWithoutRemainingChannels?: boolean) => Promise<void>;
  readonly onCleanupPendingLaunch?: (record: RemoteAgentLaunchRecord) => Promise<void>;
  /** Current max runtime mode for the local embedded host (omitted for remote/external hosts). */
  readonly localHostMaxRuntimeMode?: RuntimeMode | null;
  /** Opens the trusted native OS dialog to change the local embedded host runtime limit. */
  readonly onConfigureLocalHostRuntimeLimit?: () => Promise<RuntimeMode | null>;
  /** Optional provider readiness map keyed by lowercase provider id (e.g. `codex`, `claudeagent`). */
  readonly providerReadinessById?: Readonly<Record<string, ProviderReadinessInfo>>;
}

export function LaunchHostThreadDialog({
  open,
  onOpenChange,
  hostShellStore,
  hostShellState,
  device,
  targetDeviceId,
  devices,
  workspaceName,
  onPickProject,
  channels = [],
  onSelectDeviceId,
  defaultProjectId = null,
  defaultModelSelection = null,
  onLaunched,
  defaultBindAsAgent = false,
  onLaunchAndBindAgent,
  pendingLaunches = [],
  onResumePendingLaunch,
  onCleanupPendingLaunch,
  localHostMaxRuntimeMode = null,
  onConfigureLocalHostRuntimeLimit,
  providerReadinessById = {},
}: LaunchHostThreadDialogProps) {
  const [picked, setPicked] = useState<HostProjectSummary | null>(null);
  const [picking, setPicking] = useState(false);
  const projects = useMemo(() => {
    const list = hostShellState?.projects ?? [];
    return picked && !list.some((project) => project.projectId === picked.projectId) ? [...list, picked] : list;
  }, [hostShellState?.projects, picked]);
  const catalog = useMemo(
    () =>
      buildProviderSwitcherCatalog(
        defaultModelSelection ?? hostShellState?.modelSelection ?? null,
        device,
        {
          hostThreads: hostShellState?.threads,
          hostProjects: hostShellState?.projects,
        },
      ),
    [defaultModelSelection, hostShellState?.modelSelection, hostShellState?.threads, hostShellState?.projects, device],
  );

  const canBindAsAgent = Boolean(onLaunchAndBindAgent);
  const [bindAsAgent, setBindAsAgent] = useState(defaultBindAsAgent && canBindAsAgent);
  const [channelIds, setChannelIds] = useState<readonly string[]>([]);
  const [edited, setEdited] = useState(false);
  const [agentName, setAgentName] = useState("");
  const [projectId, setProjectId] = useState("");
  const [strategy, setStrategy] = useState<"root" | "worktree">("root");
  const [branch, setBranch] = useState("");
  const [baseRef, setBaseRef] = useState("");
  const [startFromOrigin, setStartFromOrigin] = useState(true);
  const [selectedRepoPaths, setSelectedRepoPaths] = useState<readonly string[]>([]);
  const [title, setTitle] = useState("");
  const [prompt, setPrompt] = useState("");
  const [provider, setProvider] = useState("");
  const [model, setModel] = useState("");
  const [runtimeMode, setRuntimeMode] = useState<RuntimeMode>(() =>
    resolveDefaultLaunchRuntimeMode(localHostMaxRuntimeMode),
  );
  const [runtimeModeTouched, setRuntimeModeTouched] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [refs, setRefs] = useState<readonly HostVcsRef[]>([]);
  const [refQuery, setRefQuery] = useState("");
  const [refsRefreshNonce, setRefsRefreshNonce] = useState(0);
  const [loadingRefs, setLoadingRefs] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [configuringLimit, setConfiguringLimit] = useState(false);
  const [pendingActionOpId, setPendingActionOpId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [errorIsRuntimeLimit, setErrorIsRuntimeLimit] = useState(false);
  const mountedRef = useRef(true);
  const openGenRef = useRef(0);
  const storeRef = useRef(hostShellStore);
  storeRef.current = hostShellStore;

  const defaultRepoPathsForProject = (
    proj: (typeof projects)[number] | null | undefined,
  ): readonly string[] => {
    const folders = proj?.trackedFolders ?? [];
    if (folders.length === 0 || folders.length > 8) return [];
    return folders.map((f) => f.path);
  };

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const selectedDeviceId = targetDeviceId ?? device?.deviceId;
  // Reset form defaults when dialog opens or target device changes.
  useEffect(() => {
    openGenRef.current += 1;
    if (!open) return;
    setBindAsAgent(defaultBindAsAgent && canBindAsAgent);
    setAgentName("");
    setChannelIds([]);
    setPicked(null);
    setPicking(false);
    setEdited(false);
    setStrategy("root");
    setBranch("");
    setRefQuery("");
    setStartFromOrigin(true);
    setTitle("");
    setPrompt("");
    setRuntimeMode(resolveDefaultLaunchRuntimeMode(localHostMaxRuntimeMode));
    setRuntimeModeTouched(false);
    setAdvancedOpen(false);
    setPendingActionOpId(null);
    setConfiguringLimit(false);
    setError(null);
    setErrorIsRuntimeLimit(false);
  }, [open, selectedDeviceId, defaultBindAsAgent, canBindAsAgent]);

  // Keep default runtime mode aligned to `auto` clamped to the live host ceiling
  // whenever host status hydrates, unless the user explicitly picked a mode.
  useEffect(() => {
    if (!open || runtimeModeTouched) return;
    setRuntimeMode(resolveDefaultLaunchRuntimeMode(localHostMaxRuntimeMode));
  }, [open, localHostMaxRuntimeMode, runtimeModeTouched]);

  // Synchronize project/provider/model defaults as the selected host's projects hydrate.
  useEffect(() => {
    if (!open) return;
    const validCurrent = projectId && projects.some((p) => p.projectId === projectId);
    const nextProjectId = validCurrent
      ? projectId
      : (defaultProjectId && projects.some((p) => p.projectId === defaultProjectId) ? defaultProjectId : null) ??
        projects[0]?.projectId ??
        "";
    const nextProject = projects.find((p) => p.projectId === nextProjectId) ?? null;
    if (nextProjectId !== projectId) {
      setProjectId(nextProjectId);
      setBaseRef(nextProject?.defaultBranch ?? "");
      setSelectedRepoPaths(defaultRepoPathsForProject(nextProject));
    }
    const projectDefaultSel = nextProject?.defaultModelSelection ?? null;
    const fallbackProvider =
      projectDefaultSel?.provider ||
      catalog.activeProvider ||
      catalog.providers[0] ||
      hostShellState?.threads.find((t) => t.modelSelection?.provider)?.modelSelection?.provider ||
      "";
    const activeProvider = provider && catalog.providers.includes(provider) ? provider : fallbackProvider;
    const models = catalog.modelsByProvider[activeProvider] ?? [];
    setProvider(activeProvider);
    setModel((prev) => {
      if (prev && models.includes(prev)) return prev;
      if (projectDefaultSel?.provider === activeProvider && projectDefaultSel.model) return projectDefaultSel.model;
      return models[0] ?? "";
    });
  }, [open, defaultProjectId, projects, catalog, hostShellState?.threads, projectId, provider]);

  const selectedProject = useMemo(
    () => projects.find((p) => p.projectId === projectId) ?? null,
    [projects, projectId],
  );
  const trackedFolders = selectedProject?.trackedFolders ?? [];

  useEffect(() => {
    if (!open || strategy !== "worktree" || !hostShellStore) return;
    const cwd = selectedProject?.workspaceRoot?.trim() ?? "";
    if (!cwd || !hostShellState?.hostOnline) {
      setRefs([]);
      return;
    }
    let cancelled = false;
    setLoadingRefs(true);
    void hostShellStore
      .listVcsRefs(cwd)
      .then((list) => {
        if (cancelled) return;
        setRefs(list);
        setBaseRef((prev) => {
          if (prev.trim().length > 0) return prev;
          const preferred =
            list.find(
              (r) =>
                r.kind === "remote" &&
                selectedProject?.defaultBranch &&
                r.name.endsWith(`/${selectedProject.defaultBranch}`),
            ) ??
            list.find((r) => r.isCurrent) ??
            list[0];
          return preferred ? preferred.name : prev;
        });
      })
      .catch(() => {
        if (!cancelled) setRefs([]);
      })
      .finally(() => {
        if (!cancelled) setLoadingRefs(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, strategy, selectedProject, hostShellState?.hostOnline, hostShellStore, refsRefreshNonce]);

  const filteredRefs = useMemo(() => {
    const foldedQuery = foldRefSearchText(refQuery);
    if (!foldedQuery) return refs;
    return refs.filter((ref) => foldRefSearchText(ref.name).includes(foldedQuery));
  }, [refs, refQuery]);

  const normalizedBranch = useMemo(() => sanitizeNewRefName(branch), [branch]);

  const providerModels = provider ? (catalog.modelsByProvider[provider] ?? []) : [];
  const runtimeChoices = catalog.runtimeModes.length > 0 ? catalog.runtimeModes : RUNTIME_MODES;
  const exceedsLocalLimit = Boolean(
    localHostMaxRuntimeMode && isRuntimeModeAboveLimit(runtimeMode, localHostMaxRuntimeMode),
  );
  // Auto-expand Advanced only if a runtime-limit warning or error fires so the limit control is visible.
  useEffect(() => {
    if (!open) return;
    if (exceedsLocalLimit || (error && errorIsRuntimeLimit)) {
      setAdvancedOpen(true);
    }
  }, [open, exceedsLocalLimit, error, errorIsRuntimeLimit]);
  const busy = picking || submitting || configuringLimit || pendingActionOpId !== null;
  const canSubmit =
    Boolean(hostShellStore && device && hostShellState?.device.deviceId === device.deviceId) &&
    Boolean(projectId) &&
    Boolean(hostShellState?.hostOnline) &&
    !busy &&
    (!bindAsAgent || agentName.trim().length > 0) &&
    (strategy === "root" || (normalizedBranch.length > 0 && baseRef.trim().length > 0));

  async function handleConfigureHostLimit() {
    if (!onConfigureLocalHostRuntimeLimit || busy) return;
    const gen = openGenRef.current;
    setConfiguringLimit(true);
    try {
      const updatedLimit = await onConfigureLocalHostRuntimeLimit();
      if (!mountedRef.current || gen !== openGenRef.current) return;
      if (updatedLimit && errorIsRuntimeLimit && !isRuntimeModeAboveLimit(runtimeMode, updatedLimit)) {
        setError(null);
        setErrorIsRuntimeLimit(false);
      }
    } catch (err) {
      if (mountedRef.current && gen === openGenRef.current) {
        setError(err instanceof Error ? sanitizeDisplayText(err.message) : "Could not update the local host limit.");
        setErrorIsRuntimeLimit(false);
      }
    } finally {
      if (mountedRef.current && gen === openGenRef.current) {
        setConfiguringLimit(false);
      }
    }
  }

  async function pickProject() {
    if (!onPickProject || busy) return;
    const gen = openGenRef.current;
    setPicking(true);
    setError(null);
    setErrorIsRuntimeLimit(false);
    try {
      const choice = await onPickProject();
      if (!mountedRef.current || gen !== openGenRef.current || !choice) return;
      setPicked({ ...choice, title: choice.workspaceRoot, defaultBranch: null });
      setProjectId(choice.projectId);
      setBaseRef("");
      setSelectedRepoPaths([]);
      setEdited(true);
    } catch (err) {
      if (mountedRef.current && gen === openGenRef.current) {
        setError(err instanceof Error ? sanitizeDisplayText(err.message) : "Could not open the project folder.");
      }
    } finally {
      if (mountedRef.current && gen === openGenRef.current) setPicking(false);
    }
  }

  async function handleSubmit() {
    if (!canSubmit || !hostShellStore) return;
    const capturedOpenGen = openGenRef.current;
    const capturedStore = hostShellStore;
    const capturedHostSelectionGen = hostShellStore.getSelectionGeneration();
    setSubmitting(true);
    setEdited(false);
    setError(null);
    setErrorIsRuntimeLimit(false);
    try {
      const workspaceStrategy: HostLaunchWorkspaceStrategy =
        strategy === "worktree"
          ? {
              type: "worktree" as const,
              branch: normalizedBranch || branch.trim(),
              baseRef: baseRef.trim(),
              startFromOrigin,
              ...(trackedFolders.length > 0 && selectedRepoPaths.length > 0
                ? { repositories: selectedRepoPaths.map((path) => ({ path })) }
                : {}),
            }
          : { type: "root" as const };

      if (bindAsAgent && onLaunchAndBindAgent) {
        const selectableChannelIds = new Set(
          channels.filter((channel) => !channel.isGeneral).map((channel) => channel.channelId),
        );
        await onLaunchAndBindAgent({
          agentName: agentName.trim(),
          channelIds: channelIds.filter((id) => selectableChannelIds.has(id)),
          projectId,
          cwd: selectedProject?.workspaceRoot?.trim() || null,
          workspaceStrategy,
          title: title.trim() || null,
          prompt: prompt.trim() || null,
          provider: provider.trim() || null,
          model: model.trim() || null,
          runtimeMode,
        });
        if (
          !mountedRef.current ||
          storeRef.current !== capturedStore ||
          openGenRef.current !== capturedOpenGen
        ) {
          return;
        }
        onOpenChange(false);
        return;
      }

      const res = await hostShellStore.launchThread({
        projectId,
        ...(selectedProject?.workspaceRoot ? { cwd: selectedProject.workspaceRoot } : {}),
        workspaceStrategy,
        ...(title.trim() ? { title: title.trim() } : {}),
        ...(prompt.trim() ? { prompt: prompt.trim() } : {}),
        ...(provider.trim() ? { provider: provider.trim() } : {}),
        ...(model.trim() ? { model: model.trim() } : {}),
        runtimeMode,
        autoSelect: false,
      });
      if (
        !mountedRef.current ||
        storeRef.current !== capturedStore ||
        openGenRef.current !== capturedOpenGen
      ) {
        return;
      }
      onOpenChange(false);
      if (
        res.threadId &&
        capturedStore.getSelectionGeneration() === capturedHostSelectionGen
      ) {
        await onLaunched(res.threadId);
      }
    } catch (err) {
      if (
        mountedRef.current &&
        storeRef.current === capturedStore &&
        openGenRef.current === capturedOpenGen
      ) {
        setError(err instanceof Error ? sanitizeDisplayText(err.message) : "Could not start.");
        setErrorIsRuntimeLimit(isRuntimeModePolicyError(err));
      }
    } finally {
      if (mountedRef.current) {
        setSubmitting(false);
      }
    }
  }

  async function handleResumePending(record: RemoteAgentLaunchRecord, finishWithoutRemainingChannels = false) {
    if (busy || !onResumePendingLaunch) return;
    const capturedOpenGen = openGenRef.current;
    setPendingActionOpId(record.operationId);
    setError(null);
    try {
      await onResumePendingLaunch(record, finishWithoutRemainingChannels);
      if (!mountedRef.current || openGenRef.current !== capturedOpenGen) return;
      onOpenChange(false);
    } catch (err) {
      if (mountedRef.current && openGenRef.current === capturedOpenGen) {
        setError(err instanceof Error ? sanitizeDisplayText(err.message) : "Could not resume.");
      }
    } finally {
      if (mountedRef.current) {
        setPendingActionOpId(null);
      }
    }
  }

  async function handleCleanupPending(record: RemoteAgentLaunchRecord) {
    if (busy || !onCleanupPendingLaunch) return;
    const capturedOpenGen = openGenRef.current;
    setPendingActionOpId(record.operationId);
    setError(null);
    try {
      await onCleanupPendingLaunch(record);
    } catch (err) {
      if (mountedRef.current && openGenRef.current === capturedOpenGen) {
        setError(err instanceof Error ? sanitizeDisplayText(err.message) : "Could not clean up.");
      }
    } finally {
      if (mountedRef.current) {
        setPendingActionOpId(null);
      }
    }
  }

  const showDeviceSelect = Boolean(devices && devices.length > 1 && onSelectDeviceId);
  const dialogHeading = bindAsAgent ? "New agent" : "New thread";
  const markFormEdited = () => {
    setError(null);
    setErrorIsRuntimeLimit(false);
    setEdited(true);
  };
  const selectedDeviceLabel = device ? sanitizeDisplayText(device.label) : "Select host…";
  const selectedProjectLabel = selectedProject
    ? sanitizeDisplayText(selectedProject.workspaceRoot || selectedProject.title)
    : hostShellState?.hostOnline
      ? "No projects"
      : "Connecting…";
  const selectedStrategyLabel = strategy === "worktree" ? "New worktree" : "Project root";
  const selectedBaseRefLabel = baseRef.trim() ? sanitizeDisplayText(baseRef) : "Select base ref…";

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next && !busy) onOpenChange(false); else if (next) onOpenChange(true); }}>
      <DialogPopup aria-label={dialogHeading}>
        <DialogHeader>
          <DialogTitle>{bindAsAgent && workspaceName ? `New agent in ${workspaceName}` : dialogHeading}</DialogTitle>
        </DialogHeader>
        <DialogPanel>
          <form
            id="launch-host-thread-form"
            data-slot="host-launch-form"
            onChange={() => { setError(null); setErrorIsRuntimeLimit(false); setEdited(true); }}
            onSubmit={(event) => {
              event.preventDefault();
              void handleSubmit();
            }}
          >
            {pendingLaunches.length > 0 ? (
              <div data-slot="host-launch-pending" role="status">
                {pendingLaunches.map((rec) => {
                  const isActing = pendingActionOpId === rec.operationId;
                  return (
                    <div
                      key={rec.operationId}
                      data-slot="host-launch-pending-row"
                      data-pending-launch={rec.operationId}
                      data-cloud-bound={rec.cloudBound ? "true" : "false"}
                    >
                      <div data-slot="host-launch-pending-info">
                        <span data-slot="host-launch-pending-name">
                          {sanitizeDisplayText(rec.agentName)}
                        </span>
                        <span data-slot="host-launch-pending-stage">
                          {describeRemoteAgentLaunchStage(rec)}
                        </span>
                        {rec.lastError && !(edited && !rec.threadId && rec.agentName === agentName.trim()) ? (
                          <span data-slot="host-launch-pending-err">
                            {sanitizeDisplayText(rec.lastError)}
                          </span>
                        ) : null}
                      </div>
                      <div data-slot="host-launch-pending-actions">
                        {onResumePendingLaunch ? (
                          <Button
                            tone="secondary"
                            size="xs"
                            type="button"
                            disabled={busy || !hostShellState?.hostOnline}
                            data-pending-launch-resume={rec.operationId}
                            onClick={() => void handleResumePending(rec)}
                          >
                            {isActing ? "Resuming…" : "Resume"}
                          </Button>
                        ) : null}
                        {rec.stage === "adding_channels" && onResumePendingLaunch ? (
                          <Button tone="quiet" size="xs" type="button" disabled={busy}
                            onClick={() => void handleResumePending(rec, true)}>
                            Finish without remaining channels
                          </Button>
                        ) : onCleanupPendingLaunch ? (
                          <Button
                            tone="quiet"
                            size="xs"
                            type="button"
                            disabled={busy}
                            data-pending-launch-cleanup={rec.operationId}
                            onClick={() => void handleCleanupPending(rec)}
                          >
                            Clean up
                          </Button>
                        ) : null}
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : null}

            {canBindAsAgent && !defaultBindAsAgent ? (
              <label data-slot="host-launch-checkbox">
                <input
                  type="checkbox"
                  data-launch-bind-agent=""
                  checked={bindAsAgent}
                  disabled={busy}
                  onChange={(event) => setBindAsAgent(event.currentTarget.checked)}
                />
                <span>Add as workspace agent</span>
              </label>
            ) : null}

            {bindAsAgent ? (
              <Input
                aria-label="Agent name"
                placeholder="Agent name"
                maxLength={80}
                data-launch-agent-name=""
                value={agentName}
                disabled={busy}
                onChange={(event) => setAgentName(event.currentTarget.value)}
              />
            ) : null}

            {showDeviceSelect ? (
              <div data-slot="host-launch-field">
                <span>Computer</span>
                <Select
                  value={device?.deviceId ?? ""}
                  disabled={busy}
                  onValueChange={(next) => {
                    if (!next) return;
                    markFormEdited();
                    onSelectDeviceId?.(next);
                  }}
                >
                  <SelectTrigger aria-label="Computer" size="sm" data-launch-device="">
                    <SelectValue>{selectedDeviceLabel}</SelectValue>
                  </SelectTrigger>
                  <SelectPopup>
                    {devices!.map((d) => (
                      <SelectItem key={d.deviceId} value={d.deviceId}>
                        <PickerRowContent title={sanitizeDisplayText(d.label)} />
                      </SelectItem>
                    ))}
                  </SelectPopup>
                </Select>
              </div>
            ) : null}

            <div data-slot="host-launch-field">
              <span>Project / folder</span>
              <Select
                value={projectId}
                disabled={busy || projects.length === 0}
                onValueChange={(nextId) => {
                  if (!nextId) return;
                  markFormEdited();
                  setProjectId(nextId);
                  const nextProj = projects.find((p) => p.projectId === nextId);
                  setBaseRef(nextProj?.defaultBranch ?? "");
                  setSelectedRepoPaths(defaultRepoPathsForProject(nextProj));
                }}
              >
                <SelectTrigger aria-label="Project / folder" size="sm" data-launch-project="">
                  <SelectValue>{selectedProjectLabel}</SelectValue>
                </SelectTrigger>
                <SelectPopup>
                  {projects.map((p) => (
                    <SelectItem key={p.projectId} value={p.projectId}>
                      <PickerRowContent title={sanitizeDisplayText(p.workspaceRoot || p.title)} />
                    </SelectItem>
                  ))}
                </SelectPopup>
              </Select>
            </div>

            {onPickProject ? (
              <Button size="xs" tone="quiet" type="button" disabled={busy} onClick={() => void pickProject()}>
                Choose a folder…
              </Button>
            ) : null}

            <Textarea
              aria-label="First message"
              size="sm"
              rows={3}
              placeholder="First message (optional)"
              value={prompt}
              disabled={busy}
              onChange={(event) => setPrompt(event.currentTarget.value)}
            />

            <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen} data-launch-advanced="">
              <CollapsibleTrigger data-opens="advanced" data-launch-advanced-trigger="">
                Advanced
              </CollapsibleTrigger>
              <CollapsiblePanel data-launch-advanced-panel="">
                <div className="flex flex-col gap-3 pt-2">
                  <div data-slot="host-schedule-form-grid">
                    {catalog.providers.length > 0 ? (
                      <div data-slot="host-launch-field">
                        <span>Provider</span>
                        <Select
                          value={provider}
                          disabled={busy}
                          onValueChange={(nextProv) => {
                            if (!nextProv) return;
                            markFormEdited();
                            setProvider(nextProv);
                            setModel(catalog.modelsByProvider[nextProv]?.[0] ?? "");
                          }}
                        >
                          <SelectTrigger aria-label="Provider" size="sm">
                            <SelectValue>{formatProviderDisplayName(provider)}</SelectValue>
                          </SelectTrigger>
                          <SelectPopup>
                            {catalog.providers.map((p) => {
                              const readiness = providerReadinessById[p.trim().toLowerCase()] ?? null;
                              return (
                                <SelectItem key={p} value={p}>
                                  <PickerRowContent
                                    title={formatProviderDisplayName(p)}
                                    description={
                                      readiness ? (
                                        <span className="text-xs text-muted-foreground">{readiness.label}</span>
                                      ) : undefined
                                    }
                                  />
                                </SelectItem>
                              );
                            })}
                          </SelectPopup>
                        </Select>
                      </div>
                    ) : null}

                    {providerModels.length > 0 ? (
                      <div data-slot="host-launch-field">
                        <span>Model</span>
                        <Select
                          value={model}
                          disabled={busy}
                          onValueChange={(nextModel) => {
                            if (!nextModel) return;
                            markFormEdited();
                            setModel(nextModel);
                          }}
                        >
                          <SelectTrigger aria-label="Model" size="sm">
                            <SelectValue>{model}</SelectValue>
                          </SelectTrigger>
                          <SelectPopup>
                            {providerModels.map((m) => (
                              <SelectItem key={m} value={m}>
                                <PickerRowContent title={m} />
                              </SelectItem>
                            ))}
                          </SelectPopup>
                        </Select>
                      </div>
                    ) : null}

                    <div data-slot="host-launch-field">
                      <span>Agent permission</span>
                      <Select
                        value={runtimeMode}
                        disabled={busy}
                        onValueChange={(nextMode) => {
                          if (!nextMode) return;
                          markFormEdited();
                          setRuntimeModeTouched(true);
                          setRuntimeMode(nextMode as RuntimeMode);
                        }}
                      >
                        <SelectTrigger aria-label="Agent permission" size="sm" data-launch-runtime-mode="">
                          <SelectValue>{formatRuntimeModeLabel(runtimeMode)}</SelectValue>
                        </SelectTrigger>
                        <SelectPopup>
                          {runtimeChoices.map((mode) => {
                            const aboveLimit = Boolean(
                              localHostMaxRuntimeMode && isRuntimeModeAboveLimit(mode, localHostMaxRuntimeMode),
                            );
                            const modeDesc = formatRuntimeModeDescription(mode);
                            return (
                              <SelectItem key={mode} value={mode}>
                                <PickerRowContent
                                  title={formatRuntimeModeLabel(mode)}
                                  description={
                                    <span className="text-xs text-muted-foreground">
                                      {aboveLimit ? `Above This Mac maximum (${modeDesc})` : modeDesc}
                                    </span>
                                  }
                                />
                              </SelectItem>
                            );
                          })}
                        </SelectPopup>
                      </Select>
                    </div>
                  </div>

                  {onConfigureLocalHostRuntimeLimit && localHostMaxRuntimeMode && !(error && errorIsRuntimeLimit) ? (
                    exceedsLocalLimit ? (
                      <div data-slot="host-launch-limit-notice" role="status">
                        <span>
                          This Mac maximum is {formatRuntimeModeLabel(localHostMaxRuntimeMode)}.
                        </span>
                        <Button
                          size="xs"
                          tone="secondary"
                          type="button"
                          disabled={busy}
                          data-launch-change-host-limit=""
                          onClick={() => void handleConfigureHostLimit()}
                        >
                          {configuringLimit ? "Opening…" : "Change Mac limit…"}
                        </Button>
                      </div>
                    ) : (
                      <div data-slot="host-launch-limit-row">
                        <span>This Mac maximum: {formatRuntimeModeLabel(localHostMaxRuntimeMode)}</span>
                        <Button
                          size="xs"
                          tone="quiet"
                          type="button"
                          disabled={busy}
                          data-launch-change-host-limit=""
                          onClick={() => void handleConfigureHostLimit()}
                        >
                          {configuringLimit ? "Opening…" : "Change Mac limit…"}
                        </Button>
                      </div>
                    )
                  ) : null}

                  {bindAsAgent ? (
                    <fieldset data-slot="host-launch-repos" data-launch-channels="">
                      <legend data-slot="host-launch-repos-legend">
                        {channelIds.length === 0 ? "Channels (optional): Private (only you)" : `Channels (optional): ${channelIds.length} selected`}
                      </legend>
                      {channels.filter((channel) => !channel.isGeneral).map((channel) => (
                        <label data-slot="host-launch-checkbox" key={channel.channelId}>
                          <input
                            type="checkbox"
                            data-launch-channel={channel.slug}
                            checked={channelIds.includes(channel.channelId)}
                            disabled={busy}
                            onChange={(event) => {
                              const checked = event.currentTarget.checked;
                              setChannelIds((ids) => checked
                                ? [...ids, channel.channelId]
                                : ids.filter((id) => id !== channel.channelId));
                            }}
                          />
                          #{channel.slug}
                        </label>
                      ))}
                    </fieldset>
                  ) : null}

                  <div data-slot="host-launch-field">
                    <span>Checkout</span>
                    <Select
                      value={strategy}
                      disabled={busy}
                      onValueChange={(next) => {
                        if (!next) return;
                        markFormEdited();
                        setStrategy(next === "worktree" ? "worktree" : "root");
                      }}
                    >
                      <SelectTrigger aria-label="Checkout" size="sm" data-launch-strategy="">
                        <SelectValue>{selectedStrategyLabel}</SelectValue>
                      </SelectTrigger>
                      <SelectPopup>
                        <SelectItem value="root">
                          <PickerRowContent title="Project root" />
                        </SelectItem>
                        <SelectItem value="worktree">
                          <PickerRowContent title="New worktree" />
                        </SelectItem>
                      </SelectPopup>
                    </Select>
                  </div>

                  {strategy === "worktree" ? (
                    <div data-slot="host-schedule-form-grid">
                      <Input
                        aria-label="Branch name"
                        placeholder="Branch (e.g. feat/my-task)"
                        data-launch-branch=""
                        value={branch}
                        disabled={busy}
                        onChange={(event) => setBranch(event.currentTarget.value)}
                      />
                      {refs.length > 0 ? (
                        <div className="flex min-w-0 flex-col gap-1">
                          {refs.length > 8 ? (
                            <Input
                              aria-label="Filter refs"
                              placeholder="Filter refs…"
                              value={refQuery}
                              disabled={busy}
                              onChange={(event) => setRefQuery(event.currentTarget.value)}
                            />
                          ) : null}
                          <div className="flex min-w-0 items-center gap-1">
                            <Select
                              value={baseRef}
                              disabled={busy}
                              onValueChange={(next) => {
                                if (!next) return;
                                markFormEdited();
                                setBaseRef(next);
                              }}
                            >
                              <SelectTrigger aria-label="Base ref" size="sm" className="min-w-0 flex-1" data-launch-base-ref="">
                                <SelectValue>{selectedBaseRefLabel}</SelectValue>
                              </SelectTrigger>
                              <SelectPopup>
                                {filteredRefs.map((ref) => (
                                  <SelectItem key={`${ref.kind}:${ref.name}`} value={ref.name}>
                                    <PickerRowContent title={sanitizeDisplayText(ref.name)} />
                                  </SelectItem>
                                ))}
                              </SelectPopup>
                            </Select>
                            <Button
                              iconOnly
                              size="xs"
                              tone="quiet"
                              type="button"
                              disabled={busy || loadingRefs}
                              aria-label="Refresh refs"
                              onClick={() => setRefsRefreshNonce((n) => n + 1)}
                            >
                              <RefreshIcon refreshing={loadingRefs} className="size-3.5" />
                            </Button>
                          </div>
                        </div>
                      ) : (
                        <Input
                          aria-label="Base ref"
                          placeholder={loadingRefs ? "Loading refs…" : "Base ref (required, e.g. origin/main)"}
                          data-launch-base-ref=""
                          value={baseRef}
                          disabled={busy}
                          onChange={(event) => setBaseRef(event.currentTarget.value)}
                        />
                      )}
                    </div>
                  ) : null}

                  {strategy === "worktree" ? (
                    <label data-slot="host-launch-checkbox">
                      <input
                        type="checkbox"
                        checked={startFromOrigin}
                        disabled={busy}
                        onChange={(event) => setStartFromOrigin(event.currentTarget.checked)}
                      />
                      <span>Fetch and start from origin</span>
                    </label>
                  ) : null}

                  {strategy === "worktree" && trackedFolders.length > 0 ? (
                    <fieldset data-slot="host-launch-repos">
                      <legend data-slot="host-launch-repos-legend">Repositories</legend>
                      {trackedFolders.map((folder) => {
                        const checked = selectedRepoPaths.includes(folder.path);
                        return (
                          <label key={folder.path} data-slot="host-launch-checkbox">
                            <input
                              type="checkbox"
                              data-launch-repo-path={folder.path}
                              checked={checked}
                              disabled={busy}
                              onChange={(event) => {
                                const isChecked = event.currentTarget.checked;
                                setSelectedRepoPaths((prev) =>
                                  isChecked
                                    ? prev.includes(folder.path)
                                      ? prev
                                      : [...prev, folder.path]
                                    : prev.filter((p) => p !== folder.path),
                                );
                              }}
                            />
                            <span>{sanitizeDisplayText(folder.name)}</span>
                          </label>
                        );
                      })}
                    </fieldset>
                  ) : null}

                  {!bindAsAgent ? (
                    <Input
                      aria-label="Thread title"
                      placeholder="Title (optional)"
                      value={title}
                      disabled={busy}
                      onChange={(event) => setTitle(event.currentTarget.value)}
                    />
                  ) : null}
                </div>
              </CollapsiblePanel>
            </Collapsible>

            {error ? (
              errorIsRuntimeLimit && onConfigureLocalHostRuntimeLimit ? (
                <div role="alert" data-slot="host-launch-error-callout">
                  <p data-slot="host-schedules-error">{error}</p>
                  <Button
                    size="xs"
                    tone="secondary"
                    type="button"
                    disabled={busy}
                    data-launch-error-change-host-limit=""
                    onClick={() => void handleConfigureHostLimit()}
                  >
                    {configuringLimit ? "Opening…" : "Change Mac limit…"}
                  </Button>
                </div>
              ) : (
                <p role="alert" data-slot="host-schedules-error">
                  {error}
                </p>
              )
            ) : null}
          </form>
        </DialogPanel>
        <DialogFooter>
          <Button tone="quiet" size="sm" type="button" disabled={busy} onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            tone="primary"
            size="sm"
            type="submit"
            form="launch-host-thread-form"
            disabled={!canSubmit}
            data-launch-submit=""
          >
            {submitting ? "Starting…" : bindAsAgent ? "Start agent" : "Start thread"}
          </Button>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
