import { useEffect, useMemo, useRef, useState } from "react";
import {
  RUNTIME_MODES,
  type HostDeviceDescriptor,
  type HostDeviceShellStore,
  type HostDeviceShellStoreState,
  type HostVcsRef,
  type ModelSelection,
  type RuntimeMode,
} from "../../../../packages/session-client/src/index.ts";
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
import { buildProviderSwitcherCatalog, sanitizeDisplayText } from "./model.ts";

export interface LaunchHostThreadDialogProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly hostShellStore: HostDeviceShellStore;
  readonly hostShellState: HostDeviceShellStoreState | null;
  readonly device: HostDeviceDescriptor | null;
  readonly defaultProjectId?: string | null;
  readonly defaultModelSelection?: ModelSelection | null;
  readonly onLaunched: (threadId: string) => void | Promise<void>;
}

export function LaunchHostThreadDialog({
  open,
  onOpenChange,
  hostShellStore,
  hostShellState,
  device,
  defaultProjectId = null,
  defaultModelSelection = null,
  onLaunched,
}: LaunchHostThreadDialogProps) {
  const projects = hostShellState?.projects ?? [];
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
  const [runtimeMode, setRuntimeMode] = useState<RuntimeMode>("approval-required");
  const [refs, setRefs] = useState<readonly HostVcsRef[]>([]);
  const [loadingRefs, setLoadingRefs] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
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

  useEffect(() => {
    openGenRef.current += 1;
    if (!open) return;
    const initialProjectId =
      (defaultProjectId && projects.some((p) => p.projectId === defaultProjectId) ? defaultProjectId : null) ??
      projects[0]?.projectId ??
      "";
    const initialProject = projects.find((p) => p.projectId === initialProjectId) ?? null;
    const projectDefaultSel = initialProject?.defaultModelSelection ?? null;
    const fallbackProvider =
      projectDefaultSel?.provider ||
      catalog.activeProvider ||
      catalog.providers[0] ||
      hostShellState?.threads.find((t) => t.modelSelection?.provider)?.modelSelection?.provider ||
      "";
    const fallbackModel =
      projectDefaultSel?.model ||
      catalog.activeModel ||
      (fallbackProvider ? (catalog.modelsByProvider[fallbackProvider]?.[0] ?? "") : "");
    setProjectId(initialProjectId);
    setStrategy("root");
    setBranch("");
    setBaseRef(initialProject?.defaultBranch ?? "");
    setStartFromOrigin(true);
    setSelectedRepoPaths(defaultRepoPathsForProject(initialProject));
    setTitle("");
    setPrompt("");
    setProvider(fallbackProvider);
    setModel(fallbackModel);
    setRuntimeMode(catalog.activeRuntimeMode ?? "approval-required");
    setError(null);
  }, [open, defaultProjectId, projects, catalog, hostShellState?.threads]);

  const selectedProject = useMemo(
    () => projects.find((p) => p.projectId === projectId) ?? null,
    [projects, projectId],
  );
  const trackedFolders = selectedProject?.trackedFolders ?? [];

  useEffect(() => {
    if (!open || strategy !== "worktree") return;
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
  }, [open, strategy, selectedProject, hostShellState?.hostOnline, hostShellStore]);

  const providerModels = provider ? (catalog.modelsByProvider[provider] ?? []) : [];
  const runtimeChoices = catalog.runtimeModes.length > 0 ? catalog.runtimeModes : RUNTIME_MODES;
  const canSubmit =
    Boolean(projectId) &&
    Boolean(hostShellState?.hostOnline) &&
    !submitting &&
    (strategy === "root" || (branch.trim().length > 0 && baseRef.trim().length > 0));

  async function handleSubmit() {
    if (!canSubmit) return;
    const capturedOpenGen = openGenRef.current;
    const capturedStore = hostShellStore;
    const capturedHostSelectionGen = hostShellStore.getSelectionGeneration();
    setSubmitting(true);
    setError(null);
    try {
      const workspaceStrategy =
        strategy === "worktree"
          ? {
              type: "worktree" as const,
              branch: branch.trim(),
              baseRef: baseRef.trim(),
              startFromOrigin,
              ...(trackedFolders.length > 0 && selectedRepoPaths.length > 0
                ? { repositories: selectedRepoPaths.map((path) => ({ path })) }
                : {}),
            }
          : { type: "root" as const };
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
        setError(err instanceof Error ? sanitizeDisplayText(err.message) : "Could not start thread.");
      }
    } finally {
      if (mountedRef.current) {
        setSubmitting(false);
      }
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogPopup aria-label="New host thread">
        <DialogHeader>
          <DialogTitle>New thread</DialogTitle>
        </DialogHeader>
        <DialogPanel>
          <form
            id="launch-host-thread-form"
            data-slot="host-launch-form"
            onSubmit={(event) => {
              event.preventDefault();
              void handleSubmit();
            }}
          >
            <div data-slot="host-schedule-form-grid">
              <select
                aria-label="Project"
                data-slot="host-schedule-select"
                data-launch-project=""
                value={projectId}
                disabled={submitting || projects.length === 0}
                onChange={(event) => {
                  const nextId = event.currentTarget.value;
                  setProjectId(nextId);
                  const nextProj = projects.find((p) => p.projectId === nextId);
                  setBaseRef(nextProj?.defaultBranch ?? "");
                  setSelectedRepoPaths(defaultRepoPathsForProject(nextProj));
                }}
              >
                {projects.map((p) => (
                  <option key={p.projectId} value={p.projectId}>
                    {sanitizeDisplayText(p.title)}
                  </option>
                ))}
              </select>

              <select
                aria-label="Workspace"
                data-slot="host-schedule-select"
                data-launch-strategy=""
                value={strategy}
                disabled={submitting}
                onChange={(event) => setStrategy(event.currentTarget.value === "worktree" ? "worktree" : "root")}
              >
                <option value="root">Project root</option>
                <option value="worktree">New worktree</option>
              </select>
            </div>

            {strategy === "worktree" ? (
              <div data-slot="host-schedule-form-grid">
                <Input
                  aria-label="Branch name"
                  placeholder="Branch (e.g. feat/my-task)"
                  data-launch-branch=""
                  value={branch}
                  disabled={submitting}
                  onChange={(event) => setBranch(event.currentTarget.value)}
                />
                {refs.length > 0 ? (
                  <select
                    aria-label="Base ref"
                    data-slot="host-schedule-select"
                    data-launch-base-ref=""
                    value={baseRef}
                    disabled={submitting}
                    onChange={(event) => setBaseRef(event.currentTarget.value)}
                  >
                    <option value="" disabled>
                      Select base ref…
                    </option>
                    {refs.map((ref) => (
                      <option key={`${ref.kind}:${ref.name}`} value={ref.name}>
                        {sanitizeDisplayText(ref.name)}
                      </option>
                    ))}
                  </select>
                ) : (
                  <Input
                    aria-label="Base ref"
                    placeholder={loadingRefs ? "Loading refs…" : "Base ref (required, e.g. origin/main)"}
                    data-launch-base-ref=""
                    value={baseRef}
                    disabled={submitting}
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
                  disabled={submitting}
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
                        disabled={submitting}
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

            <div data-slot="host-schedule-form-grid">
              {catalog.providers.length > 0 ? (
                <select
                  aria-label="Provider"
                  data-slot="host-schedule-select"
                  value={provider}
                  disabled={submitting}
                  onChange={(event) => {
                    const nextProv = event.currentTarget.value;
                    setProvider(nextProv);
                    setModel(catalog.modelsByProvider[nextProv]?.[0] ?? "");
                  }}
                >
                  {catalog.providers.map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))}
                </select>
              ) : null}

              {providerModels.length > 0 ? (
                <select
                  aria-label="Model"
                  data-slot="host-schedule-select"
                  value={model}
                  disabled={submitting}
                  onChange={(event) => setModel(event.currentTarget.value)}
                >
                  {providerModels.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
              ) : null}

              <select
                aria-label="Runtime mode"
                data-slot="host-schedule-select"
                value={runtimeMode}
                disabled={submitting}
                onChange={(event) => setRuntimeMode(event.currentTarget.value as RuntimeMode)}
              >
                {runtimeChoices.map((mode) => (
                  <option key={mode} value={mode}>
                    {mode}
                  </option>
                ))}
              </select>
            </div>

            <Input
              aria-label="Thread title"
              placeholder="Title (optional)"
              value={title}
              disabled={submitting}
              onChange={(event) => setTitle(event.currentTarget.value)}
            />

            <textarea
              aria-label="Initial prompt"
              data-slot="host-schedule-prompt"
              rows={3}
              placeholder="Prompt (optional)"
              value={prompt}
              disabled={submitting}
              onChange={(event) => setPrompt(event.currentTarget.value)}
            />

            {error ? (
              <p role="alert" data-slot="host-schedules-error">
                {error}
              </p>
            ) : null}
          </form>
        </DialogPanel>
        <DialogFooter>
          <Button tone="quiet" size="sm" type="button" disabled={submitting} onClick={() => onOpenChange(false)}>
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
            {submitting ? "Starting…" : "Start thread"}
          </Button>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
