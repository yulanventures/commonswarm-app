import { useEffect, useRef, useState } from "react";
import { DetailPane } from "../kit/detail-pane.tsx";
import type {
  EnvironmentCapabilities,
  LocalDiffSnapshot,
  LocalExecutionPort,
  LocalExecutionRunRecord,
  LocalProviderEntry,
  LocalTerminalSessionSummary,
  LocalWorktreeRecord,
  PinnedAccountContext,
} from "../../../../packages/contracts/src/index.ts";

export type LocalExecutionTab = "runs" | "worktrees" | "diffs" | "terminal";

export function visibleLocalExecutionTabs(capabilities: EnvironmentCapabilities): readonly LocalExecutionTab[] {
  const tabs: LocalExecutionTab[] = [];
  if (capabilities.supportsAcpProviders) tabs.push("runs");
  if (capabilities.supportsLocalWorktrees) tabs.push("worktrees");
  if (capabilities.supportsInlineDiffs) tabs.push("diffs");
  if (capabilities.supportsTerminal) tabs.push("terminal");
  return tabs;
}

export function hasAnyLocalExecutionCapability(capabilities: EnvironmentCapabilities): boolean {
  return visibleLocalExecutionTabs(capabilities).length > 0;
}

export interface LocalExecutionPaneProps {
  readonly workspaceId: string;
  readonly activeThreadId: string | null;
  readonly localExecution: LocalExecutionPort;
  readonly pinContext: () => PinnedAccountContext | null;
}

const LOCAL_EXECUTION_WIDTH_KEY = "commonswarm:shell:v1:local-execution-width";
const LOCAL_EXECUTION_DEFAULT_WIDTH = 360;

const TAB_LABELS: Record<LocalExecutionTab, string> = {
  runs: "Runs",
  worktrees: "Worktrees",
  diffs: "Diffs",
  terminal: "Terminal",
};

export function LocalExecutionPane({
  workspaceId,
  activeThreadId,
  localExecution,
  pinContext,
}: LocalExecutionPaneProps) {
  const capabilities = localExecution.getCapabilities();
  const tabs = visibleLocalExecutionTabs(capabilities);
  const [activeTab, setActiveTab] = useState<LocalExecutionTab>(tabs[0] ?? "runs");
  const [cwd, setCwd] = useState("");
  const [error, setError] = useState<string | null>(null);

  // Runs state
  const [providers, setProviders] = useState<readonly LocalProviderEntry[]>([]);
  const [selectedProvider, setSelectedProvider] = useState("claude");
  const [runPrompt, setRunPrompt] = useState("");
  const [runs, setRuns] = useState<readonly LocalExecutionRunRecord[]>([]);

  // Worktrees state
  const [worktrees, setWorktrees] = useState<readonly LocalWorktreeRecord[]>([]);
  const [newBranch, setNewBranch] = useState("");
  const [newWorktreePath, setNewWorktreePath] = useState("");
  const [baseRef, setBaseRef] = useState("HEAD");

  // Diffs state
  const [diffBaseRef, setDiffBaseRef] = useState("HEAD");
  const [diffSnapshot, setDiffSnapshot] = useState<LocalDiffSnapshot | null>(null);

  // Terminal state
  const [terminalSession, setTerminalSession] = useState<LocalTerminalSessionSummary | null>(null);
  const [terminalOutput, setTerminalOutput] = useState("");
  const [terminalInput, setTerminalInput] = useState("");
  const terminalCursorRef = useRef(0);

  // Reset all workspace-scoped local state immediately when active workspace changes (F-05 fence).
  useEffect(() => {
    setError(null);
    setRuns([]);
    setWorktrees([]);
    setDiffSnapshot(null);
    setTerminalSession(null);
    setTerminalOutput("");
    terminalCursorRef.current = 0;
  }, [workspaceId]);

  useEffect(() => {
    if (!tabs.includes(activeTab) && tabs.length > 0) {
      setActiveTab(tabs[0]!);
    }
  }, [activeTab, tabs]);

  // Discover providers and existing runs when Runs capability is active.
  useEffect(() => {
    if (!capabilities.supportsAcpProviders) return;
    let cancelled = false;
    const pinned = pinContext();
    if (!pinned || !pinned.isCurrent(workspaceId)) return;
    void Promise.all([
      localExecution.listProviders(pinned),
      localExecution.listRuns(pinned, {
        workspaceId,
        ...(activeThreadId ? { threadId: activeThreadId } : {}),
      }),
    ])
      .then(([providerList, runList]) => {
        if (cancelled || !pinned.isCurrent(workspaceId)) return;
        setProviders(providerList);
        if (providerList.length > 0 && !providerList.some((p) => p.id === selectedProvider)) {
          setSelectedProvider(providerList[0]!.id);
        }
        setRuns(runList);
      })
      .catch((err) => {
        if (cancelled || !pinned.isCurrent(workspaceId)) return;
        setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      cancelled = true;
    };
  }, [workspaceId, activeThreadId, capabilities.supportsAcpProviders, localExecution, pinContext]);

  if (tabs.length === 0) return null;

  function requirePinned(): PinnedAccountContext | null {
    const pinned = pinContext();
    if (!pinned || !pinned.isCurrent(workspaceId)) {
      return null;
    }
    return pinned;
  }

  async function refreshRuns(): Promise<void> {
    setError(null);
    const pinned = requirePinned();
    if (!pinned) return;
    try {
      const list = await localExecution.listRuns(pinned, {
        workspaceId,
        ...(activeThreadId ? { threadId: activeThreadId } : {}),
      });
      if (!pinned.isCurrent(workspaceId)) return;
      setRuns(list);
    } catch (err) {
      if (pinned.isCurrent(workspaceId)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  }

  async function handleStartRun(): Promise<void> {
    const trimmedPrompt = runPrompt.trim();
    const trimmedCwd = cwd.trim();
    if (!trimmedPrompt || !trimmedCwd) return;
    setError(null);
    const pinned = requirePinned();
    if (!pinned) return;
    try {
      const created = await localExecution.startRun(pinned, {
        workspaceId,
        threadId: activeThreadId ?? "workspace",
        provider: selectedProvider,
        cwd: trimmedCwd,
        prompt: trimmedPrompt,
      });
      if (!pinned.isCurrent(workspaceId)) return;
      setRunPrompt("");
      setRuns((prev) => [created, ...prev.filter((r) => r.runId !== created.runId)]);
    } catch (err) {
      if (pinned.isCurrent(workspaceId)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  }

  async function handleCancelRun(runId: string): Promise<void> {
    setError(null);
    const pinned = requirePinned();
    if (!pinned) return;
    try {
      const updated = await localExecution.cancelRun(pinned, { workspaceId, runId });
      if (!pinned.isCurrent(workspaceId)) return;
      setRuns((prev) => prev.map((r) => (r.runId === updated.runId ? updated : r)));
    } catch (err) {
      if (pinned.isCurrent(workspaceId)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  }

  async function handleLoadWorktrees(): Promise<void> {
    const repoRoot = cwd.trim();
    if (!repoRoot) return;
    setError(null);
    const pinned = requirePinned();
    if (!pinned) return;
    try {
      const list = await localExecution.listWorktrees(pinned, { workspaceId, repoRoot });
      if (!pinned.isCurrent(workspaceId)) return;
      setWorktrees(list);
    } catch (err) {
      if (pinned.isCurrent(workspaceId)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  }

  async function handleCreateWorktree(): Promise<void> {
    const repoRoot = cwd.trim();
    const branch = newBranch.trim();
    const wtPath = newWorktreePath.trim();
    if (!repoRoot || !branch || !wtPath) return;
    setError(null);
    const pinned = requirePinned();
    if (!pinned) return;
    try {
      const created = await localExecution.createWorktree(pinned, {
        workspaceId,
        repoRoot,
        worktreePath: wtPath,
        branch,
        baseRef: baseRef.trim() || "HEAD",
      });
      if (!pinned.isCurrent(workspaceId)) return;
      setNewBranch("");
      setNewWorktreePath("");
      setWorktrees((prev) => [...prev, created]);
    } catch (err) {
      if (pinned.isCurrent(workspaceId)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  }

  async function handleRemoveWorktree(worktreePath: string): Promise<void> {
    const repoRoot = cwd.trim();
    if (!repoRoot) return;
    setError(null);
    const pinned = requirePinned();
    if (!pinned) return;
    try {
      await localExecution.removeWorktree(pinned, { workspaceId, repoRoot, worktreePath });
      if (!pinned.isCurrent(workspaceId)) return;
      setWorktrees((prev) => prev.filter((w) => w.path !== worktreePath));
    } catch (err) {
      if (pinned.isCurrent(workspaceId)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  }

  async function handleReadDiff(): Promise<void> {
    const targetCwd = cwd.trim();
    if (!targetCwd) return;
    setError(null);
    const pinned = requirePinned();
    if (!pinned) return;
    try {
      const snap = await localExecution.readDiff(pinned, {
        workspaceId,
        cwd: targetCwd,
        baseRef: diffBaseRef.trim() || "HEAD",
      });
      if (!pinned.isCurrent(workspaceId)) return;
      setDiffSnapshot(snap);
    } catch (err) {
      if (pinned.isCurrent(workspaceId)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  }

  async function handleOpenTerminal(): Promise<void> {
    const targetCwd = cwd.trim();
    if (!targetCwd) return;
    setError(null);
    const pinned = requirePinned();
    if (!pinned) return;
    try {
      const session = await localExecution.openTerminal(pinned, { workspaceId, cwd: targetCwd });
      if (!pinned.isCurrent(workspaceId)) return;
      terminalCursorRef.current = 0;
      setTerminalSession(session);
      setTerminalOutput("");
    } catch (err) {
      if (pinned.isCurrent(workspaceId)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  }

  async function handlePollTerminal(sessionId: string): Promise<void> {
    const pinned = requirePinned();
    if (!pinned) return;
    try {
      const polled = await localExecution.pollTerminal(pinned, {
        workspaceId,
        sessionId,
        afterCursor: terminalCursorRef.current,
      });
      if (!pinned.isCurrent(workspaceId)) return;
      terminalCursorRef.current = polled.cursor;
      if (polled.chunks.length > 0) {
        const delta = polled.chunks.map((c) => c.text).join("");
        setTerminalOutput((prev) => prev + delta);
      }
      if (polled.closed) {
        setTerminalSession((prev) => (prev ? { ...prev, closed: true, exitCode: polled.exitCode } : prev));
      }
    } catch (err) {
      if (pinned.isCurrent(workspaceId)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  }

  async function handleWriteTerminal(): Promise<void> {
    if (!terminalSession || terminalSession.closed) return;
    const payload = terminalInput;
    if (!payload) return;
    setError(null);
    const pinned = requirePinned();
    if (!pinned) return;
    try {
      await localExecution.writeTerminal(pinned, {
        workspaceId,
        sessionId: terminalSession.sessionId,
        data: payload.endsWith("\n") ? payload : `${payload}\n`,
      });
      if (!pinned.isCurrent(workspaceId)) return;
      setTerminalInput("");
      await handlePollTerminal(terminalSession.sessionId);
    } catch (err) {
      if (pinned.isCurrent(workspaceId)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  }

  async function handleCloseTerminal(): Promise<void> {
    if (!terminalSession) return;
    setError(null);
    const pinned = requirePinned();
    if (!pinned) return;
    try {
      const closed = await localExecution.closeTerminal(pinned, {
        workspaceId,
        sessionId: terminalSession.sessionId,
      });
      if (!pinned.isCurrent(workspaceId)) return;
      setTerminalSession(closed);
    } catch (err) {
      if (pinned.isCurrent(workspaceId)) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }
  }

  return (
    <DetailPane
      slot="local-execution-pane"
      resizeSlot="local-execution-resize"
      storageKey={LOCAL_EXECUTION_WIDTH_KEY}
      aria-label="Local execution"
      resizeLabel="Resize local execution"
      defaultWidth={LOCAL_EXECUTION_DEFAULT_WIDTH}
      mobileMode="hide"
      className="cs-local-pane"
    >
      <header className="cs-topbar">
        <div className="cs-row" role="tablist" aria-label="Local execution tabs">
          {tabs.map((tab) => (
            <button
              key={tab}
              type="button"
              role="tab"
              aria-selected={activeTab === tab}
              className={activeTab === tab ? "cs-btn-primary" : "cs-btn"}
              onClick={() => setActiveTab(tab)}
            >
              {TAB_LABELS[tab]}
            </button>
          ))}
        </div>
      </header>

      <div className="cs-local-body">
        <div className="cs-row">
          <input
            className="cs-input"
            aria-label="Repository path"
            placeholder="/path/to/repo"
            value={cwd}
            onChange={(e) => setCwd(e.target.value)}
          />
        </div>

        {error ? (
          <div className="cs-banner cs-banner-error" role="alert">
            <span>{error}</span>
          </div>
        ) : null}

        {activeTab === "runs" && capabilities.supportsAcpProviders ? (
          <section className="cs-local-section">
            <form
              className="cs-local-form"
              onSubmit={(e) => {
                e.preventDefault();
                void handleStartRun();
              }}
            >
              <div className="cs-row">
                <select
                  className="cs-select cs-w-130"
                  aria-label="Provider"
                  value={selectedProvider}
                  onChange={(e) => setSelectedProvider(e.target.value)}
                >
                  {(providers.length > 0
                    ? providers
                    : [{ id: "claude", kind: "acp", available: true }]
                  ).map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.id}
                    </option>
                  ))}
                </select>
                <button type="button" className="cs-btn" onClick={() => void refreshRuns()}>
                  Refresh
                </button>
              </div>
              <input
                className="cs-input"
                aria-label="Run prompt"
                placeholder="Prompt"
                value={runPrompt}
                onChange={(e) => setRunPrompt(e.target.value)}
              />
              <button type="submit" className="cs-btn-primary">
                Run
              </button>
            </form>

            <div className="cs-local-list">
              {runs.map((run) => (
                <div key={run.runId} className="cs-card">
                  <div className="cs-row">
                    <strong>{run.provider}</strong>
                    <span className="cs-pill">{run.status}</span>
                    {run.status === "queued" || run.status === "running" ? (
                      <button
                        type="button"
                        className="cs-btn"
                        onClick={() => void handleCancelRun(run.runId)}
                      >
                        Cancel
                      </button>
                    ) : null}
                  </div>
                  <div className="cs-meta cs-break-all">{run.cwd}</div>
                  {run.summary ? <pre className="cs-pre">{run.summary}</pre> : null}
                  {run.error ? <div className="cs-banner cs-banner-error">{run.error}</div> : null}
                </div>
              ))}
            </div>
          </section>
        ) : null}

        {activeTab === "worktrees" && capabilities.supportsLocalWorktrees ? (
          <section className="cs-local-section">
            <div className="cs-row">
              <button type="button" className="cs-btn" onClick={() => void handleLoadWorktrees()}>
                Load
              </button>
            </div>
            <form
              className="cs-local-form"
              onSubmit={(e) => {
                e.preventDefault();
                void handleCreateWorktree();
              }}
            >
              <input
                className="cs-input"
                aria-label="Branch"
                placeholder="feat/branch"
                value={newBranch}
                onChange={(e) => setNewBranch(e.target.value)}
              />
              <input
                className="cs-input"
                aria-label="Worktree path"
                placeholder="/path/to/worktree"
                value={newWorktreePath}
                onChange={(e) => setNewWorktreePath(e.target.value)}
              />
              <input
                className="cs-input"
                aria-label="Base ref"
                placeholder="HEAD"
                value={baseRef}
                onChange={(e) => setBaseRef(e.target.value)}
              />
              <button type="submit" className="cs-btn-primary">
                Add worktree
              </button>
            </form>
            <div className="cs-local-list">
              {worktrees.map((wt) => (
                <div key={wt.path} className="cs-card">
                  <div className="cs-row">
                    <strong>{wt.branch ?? wt.headSha.slice(0, 8)}</strong>
                    {wt.isMain ? (
                      <span className="cs-pill">main</span>
                    ) : (
                      <button
                        type="button"
                        className="cs-btn"
                        onClick={() => void handleRemoveWorktree(wt.path)}
                      >
                        Remove
                      </button>
                    )}
                  </div>
                  <div className="cs-meta cs-break-all">{wt.path}</div>
                </div>
              ))}
            </div>
          </section>
        ) : null}

        {activeTab === "diffs" && capabilities.supportsInlineDiffs ? (
          <section className="cs-local-section">
            <form
              className="cs-row"
              onSubmit={(e) => {
                e.preventDefault();
                void handleReadDiff();
              }}
            >
              <input
                className="cs-input"
                aria-label="Diff base ref"
                placeholder="HEAD"
                value={diffBaseRef}
                onChange={(e) => setDiffBaseRef(e.target.value)}
              />
              <button type="submit" className="cs-btn-primary">
                Diff
              </button>
            </form>
            {diffSnapshot ? (
              <div className="cs-local-list">
                <div className="cs-row">
                  <span className="cs-pill">+{diffSnapshot.totalAdditions}</span>
                  <span className="cs-pill">-{diffSnapshot.totalDeletions}</span>
                  {diffSnapshot.truncated ? <span className="cs-pill">truncated</span> : null}
                </div>
                {diffSnapshot.files.map((file) => (
                  <div key={file.path} className="cs-card">
                    <div className="cs-row">
                      <strong className="cs-break-all">{file.path}</strong>
                      <span className="cs-pill">{file.status}</span>
                    </div>
                    {file.hunks.map((hunk, idx) => (
                      <div key={`${file.path}:${idx}`} className="cs-diff-hunk">
                        <div className="cs-diff-header">{hunk.header}</div>
                        {hunk.lines.map((line, lIdx) => (
                          <div
                            key={`${file.path}:${idx}:${lIdx}`}
                            className={`cs-diff-line cs-diff-${line.kind}`}
                          >
                            {line.kind === "add" ? "+" : line.kind === "remove" ? "-" : " "}
                            {line.content}
                          </div>
                        ))}
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            ) : null}
          </section>
        ) : null}

        {activeTab === "terminal" && capabilities.supportsTerminal ? (
          <section className="cs-local-section">
            <div className="cs-row">
              {!terminalSession || terminalSession.closed ? (
                <button type="button" className="cs-btn-primary" onClick={() => void handleOpenTerminal()}>
                  Open
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    className="cs-btn"
                    onClick={() => void handlePollTerminal(terminalSession.sessionId)}
                  >
                    Poll
                  </button>
                  <button type="button" className="cs-btn" onClick={() => void handleCloseTerminal()}>
                    Close
                  </button>
                </>
              )}
            </div>
            <pre className="cs-terminal-out">{terminalOutput}</pre>
            {terminalSession && !terminalSession.closed ? (
              <form
                className="cs-row"
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleWriteTerminal();
                }}
              >
                <input
                  className="cs-input"
                  aria-label="Terminal input"
                  placeholder="Command"
                  value={terminalInput}
                  onChange={(e) => setTerminalInput(e.target.value)}
                />
                <button type="submit" className="cs-btn-primary">
                  Send
                </button>
              </form>
            ) : null}
          </section>
        ) : null}
      </div>
    </DetailPane>
  );
}
