import {
  AlertTriangleIcon,
  ArchiveIcon,
  ArrowLeftIcon,
  BotIcon,
  CalendarClockIcon,
  CheckCircle2Icon,
  ChevronDownIcon,
  ChevronRightIcon,
  CircleDotIcon,
  CircleIcon,
  ExternalLinkIcon,
  FileDiffIcon,
  FolderGit2Icon,
  GitBranchIcon,
  GitForkIcon,
  GitPullRequestIcon,
  HistoryIcon,
  ListChecksIcon,
  Loader2Icon,
  MonitorUpIcon,
  PencilIcon,
  PinIcon,
  SquareIcon,
  TerminalIcon,
  WrenchIcon,
  XCircleIcon,
  XIcon,
} from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import {
  formatHostScheduleSummary,
  type DiffHunk,
  type LinkedPr,
  type SubagentSummary,
} from "../../../../packages/session-client/src/index.ts";
import { Markdown } from "../chat/Markdown.tsx";
import type { MarkdownContext } from "../chat/markdown-pipeline.ts";
import { clockTime } from "../chat/timeline-model.ts";
import {
  Button,
  cn,
  DetailPane,
  DiffStatLabel,
  PULL_REQUEST_STATE_PRESENTATION,
  StatusPill,
  ThreadDetailsTasks,
  type StatusTone,
} from "../kit/index.ts";
import { EXTERNAL_LINK_REL, EXTERNAL_LINK_TARGET, handleExternalLinkClick } from "../shell/external-link.ts";
import type { DesktopAuthoritativeClaim } from "../desktop-bridge.ts";
import { DevicePanel, type DesktopDeviceBridgePort } from "./DevicePanel.tsx";
import { DiffViewer } from "./DiffViewer.tsx";
import { PreviewPanel, type DesktopPreviewBridgePort } from "./PreviewPanel.tsx";
import {
  filterWorkLogItems,
  formatHostThreadKindBadge,
  normalizeLinkedPrs,
  readAgentInspectorTab,
  sanitizeDisplayText,
  summarizeDiffHunks,
  writeAgentInspectorTab,
  type ActivityFilterCategory,
  type AgentInspectorTab,
  type AgentThreadDetailsModel,
  type ThreadCheckpointSummary,
  type TurnWorkItem,
} from "./model.ts";

export const AGENT_DM_INSPECTOR_STORAGE_KEY = "commonswarm.agent-dm.inspector";

function subagentTone(state: SubagentSummary["state"]): StatusTone {
  switch (state) {
    case "working":
      return "working";
    case "waiting":
    case "error":
      return "needs-you";
    case "ready":
      return "brand";
    default:
      return "idle";
  }
}

function prStateTone(state: LinkedPr["state"]): StatusTone {
  switch (state) {
    case "open":
      return "working";
    case "merged":
      return "brand";
    default:
      return "idle";
  }
}

function checksTone(checksState: string | null): StatusTone {
  if (!checksState) return "idle";
  const lower = checksState.toLowerCase();
  if (lower.includes("pass") || lower === "success" || lower === "green") return "working";
  if (lower.includes("fail") || lower === "error") return "needs-you";
  return "idle";
}

function checkpointTone(status: ThreadCheckpointSummary["status"]): StatusTone {
  switch (status) {
    case "ready":
      return "working";
    case "error":
      return "needs-you";
    default:
      return "idle";
  }
}

function InspectorSection({
  title,
  count,
  defaultOpen = true,
  children,
}: {
  readonly title: string;
  readonly count?: number;
  readonly defaultOpen?: boolean;
  readonly children: ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <section data-slot="agent-inspector-section">
      <button
        type="button"
        data-slot="agent-inspector-section-toggle"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
      >
        {open ? (
          <ChevronDownIcon className="size-3.5 text-ink-muted" aria-hidden="true" />
        ) : (
          <ChevronRightIcon className="size-3.5 text-ink-muted" aria-hidden="true" />
        )}
        <span>{title}</span>
        {count !== undefined && count > 0 ? (
          <span data-slot="agent-inspector-count">{count}</span>
        ) : null}
      </button>
      {open ? <div data-slot="agent-inspector-section-body">{children}</div> : null}
    </section>
  );
}

function CheckpointRow({ checkpoint }: { readonly checkpoint: ThreadCheckpointSummary }) {
  const [expanded, setExpanded] = useState(false);
  const label = checkpoint.runOrdinal != null ? `Run #${checkpoint.runOrdinal}` : "Checkpoint";
  return (
    <li data-slot="agent-checkpoint-item">
      <button
        type="button"
        data-slot="agent-checkpoint-head"
        aria-expanded={expanded}
        onClick={() => setExpanded((prev) => !prev)}
      >
        {checkpoint.files.length > 0 ? (
          expanded ? (
            <ChevronDownIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
          ) : (
            <ChevronRightIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
          )
        ) : (
          <HistoryIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
        )}
        <span data-slot="agent-checkpoint-label" title={checkpoint.id}>{label}</span>
        <StatusPill tone={checkpointTone(checkpoint.status)}>{checkpoint.status}</StatusPill>
        <span data-slot="agent-checkpoint-meta">
          {checkpoint.fileCount} {checkpoint.fileCount === 1 ? "file" : "files"}
        </span>
        <DiffStatLabel layout="inline" additions={checkpoint.additions} deletions={checkpoint.deletions} />
      </button>
      {expanded && checkpoint.files.length > 0 ? (
        <ul data-slot="agent-checkpoint-files">
          {checkpoint.files.map((file) => (
            <li key={`${checkpoint.id}:${file.path}`} data-slot="agent-checkpoint-file">
              <span data-slot="agent-checkpoint-file-path" title={file.path}>
                {file.path}
              </span>
              <DiffStatLabel layout="inline" additions={file.additions} deletions={file.deletions} />
            </li>
          ))}
        </ul>
      ) : null}
    </li>
  );
}

export interface InspectorThreadActions {
  readonly busy: boolean;
  readonly canFork: boolean;
  readonly canHandoff?: boolean;
  readonly canArchive: boolean;
  readonly onRename: () => void;
  readonly onFork: () => Promise<void> | void;
  readonly onHandoff?: () => void;
  readonly onTogglePin: () => Promise<void> | void;
  readonly onToggleSettle: () => Promise<void> | void;
  readonly onArchive: () => Promise<void> | void;
}

export interface InspectorPaneProps {
  readonly details?: AgentThreadDetailsModel | null;
  readonly workLog?: readonly TurnWorkItem[];
  readonly subagents: readonly SubagentSummary[];
  readonly diffHunks: readonly DiffHunk[];
  readonly linkedPrs: readonly LinkedPr[];
  readonly canMutate: boolean;
  readonly activeTab?: AgentInspectorTab;
  readonly onSelectTab?: (tab: AgentInspectorTab) => void;
  readonly markdownContext?: MarkdownContext;
  readonly onOpenBrainTopic?: (topic: string) => void;
  readonly threadActions?: InspectorThreadActions | null;
  readonly onLoadTurnItem?: ((activityId: string) => Promise<void>) | null;
  readonly onCancelSubagent: (subagentId: string) => Promise<void>;
  readonly onOpenSubagentThread?: ((childThreadId: string) => Promise<void> | void) | null;
  readonly onTogglePrWatch?: ((
    pr: Pick<LinkedPr, "host" | "repository" | "number"> & { readonly url?: string },
    watching: boolean,
  ) => Promise<void>) | null;
  readonly desktopPanels?: {
    readonly threadId: string;
    readonly context: DesktopAuthoritativeClaim;
    readonly bridge: DesktopPreviewBridgePort & DesktopDeviceBridgePort;
  } | null;
  readonly onClose: () => void;
}

const EMPTY_MARKDOWN_CONTEXT: MarkdownContext = { brainTopics: [] };

/**
 * 3rd-column resizable thread-details and inspector right panel mounted on shared `<DetailPane>`
 * (`commonswarm.agent-dm.inspector`).
 *
 * Tabs:
 * - Details: Thread metadata (project, repo, branch/worktree, model/mode, runs), quick actions,
 *   active Plan, Checkpoints, Linked Issues, and Schedules.
 * - Diffs: File-by-file unified diff viewer with +/- summary & filter.
 * - Activity: Live filterable tool/command/edit/reasoning log with stdout/stderr & full-output load.
 * - PRs: Linked pull requests (strict `https:` guard), CI checks, failed check summary, watch toggle.
 * - Agents: Active & recent subagents with child-thread navigation and owner cancel.
 */
export function InspectorPane({
  details = null,
  workLog = [],
  subagents,
  diffHunks,
  linkedPrs,
  canMutate,
  activeTab: controlledTab,
  onSelectTab,
  markdownContext = EMPTY_MARKDOWN_CONTEXT,
  onOpenBrainTopic,
  threadActions = null,
  onLoadTurnItem = null,
  onCancelSubagent,
  onOpenSubagentThread = null,
  onTogglePrWatch = null,
  desktopPanels = null,
  onClose,
}: InspectorPaneProps) {
  const [uncontrolledTab, setUncontrolledTab] = useState<AgentInspectorTab>(() => readAgentInspectorTab());
  const activeTab = controlledTab ?? uncontrolledTab;

  const selectTab = (next: AgentInspectorTab) => {
    if (onSelectTab) {
      onSelectTab(next);
    } else {
      setUncontrolledTab(next);
      writeAgentInspectorTab(next);
    }
  };

  const [activityFilter, setActivityFilter] = useState<ActivityFilterCategory>("all");
  const [expandedActivities, setExpandedActivities] = useState<Readonly<Record<string, boolean>>>({});
  const [loadingActivityId, setLoadingActivityId] = useState<string | null>(null);
  const [activityErrorById, setActivityErrorById] = useState<Readonly<Record<string, string>>>({});
  const [cancellingId, setCancellingId] = useState<string | null>(null);
  const [cancelError, setCancelError] = useState<string | null>(null);
  const [togglingPrKey, setTogglingPrKey] = useState<string | null>(null);
  const [prWatchError, setPrWatchError] = useState<string | null>(null);

  const normalizedPrs = useMemo(() => normalizeLinkedPrs(linkedPrs), [linkedPrs]);
  const diffStats = useMemo(() => summarizeDiffHunks(diffHunks), [diffHunks]);
  const filteredActivity = useMemo(
    () => filterWorkLogItems(workLog, activityFilter),
    [workLog, activityFilter],
  );
  const runningActivityCount = useMemo(
    () => workLog.filter((item) => item.status === "running").length,
    [workLog],
  );

  async function togglePrWatch(pr: (typeof normalizedPrs)[number]) {
    if (togglingPrKey || !canMutate || !onTogglePrWatch) return;
    setTogglingPrKey(pr.key);
    setPrWatchError(null);
    try {
      await onTogglePrWatch(
        {
          ...(pr.host ? { host: pr.host } : {}),
          repository: pr.repository,
          number: pr.number,
          ...(pr.safeUrl ? { url: pr.safeUrl } : {}),
        },
        !pr.watching,
      );
    } catch (err) {
      setPrWatchError(err instanceof Error ? err.message : "Could not update PR watch.");
    } finally {
      setTogglingPrKey(null);
    }
  }

  async function cancelSubagent(subagentId: string) {
    if (cancellingId || !canMutate) return;
    setCancellingId(subagentId);
    setCancelError(null);
    try {
      await onCancelSubagent(subagentId);
    } catch (err) {
      setCancelError(err instanceof Error ? err.message : "Could not cancel subagent.");
    } finally {
      setCancellingId(null);
    }
  }

  async function loadFullActivity(activityId: string) {
    if (!onLoadTurnItem || !canMutate || loadingActivityId) return;
    setLoadingActivityId(activityId);
    setActivityErrorById((prev) => {
      if (!(activityId in prev)) return prev;
      const next = { ...prev };
      delete next[activityId];
      return next;
    });
    try {
      await onLoadTurnItem(activityId);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Could not load output.";
      setActivityErrorById((prev) => ({ ...prev, [activityId]: sanitizeDisplayText(msg) }));
    } finally {
      setLoadingActivityId((prev) => (prev === activityId ? null : prev));
    }
  }

  const kindBadge = details?.kind ? formatHostThreadKindBadge(details.kind) : null;

  return (
    <DetailPane
      slot="agent-inspector"
      resizeSlot="agent-inspector-resize"
      storageKey={AGENT_DM_INSPECTOR_STORAGE_KEY}
      aria-label="Thread details and inspector"
      resizeLabel="Resize thread panel"
      defaultWidth={400}
      minWidth={320}
      maxWidth={720}
      siblingMinWidth={360}
      mobileMode="overlay"
    >
      <header data-slot="agent-inspector-head">
        <Button
          tone="quiet"
          size="xs"
          iconOnly
          aria-label="Back to session"
          className="min-[900px]:hidden"
          onClick={onClose}
        >
          <ArrowLeftIcon className="size-4" aria-hidden="true" />
        </Button>

        <div data-slot="agent-inspector-tabs" role="tablist" aria-label="Thread panel views">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "details"}
            data-slot="agent-inspector-tab"
            data-inspector-tab="details"
            onClick={() => selectTab("details")}
          >
            <span>Details</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "diffs"}
            data-slot="agent-inspector-tab"
            data-inspector-tab="diffs"
            onClick={() => selectTab("diffs")}
          >
            <span>Diffs</span>
            {diffStats.fileCount > 0 ? (
              <span data-slot="agent-inspector-count">{diffStats.fileCount}</span>
            ) : null}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "activity"}
            data-slot="agent-inspector-tab"
            data-inspector-tab="activity"
            onClick={() => selectTab("activity")}
          >
            <span>Activity</span>
            {workLog.length > 0 ? (
              <span
                data-slot="agent-inspector-count"
                data-running={runningActivityCount > 0 ? "" : undefined}
              >
                {workLog.length}
              </span>
            ) : null}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "prs"}
            data-slot="agent-inspector-tab"
            data-inspector-tab="prs"
            onClick={() => selectTab("prs")}
          >
            <span>PRs</span>
            {normalizedPrs.length > 0 ? (
              <span data-slot="agent-inspector-count">{normalizedPrs.length}</span>
            ) : null}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "agents"}
            data-slot="agent-inspector-tab"
            data-inspector-tab="agents"
            onClick={() => selectTab("agents")}
          >
            <span>Agents</span>
            {subagents.length > 0 ? (
              <span data-slot="agent-inspector-count">{subagents.length}</span>
            ) : null}
          </button>
        </div>

        <Button
          tone="quiet"
          size="xs"
          iconOnly
          aria-label="Close inspector"
          className="max-[899px]:hidden"
          onClick={onClose}
        >
          <XIcon className="size-4" aria-hidden="true" />
        </Button>
      </header>

      <div data-slot="agent-inspector-body">
        {activeTab === "details" ? (
          <div data-slot="agent-inspector-panel" data-inspector-panel="details" role="tabpanel" aria-label="Thread details">
            <div data-slot="agent-stat-grid">
              <button
                type="button"
                data-slot="agent-stat-tile"
                onClick={() => selectTab("diffs")}
              >
                <FileDiffIcon className="size-3.5 text-ink-muted" aria-hidden="true" />
                <span data-slot="agent-stat-value">{diffStats.fileCount}</span>
                <span data-slot="agent-stat-label">Diffs</span>
              </button>
              <button
                type="button"
                data-slot="agent-stat-tile"
                onClick={() => selectTab("activity")}
              >
                <TerminalIcon className="size-3.5 text-ink-muted" aria-hidden="true" />
                <span data-slot="agent-stat-value">{workLog.length}</span>
                <span data-slot="agent-stat-label">Tools</span>
              </button>
              <button
                type="button"
                data-slot="agent-stat-tile"
                onClick={() => selectTab("prs")}
              >
                <GitPullRequestIcon className="size-3.5 text-ink-muted" aria-hidden="true" />
                <span data-slot="agent-stat-value">{normalizedPrs.length}</span>
                <span data-slot="agent-stat-label">PRs</span>
              </button>
              <button
                type="button"
                data-slot="agent-stat-tile"
                onClick={() => selectTab("agents")}
              >
                <BotIcon className="size-3.5 text-ink-muted" aria-hidden="true" />
                <span data-slot="agent-stat-value">{subagents.length}</span>
                <span data-slot="agent-stat-label">Subagents</span>
              </button>
            </div>

            {details ? (
              <section data-slot="agent-details-card" aria-label="Thread metadata">
                <div data-slot="agent-details-head">
                  <h3 data-slot="agent-details-title" title={details.title}>
                    {details.title}
                  </h3>
                  <div data-slot="agent-details-badges">
                    {kindBadge ? <span data-slot="agent-chip">{kindBadge}</span> : null}
                    {details.pinned ? <StatusPill tone="brand">Pinned</StatusPill> : null}
                    {details.settled ? <StatusPill tone="idle">Settled</StatusPill> : null}
                  </div>
                </div>

                <dl data-slot="agent-details-dl">
                  <div data-slot="agent-details-row">
                    <dt>Host</dt>
                    <dd>{details.hostLabel}</dd>
                  </div>
                  {details.projectTitle ? (
                    <div data-slot="agent-details-row">
                      <dt>Project</dt>
                      <dd data-slot="agent-details-inline">
                        <FolderGit2Icon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
                        <span>{details.projectTitle}</span>
                      </dd>
                    </div>
                  ) : null}
                  {details.branch ? (
                    <div data-slot="agent-details-row">
                      <dt>Branch</dt>
                      <dd data-slot="agent-details-mono" title={details.branch}>
                        <GitBranchIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
                        <span>{details.branch}</span>
                        {details.isWorktree ? <span data-slot="agent-chip">worktree</span> : null}
                      </dd>
                    </div>
                  ) : null}
                  {details.worktreePath ? (
                    <div data-slot="agent-details-row">
                      <dt>{details.isWorktree ? "Worktree" : "Directory"}</dt>
                      <dd data-slot="agent-details-path" title={details.worktreePath}>
                        {details.worktreePath}
                      </dd>
                    </div>
                  ) : details.workspaceRoot ? (
                    <div data-slot="agent-details-row">
                      <dt>Workspace</dt>
                      <dd data-slot="agent-details-path" title={details.workspaceRoot}>
                        {details.workspaceRoot}
                      </dd>
                    </div>
                  ) : null}
                  {details.provider && details.model ? (
                    <div data-slot="agent-details-row">
                      <dt>Model</dt>
                      <dd data-slot="agent-details-mono">
                        <span>
                          {details.provider} / {details.model}
                        </span>
                      </dd>
                    </div>
                  ) : null}
                  {details.runtimeMode || details.interactionMode || details.reasoningEffort ? (
                    <div data-slot="agent-details-row">
                      <dt>Mode</dt>
                      <dd data-slot="agent-details-badges">
                        {details.runtimeMode ? <span data-slot="agent-chip">{details.runtimeMode}</span> : null}
                        {details.interactionMode && details.interactionMode !== "default" ? (
                          <span data-slot="agent-chip">{details.interactionMode}</span>
                        ) : null}
                        {details.reasoningEffort ? (
                          <span data-slot="agent-chip">effort: {details.reasoningEffort}</span>
                        ) : null}
                      </dd>
                    </div>
                  ) : null}
                  {details.runSummary.totalRuns > 0 ? (
                    <div data-slot="agent-details-row">
                      <dt>Runs</dt>
                      <dd data-slot="agent-details-mono">
                        <span>
                          {details.runSummary.totalRuns}{" "}
                          {details.runSummary.totalRuns === 1 ? "run" : "runs"}
                          {details.runSummary.failedRuns > 0
                            ? ` · ${details.runSummary.failedRuns} failed`
                            : ""}
                        </span>
                      </dd>
                    </div>
                  ) : null}
                  {details.updatedAt ? (
                    <div data-slot="agent-details-row">
                      <dt>Updated</dt>
                      <dd>
                        <time dateTime={details.updatedAt}>{clockTime(details.updatedAt)}</time>
                      </dd>
                    </div>
                  ) : null}
                </dl>

                {threadActions && canMutate ? (
                  <div data-slot="agent-details-actions">
                    <Button
                      tone="secondary"
                      size="xs"
                      type="button"
                      disabled={threadActions.busy}
                      data-details-action="rename"
                      onClick={threadActions.onRename}
                    >
                      <PencilIcon className="size-3" aria-hidden="true" />
                      <span>Rename</span>
                    </Button>
                    {threadActions.canFork ? (
                      <Button
                        tone="secondary"
                        size="xs"
                        type="button"
                        disabled={threadActions.busy}
                        data-details-action="fork"
                        onClick={() => void threadActions.onFork()}
                      >
                        <GitForkIcon className="size-3" aria-hidden="true" />
                        <span>Fork</span>
                      </Button>
                    ) : null}
                    {threadActions.canHandoff && threadActions.onHandoff ? (
                      <Button
                        tone="secondary"
                        size="xs"
                        type="button"
                        disabled={threadActions.busy}
                        data-details-action="handoff"
                        onClick={threadActions.onHandoff}
                      >
                        <MonitorUpIcon className="size-3" aria-hidden="true" />
                        <span>Move machine</span>
                      </Button>
                    ) : null}
                    <Button
                      tone="quiet"
                      size="xs"
                      type="button"
                      disabled={threadActions.busy}
                      data-details-action="pin"
                      onClick={() => void threadActions.onTogglePin()}
                    >
                      <PinIcon className="size-3" aria-hidden="true" />
                      <span>{details.pinned ? "Unpin" : "Pin"}</span>
                    </Button>
                    <Button
                      tone="quiet"
                      size="xs"
                      type="button"
                      disabled={threadActions.busy}
                      data-details-action="settle"
                      onClick={() => void threadActions.onToggleSettle()}
                    >
                      <CheckCircle2Icon className="size-3" aria-hidden="true" />
                      <span>{details.settled ? "Reopen" : "Settle"}</span>
                    </Button>
                    {threadActions.canArchive ? (
                      <Button
                        tone="quiet"
                        size="xs"
                        type="button"
                        disabled={threadActions.busy}
                        data-details-action="archive"
                        onClick={() => void threadActions.onArchive()}
                      >
                        <ArchiveIcon className="size-3" aria-hidden="true" />
                        <span>Archive</span>
                      </Button>
                    ) : null}
                  </div>
                ) : null}
              </section>
            ) : null}

            {details?.plan ? (
              <InspectorSection
                title="Plan"
                count={details.plan.kind === "todo_list" ? details.plan.totalCount : undefined}
              >
                {details.plan.kind === "todo_list" ? (
                  <div data-slot="agent-plan-card">
                    <div data-slot="agent-plan-header">
                      <ListChecksIcon className="size-3.5 text-ink-muted" aria-hidden="true" />
                      <span>
                        {details.plan.completedCount}/{details.plan.totalCount} completed
                      </span>
                    </div>
                    <progress
                      data-slot="agent-plan-progress"
                      value={details.plan.completedCount}
                      max={details.plan.totalCount}
                      aria-label="Plan progress"
                    />
                    {details.plan.explanation ? (
                      <p data-slot="agent-plan-explanation">{details.plan.explanation}</p>
                    ) : null}
                    <ThreadDetailsTasks
                      plan={{
                        steps: details.plan.steps.map((step, idx) => ({
                          id: `${idx}:${step.step}`,
                          text: step.step,
                          status:
                            step.status === "in_progress"
                              ? "running"
                              : step.status === "completed"
                                ? "completed"
                                : "pending",
                        })),
                      }}
                      compact={false}
                    />
                  </div>
                ) : (
                  <div data-slot="agent-plan-card">
                    <Markdown
                      text={details.plan.markdown}
                      context={markdownContext}
                      mentions={null}
                      onOpenTopic={(topic) => onOpenBrainTopic?.(topic)}
                    />
                  </div>
                )}
              </InspectorSection>
            ) : null}

            {details && details.checkpoints.length > 0 ? (
              <InspectorSection title="Checkpoints" count={details.checkpoints.length}>
                <ul data-slot="agent-checkpoint-list">
                  {details.checkpoints.map((cp) => (
                    <CheckpointRow key={cp.id} checkpoint={cp} />
                  ))}
                </ul>
              </InspectorSection>
            ) : null}

            {details && details.linkedIssues.length > 0 ? (
              <InspectorSection title="Linked Issues" count={details.linkedIssues.length}>
                <ul data-slot="agent-issue-list">
                  {details.linkedIssues.map((issue) => (
                    <li key={issue.key} data-slot="agent-issue-row">
                      {issue.safeUrl ? (
                        <a
                          href={issue.safeUrl}
                          target={EXTERNAL_LINK_TARGET}
                          rel={EXTERNAL_LINK_REL}
                          data-slot="agent-pr-chip"
                          onClick={(event) => handleExternalLinkClick(event, issue.safeUrl)}
                        >
                          <CircleDotIcon className="size-3.5 shrink-0" aria-hidden="true" />
                          <span data-slot="agent-pr-label">
                            {issue.key}
                            {issue.title ? ` · ${issue.title}` : ""}
                          </span>
                          {issue.state ? <StatusPill tone="idle">{issue.state}</StatusPill> : null}
                          <ExternalLinkIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
                        </a>
                      ) : (
                        <span data-slot="agent-pr-chip" data-unsafe-url="">
                          <CircleDotIcon className="size-3.5 shrink-0" aria-hidden="true" />
                          <span data-slot="agent-pr-label">
                            {issue.key}
                            {issue.title ? ` · ${issue.title}` : ""}
                          </span>
                          {issue.state ? <StatusPill tone="idle">{issue.state}</StatusPill> : null}
                        </span>
                      )}
                    </li>
                  ))}
                </ul>
              </InspectorSection>
            ) : null}

            {details && details.schedules.length > 0 ? (
              <InspectorSection title="Schedules" count={details.schedules.length} defaultOpen={false}>
                <ul data-slot="agent-schedule-list">
                  {details.schedules.map((task) => (
                    <li key={task.id} data-slot="agent-schedule-row">
                      <div data-slot="agent-schedule-main">
                        <CalendarClockIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
                        <span data-slot="agent-schedule-title" title={sanitizeDisplayText(task.title)}>
                          {sanitizeDisplayText(task.title)}
                        </span>
                        <StatusPill tone={task.enabled ? "working" : "idle"}>
                          {task.enabled ? "On" : "Paused"}
                        </StatusPill>
                      </div>
                      <div data-slot="agent-schedule-meta">
                        <span>{formatHostScheduleSummary(task.schedule)}</span>
                      </div>
                    </li>
                  ))}
                </ul>
              </InspectorSection>
            ) : null}

            {desktopPanels ? (
              <>
                <InspectorSection title="Preview" defaultOpen={false}>
                  <PreviewPanel
                    threadId={desktopPanels.threadId}
                    context={desktopPanels.context}
                    bridge={desktopPanels.bridge}
                  />
                </InspectorSection>
                <InspectorSection title="Devices" defaultOpen={false}>
                  <DevicePanel
                    threadId={desktopPanels.threadId}
                    context={desktopPanels.context}
                    bridge={desktopPanels.bridge}
                  />
                </InspectorSection>
              </>
            ) : null}
          </div>
        ) : null}

        {activeTab === "diffs" ? (
          <div data-slot="agent-inspector-panel" data-inspector-panel="diffs" role="tabpanel" aria-label="Changed files">
            <DiffViewer diffHunks={diffHunks} />
          </div>
        ) : null}

        {activeTab === "activity" ? (
          <div data-slot="agent-inspector-panel" data-inspector-panel="activity" role="tabpanel" aria-label="Tool and command activity">
            {workLog.length > 3 ? (
              <div data-slot="scope-filter" role="group" aria-label="Filter activity by kind">
                {(
                  [
                    ["all", "All"],
                    ["commands", "Commands"],
                    ["edits", "Edits"],
                    ["tools", "Tools"],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    data-slot="scope-filter-chip"
                    aria-pressed={activityFilter === key}
                    onClick={() => setActivityFilter(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            ) : null}

            {filteredActivity.length === 0 ? (
              <p data-slot="agent-inspector-empty">
                {workLog.length === 0 ? "No tool activity yet" : "No matching activity"}
              </p>
            ) : (
              <ul data-slot="agent-activity-list">
                {filteredActivity.map((item) => {
                  const hasBody = Boolean(item.output || item.detail || item.bodyTruncated);
                  const expanded = Boolean(expandedActivities[item.activityId]);
                  const loadError = activityErrorById[item.activityId];
                  const loading = loadingActivityId === item.activityId;
                  return (
                    <li
                      key={item.activityId}
                      data-slot="agent-activity-item"
                      data-activity-status={item.status}
                    >
                      <button
                        type="button"
                        data-slot="agent-activity-head"
                        aria-expanded={hasBody ? expanded : undefined}
                        disabled={!hasBody}
                        onClick={() =>
                          setExpandedActivities((prev) => ({
                            ...prev,
                            [item.activityId]: !prev[item.activityId],
                          }))
                        }
                      >
                        {item.status === "running" ? (
                          <Loader2Icon className="size-3.5 shrink-0 animate-spin text-working" aria-hidden="true" />
                        ) : item.status === "failed" ? (
                          <XCircleIcon className="size-3.5 shrink-0 text-needs-you" aria-hidden="true" />
                        ) : item.status === "denied" ? (
                          <AlertTriangleIcon className="size-3.5 shrink-0 text-needs-you" aria-hidden="true" />
                        ) : (
                          <CheckCircle2Icon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
                        )}
                        <span data-slot="agent-worklog-kind">{item.label}</span>
                        {item.command ? (
                          <code data-slot="agent-worklog-cmd" title={item.command}>
                            {item.command}
                          </code>
                        ) : item.summary ? (
                          <span data-slot="agent-worklog-summary" title={item.summary}>
                            {item.summary}
                          </span>
                        ) : null}
                        {item.exitCode !== null ? (
                          <span
                            data-slot="agent-worklog-exit"
                            data-exit-ok={item.exitCode === 0 ? "" : undefined}
                          >
                            exit {item.exitCode}
                          </span>
                        ) : null}
                      </button>

                      {hasBody && expanded ? (
                        <div data-slot="agent-worklog-detail">
                          {item.detail ? <pre data-slot="agent-worklog-pre">{item.detail}</pre> : null}
                          {item.output ? <pre data-slot="agent-worklog-pre">{item.output}</pre> : null}
                          {item.bodyTruncated && onLoadTurnItem ? (
                            <div data-slot="agent-worklog-more">
                              <Button
                                tone="quiet"
                                size="xs"
                                type="button"
                                disabled={!canMutate || loading}
                                data-inspector-load-item={item.activityId}
                                onClick={() => void loadFullActivity(item.activityId)}
                              >
                                <WrenchIcon className="size-3" aria-hidden="true" />
                                <span>{loading ? "Loading…" : "Load full output"}</span>
                              </Button>
                            </div>
                          ) : null}
                          {loadError ? (
                            <p role="alert" data-slot="agent-request-error">
                              {loadError}
                            </p>
                          ) : null}
                        </div>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        ) : null}

        {activeTab === "prs" ? (
          <div data-slot="agent-inspector-panel" data-inspector-panel="prs" role="tabpanel" aria-label="Linked pull requests">
            {normalizedPrs.length === 0 ? (
              <p data-slot="agent-inspector-empty">No linked PRs</p>
            ) : (
              <ul data-slot="agent-pr-list">
                {normalizedPrs.map((pr) => {
                  const prPresentation =
                    PULL_REQUEST_STATE_PRESENTATION[
                      pr.state === "merged" || pr.state === "closed" ? pr.state : "open"
                    ];
                  const PrStateIcon = prPresentation.Icon;
                  return (
                  <li key={pr.key} data-slot="agent-pr-item">
                    <div data-slot="agent-pr-row">
                      {pr.safeUrl ? (
                        <a
                          href={pr.safeUrl}
                          target={EXTERNAL_LINK_TARGET}
                          rel={EXTERNAL_LINK_REL}
                          data-slot="agent-pr-chip"
                          data-pr-state={pr.state}
                          onClick={(event) => handleExternalLinkClick(event, pr.safeUrl)}
                        >
                          <PrStateIcon
                            className={cn("size-3.5 shrink-0", prPresentation.toneClassName)}
                            aria-hidden="true"
                          />
                          <span data-slot="agent-pr-label">
                            {pr.repository}#{pr.number}
                          </span>
                          <StatusPill tone={prStateTone(pr.state)}>{pr.state}</StatusPill>
                          <ExternalLinkIcon className="size-3 shrink-0 text-ink-muted" aria-hidden="true" />
                        </a>
                      ) : (
                        <span
                          data-slot="agent-pr-chip"
                          data-pr-state={pr.state}
                          data-unsafe-url=""
                        >
                          <PrStateIcon
                            className={cn("size-3.5 shrink-0", prPresentation.toneClassName)}
                            aria-hidden="true"
                          />
                          <span data-slot="agent-pr-label">
                            {pr.repository}#{pr.number}
                          </span>
                          <StatusPill tone={prStateTone(pr.state)}>{pr.state}</StatusPill>
                        </span>
                      )}
                      {pr.state === "open" && onTogglePrWatch ? (
                        <Button
                          tone={pr.watching ? "secondary" : "quiet"}
                          size="xs"
                          type="button"
                          disabled={!canMutate || togglingPrKey === pr.key}
                          aria-pressed={pr.watching}
                          data-toggle-pr-watch={pr.key}
                          onClick={() => void togglePrWatch(pr)}
                        >
                          <span>{pr.watching ? "Watching" : "Watch"}</span>
                        </Button>
                      ) : null}
                    </div>
                    {pr.title ? (
                      <p data-slot="agent-pr-title" title={pr.title}>
                        {pr.title}
                      </p>
                    ) : null}
                    {pr.checksState || pr.failedChecks.length > 0 ? (
                      <div data-slot="agent-pr-meta">
                        {pr.checksState ? (
                          <StatusPill tone={checksTone(pr.checksState)}>
                            CI: {pr.checksState}
                          </StatusPill>
                        ) : null}
                        {pr.failedChecks.length > 0 ? (
                          <span data-slot="agent-pr-failed" title={pr.failedChecks.join(", ")}>
                            {pr.failedChecks.length} failed
                          </span>
                        ) : null}
                      </div>
                    ) : null}
                  </li>
                  );
                })}
              </ul>
            )}
            {prWatchError ? (
              <p role="alert" data-slot="agent-request-error">
                {prWatchError}
              </p>
            ) : null}
          </div>
        ) : null}

        {activeTab === "agents" ? (
          <div data-slot="agent-inspector-panel" data-inspector-panel="agents" role="tabpanel" aria-label="Subagents">
            {subagents.length === 0 ? (
              <p data-slot="agent-inspector-empty">No active subagents</p>
            ) : (
              <ul data-slot="agent-subagent-list">
                {subagents.map((sub) => {
                  const active = sub.state === "working" || sub.state === "waiting";
                  const cancelling = cancellingId === sub.subagentId;
                  const displayLabel = sanitizeDisplayText(sub.title ?? sub.role);
                  const childThreadId = sub.childThreadId ?? null;
                  return (
                    <li
                      key={sub.subagentId}
                      data-slot="agent-subagent-row"
                      data-subagent-id={sub.subagentId}
                    >
                      <BotIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
                      <span data-slot="agent-subagent-role" title={displayLabel}>
                        {displayLabel}
                      </span>
                      <StatusPill tone={subagentTone(sub.state)}>{sub.state}</StatusPill>
                      {childThreadId && onOpenSubagentThread ? (
                        <Button
                          tone="quiet"
                          size="xs"
                          type="button"
                          aria-label={`Open ${displayLabel}`}
                          data-open-subagent-thread={childThreadId}
                          onClick={() => void onOpenSubagentThread(childThreadId)}
                        >
                          Open
                        </Button>
                      ) : null}
                      {active ? (
                        <Button
                          tone="quiet"
                          size="xs"
                          iconOnly
                          aria-label={`Cancel ${displayLabel}`}
                          disabled={!canMutate || cancelling}
                          data-cancel-subagent={sub.subagentId}
                          onClick={() => void cancelSubagent(sub.subagentId)}
                        >
                          <SquareIcon className="size-3" aria-hidden="true" />
                        </Button>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            )}
            {cancelError ? (
              <p role="alert" data-slot="agent-request-error">
                {cancelError}
              </p>
            ) : null}
          </div>
        ) : null}
      </div>
    </DetailPane>
  );
}
