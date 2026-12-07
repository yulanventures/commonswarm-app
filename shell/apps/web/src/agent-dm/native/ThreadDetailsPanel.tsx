// Inline ThreadDetailsCard presentation using verbatim mirrored upstream ThreadDetailsSection,
// ThreadDetailsTasks, WorkLogButton, DiffStatLabel, MiddleTruncate, and PULL_REQUEST_STATE_PRESENTATION.
import { lazy, Suspense, useMemo } from "react";
import { FileDiff, GitBranch, History, X } from "lucide-react";
import type { OrchestrationV2ThreadProjection as Projection } from "../../../../../packages/upstream-orchestration/src/index.ts";
import {
  Button,
  cn,
  DetailPane,
  DiffStatLabel,
  MiddleTruncate,
  PULL_REQUEST_STATE_PRESENTATION,
  ThreadDetailsSection,
  ThreadDetailsTasks,
  WorkLogButton,
} from "../../kit/index.ts";
import { EXTERNAL_LINK_REL, EXTERNAL_LINK_TARGET, handleExternalLinkClick } from "../../shell/external-link.ts";
import type { DesktopAuthoritativeClaim } from "../../desktop-bridge.ts";
import { DevicePanel, type DesktopDeviceBridgePort } from "../DevicePanel.tsx";
import { PreviewPanel, type DesktopPreviewBridgePort } from "../PreviewPanel.tsx";
import { ToolOutput, ToolRow } from "./ThreadTimeline.tsx";
import { deriveStatePatchFromNativeProjection } from "../../../../../packages/session-client/src/index.ts";
import { type AgentInspectorTab, normalizeLinkedPrs, projectToolActivitiesToWorkLog } from "../model.ts";

const ThreadChanges = lazy(() => import("./ThreadChanges.tsx"));

export function ThreadDetailsPanel(
  { projection, readDiff, readOutput, checkpointOrdinal, tab, select, close, desktopPanels = null }: {
    projection?: Projection;
    checkpointOrdinal?: number;
    readOutput?: (id: string) => Promise<string>;
    readDiff?: import("./ThreadChanges.tsx").ReadCheckpointDiff;
    tab: AgentInspectorTab;
    select: (tab: AgentInspectorTab) => void;
    close: () => void;
    desktopPanels?: {
      readonly threadId: string;
      readonly context: DesktopAuthoritativeClaim;
      readonly bridge: DesktopPreviewBridgePort & DesktopDeviceBridgePort;
    } | null;
  },
) {
  const state = useMemo(() => projection && deriveStatePatchFromNativeProjection(projection, ""), [
    projection,
  ]);
  const tasks = projection?.turnItems.findLast((item) => item.type === "todo_list");
  return (
    <DetailPane
      slot="agent-inspector"
      storageKey="commonswarm.agent-dm.inspector"
      aria-label="Thread details and inspector"
      resizeLabel="Resize thread panel"
      defaultWidth={400}
      minWidth={320}
      maxWidth={720}
      siblingMinWidth={360}
      mobileMode="overlay"
    >
      <header data-slot="agent-inspector-head">
        <div role="tablist" aria-label="Thread panel views" data-slot="agent-inspector-tabs">
          {(["details", "diffs", "activity", "prs", "agents"] as const).map((key) => (
            <button
              key={key}
              data-slot="agent-inspector-tab"
              role="tab"
              aria-selected={key === tab}
              onClick={() => select(key)}
            >
              {{
                details: "Details",
                diffs: "Diffs",
                activity: "Activity",
                prs: "PRs",
                agents: "Agents",
              }[key]}
            </button>
          ))}
        </div>
        <Button iconOnly size="xs" tone="quiet" aria-label="Close inspector" onClick={close}>
          <X size={15} />
        </Button>
      </header>
      <div className="native-thread-panel" role="tabpanel" aria-label={tab}>
        {!projection || !state || !readDiff
          ? <p role="status">Connecting to thread…</p>
          : tab === "diffs"
          ? (
            <Suspense fallback={<p>Loading changes…</p>}>
              <ThreadChanges
                key={checkpointOrdinal}
                initialOrdinal={checkpointOrdinal}
                projection={projection}
                readDiff={readDiff}
              />
            </Suspense>
          )
          : tab === "details"
          ? (
            <div data-thread-details-card className="dropdown-glass isolate grid overflow-hidden rounded-2xl">
              <ThreadDetailsSection headingId="native-thread-detail-title" title={projection.thread.title}>
                <div className="grid gap-3 px-2.5">
                  <p>{projection.thread.modelSelection.model} · {projection.thread.runtimeMode}</p>
                  {projection.thread.branch && (
                    <p className="flex min-w-0 items-center gap-1.5">
                      <GitBranch size={14} className="shrink-0" />
                      <MiddleTruncate value={projection.thread.branch} className="min-w-0 flex-1 font-mono text-xs" />
                    </p>
                  )}
                  <WorkLogButton
                    icon={<FileDiff size={15} />}
                    label="Changes"
                    trailing={state.diffHunks.length}
                    onClick={() => select("diffs")}
                  />
                </div>
              </ThreadDetailsSection>
              {tasks && <ThreadDetailsTasks plan={tasks} compact={false} />}
              <ThreadDetailsSection headingId="native-checkpoints" title="Checkpoints">
                {projection.checkpoints.map((cp) => (
                  <ToolRow
                    key={cp.id}
                    icon={<History size={14} />}
                    label={cp.appRunOrdinal == null ? "Checkpoint" : "Run #" + cp.appRunOrdinal}
                    trailing={<small>{cp.status}</small>}
                    detail={cp.files.length > 0 && cp.files.map((file) => (
                      <div key={file.path}>
                        {file.path} <DiffStatLabel {...file} />
                      </div>
                    ))}
                  />
                ))}
              </ThreadDetailsSection>
              {desktopPanels ? (
                <>
                  <ThreadDetailsSection headingId="native-desktop-preview" title="Preview">
                    <div className="px-2.5">
                      <PreviewPanel
                        threadId={desktopPanels.threadId}
                        context={desktopPanels.context}
                        bridge={desktopPanels.bridge}
                      />
                    </div>
                  </ThreadDetailsSection>
                  <ThreadDetailsSection headingId="native-desktop-devices" title="Devices">
                    <div className="px-2.5">
                      <DevicePanel
                        threadId={desktopPanels.threadId}
                        context={desktopPanels.context}
                        bridge={desktopPanels.bridge}
                      />
                    </div>
                  </ThreadDetailsSection>
                </>
              ) : null}
            </div>
          )
          : tab === "activity"
          ? (state.toolActivities.length
            ? projectToolActivitiesToWorkLog(state.toolActivities).map((item) => (
              <ToolRow
                key={item.activityId}
                label={item.command ?? item.summary ?? item.label}
                trailing={item.status}
                detail={item.output || item.detail
                  ? <pre>{item.output ?? item.detail}</pre>
                  : (item.command || item.bodyTruncated) && readOutput
                  ? <ToolOutput id={item.activityId} read={readOutput} />
                  : undefined}
              />
            ))
            : <p>No tool activity</p>)
          : tab === "prs"
          ? (state.linkedPrs.length
            ? normalizeLinkedPrs(state.linkedPrs).map((pr) => {
              const presentation =
                PULL_REQUEST_STATE_PRESENTATION[
                  pr.state === "merged" || pr.state === "closed" ? pr.state : "open"
                ];
              const StateIcon = presentation.Icon;
              return (
                <section key={pr.key} className="p-2">
                  <div className="flex items-center gap-1.5">
                    <StateIcon className={cn("size-3.5 shrink-0", presentation.toneClassName)} aria-hidden="true" />
                    {pr.safeUrl
                      ? (
                        <a
                          href={pr.safeUrl}
                          target={EXTERNAL_LINK_TARGET}
                          rel={EXTERNAL_LINK_REL}
                          onClick={(event) => handleExternalLinkClick(event, pr.safeUrl)}
                        >
                          {pr.repository} #{pr.number}
                        </a>
                      )
                      : <span>{pr.repository} #{pr.number}</span>}
                  </div>
                  {pr.title && <p>{pr.title}</p>}
                  <small>{[pr.state, pr.checksState, pr.reviewDecision].filter(Boolean).join(" · ")}</small>
                </section>
              );
            })
            : <p>No linked pull requests</p>)
          : (state.subagents.length
            ? state.subagents.map((agent) => (
              <p key={agent.subagentId}>{agent.title ?? agent.role} · {agent.state}</p>
            ))
            : <p>No subagents</p>)}
      </div>
    </DetailPane>
  );
}
