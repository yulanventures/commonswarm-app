// Scoped presentations using verbatim mirrored upstream WorkLog, ThreadDetailsTasks,
// useTallEnoughToFold, MessageCopyButton, DiffStatLabel, and formatWorkspaceRelativePath.
import { type ReactNode, useEffect, useMemo, useState } from "react";
import {
  Button,
  DiffStatLabel,
  formatWorkspaceRelativePath,
  MessageCopyButton,
  ThreadDetailsTasks,
  useTallEnoughToFold,
  WorkLogBlock,
  WorkLogButton,
  WorkLogDetails,
  WorkLogList,
} from "../../kit/index.ts";
import { AlertCircle, AlertTriangle, ChevronDown, ChevronRight, FileDiff, Image as ImageIcon, Info, Terminal, Wrench } from "lucide-react";
import type {
  OrchestrationV2ThreadProjection as Projection,
  OrchestrationV2TurnItem as Item,
} from "../../../../../packages/upstream-orchestration/src/index.ts";
import { createOrchestrationV2TurnItemVisibility } from "../../../../../packages/upstream-orchestration/src/index.ts";
import { restoreSnapshotBodies } from "../../../../../packages/upstream-orchestration/src/generated/shared/orchestrationV2DedupedBodies.ts";
import { copyTextToClipboard } from "../../shell/clipboard.ts";
import { classifyNativeTimelineItem, isBuiltInMcpServerName, type NativeTimelineTone } from "./timeline-item-status.ts";

type RenderText = (text: string) => ReactNode;

function MessageRow(
  { user, author, text, children }: { user: boolean; author: string; text: string; children: ReactNode },
) {
  const { ref, tallEnough } = useTallEnoughToFold(user);
  const [expanded, setExpanded] = useState(false);
  const folded = tallEnough && !expanded;
  return (
    <article className={user ? "group flex flex-col items-end gap-1" : "group relative min-w-0 px-1 py-0.5"}>
      <h3 className="sr-only select-none">{author}</h3>
      <div
        data-user-message-bubble={user ? "" : undefined}
        className={user
          ? "relative min-w-0 max-w-[80%] rounded-2xl bg-message p-3 text-message-foreground"
          : undefined}
      >
        <div
          className={folded ? "relative max-h-44 overflow-hidden" : undefined}
          data-user-message-fade={folded || undefined}
        >
          <div ref={ref}>{children}</div>
        </div>
        {tallEnough && (
          <Button
            size="xs"
            tone="quiet"
            aria-expanded={expanded}
            onClick={() =>
              setExpanded((value) => !value)}
          >
            {expanded ? "Show less" : "Show full message"}
          </Button>
        )}
      </div>
      <MessageCopyButton
        text={text}
        label="Copy message"
        size="icon-xs"
        variant="ghost"
        className="native-message-copy"
      />
    </article>
  );
}

function formatAttachmentBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function toneStatusClass(tone: NativeTimelineTone): string {
  if (tone === "error") return "text-danger font-medium";
  if (tone === "warning") return "text-needs-you font-medium";
  return "text-muted-foreground";
}

function toneIcon(tone: NativeTimelineTone, isNotice = false): ReactNode {
  if (tone === "error") return <AlertCircle size={14} className="text-danger" aria-hidden="true" />;
  if (tone === "warning") return <AlertTriangle size={14} className="text-needs-you" aria-hidden="true" />;
  if (isNotice) return <Info size={14} aria-hidden="true" />;
  return <Wrench size={14} aria-hidden="true" />;
}

export function ToolRow({ label, detail, icon, trailing, live, tone }: {
  label: string;
  detail?: ReactNode;
  icon?: ReactNode;
  trailing?: ReactNode;
  live?: boolean;
  tone?: NativeTimelineTone;
}) {
  const [open, setOpen] = useState(false);
  return (
    <WorkLogBlock>
      <WorkLogList>
        <div data-timeline-item-tone={tone ?? "neutral"}>
          <WorkLogButton
            label={label}
            icon={icon ?? <Wrench size={14} />}
            disabled={!detail}
            aria-expanded={detail ? open : undefined}
            onClick={() => setOpen((value) => !value)}
            trailing={
              <>{trailing}{detail && (open ? <ChevronDown size={14} /> : <ChevronRight size={14} />)}</>
            }
          />
          {open && detail && <WorkLogDetails followLive={live}>{detail}</WorkLogDetails>}
        </div>
      </WorkLogList>
    </WorkLogBlock>
  );
}

type ReadOutput = (id: string) => Promise<string>;
type OpenConnector = (serverName: string) => void;

/**
 * The one action under an MCP startup failure. A workspace connector links to its own row in
 * Settings. A built-in engine server, or a failure that names no server, has no row to open,
 * so the engine's reason can be copied instead.
 */
function McpFailureAction({ serverName, details, onOpenConnector }: {
  serverName: string | null;
  details: string;
  onOpenConnector?: OpenConnector | null;
}) {
  const [copied, setCopied] = useState(false);
  if (serverName && !isBuiltInMcpServerName(serverName) && onOpenConnector) {
    return (
      <Button
        size="xs"
        tone="quiet"
        type="button"
        data-open-connector={serverName}
        onClick={() => onOpenConnector(serverName)}
      >
        Open {serverName}
      </Button>
    );
  }
  return (
    <Button
      size="xs"
      tone="quiet"
      type="button"
      data-copy-mcp-failure=""
      onClick={() => {
        void copyTextToClipboard(details).then((ok) => setCopied(ok));
      }}
    >
      {copied ? "Copied" : "Copy details"}
    </Button>
  );
}

export function ToolOutput({ id, read }: { id: string; read: ReadOutput }) {
  const [text, setText] = useState<string>();
  useEffect(() => {
    let active = true;
    void read(id).then((value) => {
      if (active) setText(value || "No output");
    }, () => {
      if (active) setText("Tool output is unavailable.");
    });
    return () => {
      active = false;
    };
  }, [read, id]);
  return <pre>{text ?? "Loading output…"}</pre>;
}

function NativeItem(
  { item, renderText, openDiff, cwd, readOutput, onOpenConnector }: {
    item: Item;
    renderText: RenderText;
    openDiff: () => void;
    cwd?: string;
    readOutput: ReadOutput;
    onOpenConnector?: OpenConnector | null;
  },
) {
  switch (item.type) {
    case "proposed_plan":
      return (
        <section className="rounded-2xl border border-border/80 bg-card/70 p-4 sm:p-5">
          <h3 className="text-sm font-medium">Proposed plan</h3>
          <div className="mt-4">{renderText(item.markdown)}</div>
        </section>
      );
    case "todo_list":
      return <ThreadDetailsTasks plan={item} compact={false} />;
    case "file_change":
      return (
        <WorkLogButton
          icon={<FileDiff size={15} />}
          label={formatWorkspaceRelativePath(item.fileName, cwd)}
          onClick={openDiff}
          trailing={item.additions !== undefined && item.deletions !== undefined && (
            <DiffStatLabel layout="inline" additions={item.additions} deletions={item.deletions} />
          )}
        />
      );
    case "command_execution":
      return (
        <ToolRow
          label={item.input}
          icon={<Terminal size={15} />}
          live={item.status === "running"}
          trailing={<small>{item.exitCode == null ? item.status : "exit " + item.exitCode}</small>}
          detail={item.output ? <pre>{item.output}</pre> : <ToolOutput id={item.id} read={readOutput} />}
        />
      );
    case "checkpoint":
      return (
        <ToolRow
          label="Checkpoint"
          detail={item.files.length > 0 && item.files.map((file) => (
            <div key={file.path}>
              {file.path} <DiffStatLabel layout="inline" {...file} />
            </div>
          ))}
        />
      );
    case "reasoning":
      return <ToolRow label="Reasoning" detail={renderText(item.text)} live={item.streaming} />;
    case "dynamic_tool": {
      const toolTone: NativeTimelineTone = item.status === "failed" ? "error" : "neutral";
      return (
        <ToolRow
          label={item.toolName ?? "Tool"}
          tone={toolTone}
          icon={toolTone === "error" ? toneIcon("error") : undefined}
          trailing={<small className={toneStatusClass(toolTone)}>{item.status === "failed" ? "Failed" : item.status}</small>}
          detail={item.output == null
            ? <ToolOutput id={item.id} read={readOutput} />
            : (
              <pre>{typeof item.output === "string" ? item.output : JSON.stringify(item.output, null, 2)}</pre>
            )}
        />
      );
    }
    case "system_notice":
    case "error":
    case "notification":
    default: {
      const classified = classifyNativeTimelineItem(item);
      const isNoticeType = item.type === "system_notice" || item.type === "notification";
      const hasDetail = Boolean(classified.detailText || classified.helperNote);
      return (
        <ToolRow
          label={classified.label}
          tone={classified.tone}
          icon={toneIcon(classified.tone, isNoticeType)}
          trailing={classified.statusLabel ? (
            <small
              data-slot="timeline-status-badge"
              data-tone={classified.tone}
              className={toneStatusClass(classified.tone)}
            >
              {classified.statusLabel}
            </small>
          ) : undefined}
          detail={hasDetail ? (
            <div className="space-y-2 text-xs">
              {classified.detailText ? <pre className="whitespace-pre-wrap">{classified.detailText}</pre> : null}
              {classified.helperNote ? (
                <p className="text-muted-foreground" data-slot="timeline-helper-note">
                  {classified.helperNote}
                </p>
              ) : null}
              {classified.isMcpStartupFailure ? (
                <McpFailureAction
                  serverName={classified.serverName}
                  details={[classified.label, classified.detailText].filter(Boolean).join("\n")}
                  onOpenConnector={onOpenConnector}
                />
              ) : null}
            </div>
          ) : undefined}
        />
      );
    }
  }
}

export function ThreadTimeline({ projection, agent, renderText, openDiff, readOutput, onOpenConnector }: {
  projection: Projection;
  readOutput: ReadOutput;
  agent: string;
  renderText: RenderText;
  openDiff: (ordinal?: number) => void;
  onOpenConnector?: OpenConnector | null;
}) {
  const restored = useMemo(() => restoreSnapshotBodies(projection), [projection]);
  const ordinals = new Map(restored.runs.map((run) => [run.id, run.ordinal]));
  const cwd = restored.checkpointScopes.find((scope) => scope.kind === "root_run")?.cwd;
  const messages = new Map(restored.messages.map((message) => [message.id, message]));
  const visible = createOrchestrationV2TurnItemVisibility({
    runs: restored.runs,
    attempts: restored.attempts,
    items: restored.turnItems,
  });
  const items =
    (restored.visibleTurnItems.length ? restored.visibleTurnItems.map((row) => row.item) : restored.turnItems)
      .filter(visible);
  return (
    <div className="native-thread-timeline" aria-label="Thread timeline">
      {items.map((item) => {
        if (item.type === "user_message" || item.type === "assistant_message") {
          const user = item.type === "user_message";
          const text = item.text || messages.get(item.messageId)?.text || "";
          const attachments = item.attachments ?? [];
          return (
            <MessageRow key={item.id} text={text} user={user} author={user ? "You" : agent}>
              {text ? renderText(text) : null}
              {attachments.length > 0 ? (
                <div className="mt-1.5 flex flex-wrap gap-1.5" data-slot="native-message-attachments">
                  {attachments.map((att) => (
                    <span
                      key={att.id}
                      data-slot="native-message-attachment-chip"
                      className="inline-flex items-center gap-1 rounded-md border border-border/70 bg-background/60 px-2 py-0.5 text-xs text-foreground"
                    >
                      <ImageIcon size={12} aria-hidden="true" />
                      <span className="truncate max-w-48">{att.name}</span>
                      <span className="text-muted-foreground">{formatAttachmentBytes(att.sizeBytes)}</span>
                    </span>
                  ))}
                </div>
              ) : null}
            </MessageRow>
          );
        }
        return (
          <NativeItem
            key={item.id}
            item={item}
            renderText={renderText}
            readOutput={readOutput}
            cwd={cwd}
            openDiff={() => openDiff(item.runId ? ordinals.get(item.runId) : undefined)}
            onOpenConnector={onOpenConnector}
          />
        );
      })}
      {!restored.turnItems.length && !items.length && restored.messages.map((message) => (
        <MessageRow
          key={message.id}
          text={message.text}
          user={message.role === "user"}
          author={message.role === "user" ? "You" : message.role === "assistant" ? agent : "System"}
        >
          {renderText(message.text)}
        </MessageRow>
      ))}
    </div>
  );
}
