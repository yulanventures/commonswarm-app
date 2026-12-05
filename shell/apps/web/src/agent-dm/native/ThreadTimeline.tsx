// Scoped presentations from the pinned TimelineUserMessageRow, TimelineAssistantRows and ProposedPlanCard.
import { type ReactNode, useEffect, useMemo, useState } from "react";
import { useTallEnoughToFold } from "./useTallEnoughToFold.ts";
import { copyTextToClipboard } from "../../shell/clipboard.ts";
import { Button } from "../../kit/index.ts";
import { CheckIcon, ChevronDown, ChevronRight, CopyIcon, FileDiff, Terminal, Wrench } from "lucide-react";
import type {
  OrchestrationV2ThreadProjection as Projection,
  OrchestrationV2TurnItem as Item,
} from "../../../../../packages/upstream-orchestration/src/index.ts";
import { createOrchestrationV2TurnItemVisibility } from "../../../../../packages/upstream-orchestration/src/index.ts";
import { restoreSnapshotBodies } from "../../../../../packages/upstream-orchestration/src/generated/shared/orchestrationV2DedupedBodies.ts";
import { ThreadDetailsTasks } from "./ThreadDetailsTasks.tsx";
import { WorkLogBlock, WorkLogButton, WorkLogDetails, WorkLogList } from "./WorkLog.tsx";
import { DiffStatLabel } from "./DiffStatLabel.tsx";

type RenderText = (text: string) => ReactNode;

function MessageRow(
  { user, author, text, children }: { user: boolean; author: string; text: string; children: ReactNode },
) {
  const { ref, tallEnough } = useTallEnoughToFold(user);
  const [expanded, setExpanded] = useState(false);
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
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
      <button
        type="button"
        className="native-message-copy"
        aria-label={copyState === "copied" ? "Copied" : "Copy message"}
        onClick={async () => setCopyState(await copyTextToClipboard(text) ? "copied" : "failed")}
      >
        {copyState === "copied" ? <CheckIcon size={12} /> : <CopyIcon size={12} />}
      </button>
      {copyState === "failed" && <small role="status">Could not copy message</small>}
    </article>
  );
}

export function ToolRow({ label, detail, icon, trailing, live }: {
  label: string;
  detail?: ReactNode;
  icon?: ReactNode;
  trailing?: ReactNode;
  live?: boolean;
}) {
  const [open, setOpen] = useState(false);
  return (
    <WorkLogBlock>
      <WorkLogList>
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
      </WorkLogList>
    </WorkLogBlock>
  );
}

type ReadOutput = (id: string) => Promise<string>;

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
  { item, renderText, openDiff, cwd, readOutput }: {
    item: Item;
    renderText: RenderText;
    openDiff: () => void;
    cwd?: string;
    readOutput: ReadOutput;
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
          label={cwd && item.fileName.startsWith(cwd + "/")
            ? item.fileName.slice(cwd.length + 1)
            : item.fileName}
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
    case "dynamic_tool":
      return (
        <ToolRow
          label={item.toolName ?? "Tool"}
          trailing={<small>{item.status}</small>}
          detail={item.output == null
            ? <ToolOutput id={item.id} read={readOutput} />
            : (
              <pre>{typeof item.output === "string" ? item.output : JSON.stringify(item.output, null, 2)}</pre>
            )}
        />
      );
    default:
      return (
        <ToolRow
          label={item.title ?? item.type.replaceAll("_", " ")}
          trailing={<small>{item.status}</small>}
        />
      );
  }
}

export function ThreadTimeline({ projection, agent, renderText, openDiff, readOutput }: {
  projection: Projection;
  readOutput: ReadOutput;
  agent: string;
  renderText: RenderText;
  openDiff: (ordinal?: number) => void;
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
          return (
            <MessageRow key={item.id} text={text} user={user} author={user ? "You" : agent}>
              {renderText(text)}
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
