import { EllipsisIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type { AgentSeatRecord, WorkspaceMemberRecord } from "../../../../packages/contracts/src/index.ts";
import {
  agentDoingTitle,
  agentLive,
  agentStatus,
  groupAgentsByOwner,
  mayManageAgent,
  renameRefusal,
  type AgentRemovalQuestion,
  type AgentRemovalScope,
  type AgentStatus,
  type AgentStatusIndicator,
  type WorkspaceOverview,
} from "../../../../packages/runtime/src/index.ts";
import {
  Avatar,
  BellIcon,
  Button,
  Input,
  Menu,
  MenuCheckboxItem,
  MenuItem,
  MenuPopup,
  MenuTrigger,
  WrenchIcon,
} from "../kit/index.ts";
import { StageNotice } from "../shell/AuthScreen.tsx";
import type { agentRosterDetail } from "./agent-channels.ts";
import { seatToolsError, seatToolsForAgent, type SeatToolsControls } from "./seat-tools.ts";
import { useAgentRemoval } from "./AgentRemoval.tsx";

export interface AgentsViewProps {
  readonly seatTools?: SeatToolsControls;
  /** Who is here: every agent of the workspace. */
  readonly roster: readonly AgentSeatRecord[];
  readonly detailFor?: (agent: AgentSeatRecord) => ReturnType<typeof agentRosterDetail>;
  /** The people here, or null when that list did not load: the agents are then listed under no one. */
  readonly members: readonly WorkspaceMemberRecord[] | null;
  /** What each is doing, or null when that read has not answered. */
  readonly overview: WorkspaceOverview | null;
  readonly viewerUserId: string | null;
  /** The live read failed. The rows say so one by one; this offers the read again. */
  readonly statusFailed: boolean;
  readonly onRetryStatus: () => void;
  /** Rejects with what the server answered when it refuses. */
  readonly onRenameAgent: (principalId: string, name: string) => Promise<void>;
  /** Read the agents again. */
  readonly onReload: () => Promise<void>;
  /** The open workspace's name, for the removal question. */
  readonly workspaceName: string | null;
  /**
   * Open a removal question for an agent. What comes back is bound to the account and the
   * workspace that are open at that moment, and can ask and send only while they still are.
   */
  readonly onBeginRemoval: (principalId: string) => AgentRemovalQuestion;
  /** Unified Stage 2 beacon + Stage 1 live status indicator resolver. */
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  /** Returns a click handler jumping straight to an agent's thread, or null. */
  readonly agentStatusActionFor?: (principalId: string) => (() => void) | null;
  /** Starts a native agent thread. */
  readonly onAddAgent?: () => void;
  readonly linkedAgentId?: string | null;
  readonly channelOnly?: (principalId: string) => boolean;
  /** Called once after cloud removal is confirmed (for archiving any bound engine thread). */
  readonly onAgentRemoved?: (removed: { readonly agent: AgentSeatRecord; readonly scope: AgentRemovalScope }) => void | Promise<void>;
}

/**
 * How often the rows are said again against the clock. A state is true as of a moment: a
 * listener "verified just now" stops being verified three minutes later whether or not a new
 * read arrives, and the shared status function says so when it is asked again.
 */
const CLOCK_TICK_MS = 5000;

/** The server's rule for an agent's name is 1 to 80 characters; the field allows no more. */
const AGENT_NAME_MAX = 80;

function AgentRow({ agent, linked, tools, detail, status, doing, mayManage, onRename, onReload, onAskRemove, onOpenThread, channelOnly }: {
  readonly agent: AgentSeatRecord;
  readonly tools: ReturnType<typeof seatToolsForAgent>;
  readonly detail: ReturnType<typeof agentRosterDetail> | undefined;
  /** Null when nothing is known about any agent's state: the page says that once, not per row. */
  readonly status: Pick<AgentStatus, "kind" | "indicator" | "attention" | "line"> | null;
  readonly doing: string | null;
  /** The server lets this reader rename and remove it: its owner, or an owner or admin here. */
  readonly mayManage: boolean;
  readonly onRename: (name: string) => Promise<void>;
  readonly onReload: () => Promise<void>;
  /** Open the removal question. The button that asked is passed so focus can return to it. */
  readonly onAskRemove: (opener: HTMLElement | null) => void;
  /** Opens the agent's thread when owned and bound to an enrolled host. */
  readonly onOpenThread: (() => void) | null;
  /** The host limits this thread to channels. */
  readonly channelOnly: boolean;
  readonly linked: boolean;
}) {
  const row = useRef<HTMLLIElement>(null);
  useEffect(() => {
    if (!linked || !row.current) return;
    row.current.focus({ preventScroll: true });
    row.current.scrollIntoView({ block: "nearest" });
  }, [linked]);
  const [changingTools, setChangingTools] = useState(false);
  const [toolsFailure, setToolsFailure] = useState<string | null>(null);
  const changeTools = async (enabled: boolean, wake = false) => {
    const control = wake ? tools?.wake : tools;
    if (!control || changingTools) return;
    setChangingTools(true);
    setToolsFailure(null);
    try {
      const code = await control.change(enabled);
      if (code) setToolsFailure(seatToolsError(code, wake));
    } finally {
      setChangingTools(false);
    }
  };
  const [renaming, setRenaming] = useState(false);
  const [name, setName] = useState(agent.name);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const draft = name.trim();
  const identity = [agent.name, ...(detail?.hosts.map((host) => host.label) ?? [])].join(" · ");

  const close = () => {
    setRenaming(false);
    setFailed(null);
    // Focus goes back to where the rename was opened from.
    requestAnimationFrame(() => opener.current?.focus());
  };

  // An answer nobody could read is settled by the list: when the row's name is the one that was
  // asked for, the rename happened.
  useEffect(() => {
    if (renaming && failed !== null && agent.name === draft) close();
  }, [agent.name]); // eslint-disable-line react-hooks/exhaustive-deps

  const save = async () => {
    if (!draft || draft === agent.name) return close();
    setBusy(true);
    setFailed(null);
    try {
      await onRename(draft);
      close();
      // Only the request is judged. Reading the list again is separate, and its failure is not
      // a rename that failed.
      void onReload().catch(() => {});
    } catch (error) {
      const refusal = renameRefusal(error);
      setFailed(refusal.message);
      if (!refusal.decided) void onReload().catch(() => {});
    } finally {
      setBusy(false);
    }
  };

  return (
    <li ref={row} tabIndex={-1} data-slot="agent-row" data-linked-agent={linked ? agent.principalId : undefined} data-status={status?.kind ?? "unknown"} data-attention={status?.attention ? "" : undefined}>
      <span data-slot="seat-indicator" data-shape={status?.indicator ?? "ring"} data-status={status?.kind ?? "unknown"} aria-hidden="true" />
      <Avatar id={agent.principalId} name={agent.name} size="xs" shape="tile" />
      {renaming ? (
        <form
          data-slot="agent-rename"
          onSubmit={(event) => {
            event.preventDefault();
            void save();
          }}
        >
          <Input
            aria-label={`Name for ${agent.name}`}
            aria-invalid={failed ? true : undefined}
            autoFocus
            maxLength={AGENT_NAME_MAX}
            value={name}
            disabled={busy}
            onChange={(event) => setName(event.currentTarget.value)}
            onKeyDown={(event) => {
              if (event.key === "Escape") close();
            }}
          />
          <Button tone="primary" size="sm" type="submit" disabled={busy || !draft}>
            Save
          </Button>
          <Button tone="quiet" size="sm" disabled={busy} onClick={close}>
            Cancel
          </Button>
          {failed ? (
            <p role="alert" data-slot="agent-rename-failed">
              {failed}
            </p>
          ) : null}
        </form>
      ) : (
        <>
          {onOpenThread ? (
            <button
              type="button"
              data-slot="agent-open-thread"
              data-open-agent-thread={agent.principalId}
              aria-label={identity}
              onClick={onOpenThread}
            >
              {agent.name}
            </button>
          ) : (
            <span data-slot="agent-name">{agent.name}</span>
          )}
          {tools?.checked && (
            <WrenchIcon role="img" aria-label="CommonSwarm tools on" className="size-3.5 shrink-0 text-accent-ink" />
          )}
          {tools?.wake?.checked && (
            <BellIcon role="img" aria-label="Wakes on your messages" className="size-3.5 shrink-0 text-accent-ink" />
          )}
          {mayManage ? (
            <Menu>
              <MenuTrigger render={<Button ref={opener} tone="quiet" size="xs" iconOnly aria-label={`Actions for ${identity}`} data-agent-actions="" />}>
                <EllipsisIcon />
              </MenuTrigger>
              <MenuPopup align="start">
                <MenuItem
                  onClick={() => {
                    setName(agent.name);
                    setRenaming(true);
                  }}
                >
                  Rename
                </MenuItem>
                {tools && (
                  <MenuCheckboxItem
                    checked={tools.checked}
                    disabled={changingTools}
                    onCheckedChange={enabled => changeTools(enabled)}
                    indicatorPlacement="end"
                    closeOnClick
                  >
                    CommonSwarm tools
                  </MenuCheckboxItem>
                )}
                {tools?.wake && (
                  <MenuCheckboxItem
                    checked={tools.wake.checked}
                    disabled={changingTools}
                    onCheckedChange={enabled => changeTools(enabled, true)}
                    indicatorPlacement="end"
                    closeOnClick
                  >
                    Wake on my messages
                  </MenuCheckboxItem>
                )}
                <MenuItem onClick={() => onAskRemove(opener.current)}>Remove</MenuItem>
              </MenuPopup>
            </Menu>
          ) : null}
          <span data-slot="agent-doing" title={doing ?? undefined}>
            {doing}
          </span>
          {channelOnly ? <span data-slot="agent-status">Channels only</span> : status?.line && onOpenThread ? (
            <button
              type="button"
              data-slot="agent-status"
              data-interactive=""
              aria-label={`Open ${agent.name}'s live thread (${status.line})`}
              onClick={onOpenThread}
            >
              {status.line}
            </button>
          ) : (
            <span data-slot="agent-status">{status?.line}</span>
          )}
          {toolsFailure && <p role="alert" data-slot="agent-tools-failed">{toolsFailure}</p>}
          {detail && (detail.hosts.length > 0 || detail.channels.length > 0) && (
            <span data-slot="agent-memberships">
              {detail.hosts.map((host) => (
                <span key={host.label}>{host.label} · {host.availability}</span>
              ))}
              {detail.channels.map((channel) => (
                <span key={channel.label} className={channel.lead ? "text-accent-ink" : "text-ink-muted"}>
                  {channel.label}
                </span>
              ))}
            </span>
          )}
        </>
      )}
    </li>
  );
}

/**
 * The agents of a workspace, grouped by the person who owns them, each with what it is doing
 * now. Who is here is the roster; the state of each is the server's, said in the repository's
 * shared status words (docs/slices/slice-3.md).
 */
export function AgentsView(props: AgentsViewProps) {
  const {
    roster,
    members,
    overview,
    viewerUserId,
    statusFailed,
    onRetryStatus,
    onRenameAgent,
    onReload,
    agentStatusFor,
    agentStatusActionFor,
  } = props;
  const pageRef = useRef<HTMLDivElement>(null);
  // Once the removed agent's row is gone, focus returns to the page.
  const { ask, returnFocus, dialog: removal } = useAgentRemoval({
    roster,
    onReload,
    onRemoved: props.onAgentRemoved,
    fallbackFocus: pageRef,
  });

  const [, setTick] = useState(0);
  useEffect(() => {
    const timer = window.setInterval(() => setTick((tick) => tick + 1), CLOCK_TICK_MS);
    return () => window.clearInterval(timer);
  }, []);
  // One clock reading for the page, so every row counts from the same moment.
  const now = Date.now();
  // The question is drawn whether or not there are rows left, at the same place in the tree: it
  // must not vanish with the last row and come back, still open, when an agent is next added.
  if (roster.length === 0) {
    return (
      <>
        <StageNotice
          title="No agents here yet"
          action={props.onAddAgent ? { label: "New agent", onSelect: props.onAddAgent } : undefined}
        />
        {removal}
      </>
    );
  }
  const groups = groupAgentsByOwner(roster, members, viewerUserId);

  const resolveRowStatus = (agent: AgentSeatRecord) => {
    const live = agentLive(overview, agent.principalId);
    const stage1 = overview ? agentStatus(live, now) : null;
    const stage2 = agentStatusFor?.(agent.principalId) ?? null;
    if (
      stage2 &&
      (!stage1 || stage2.kind !== stage1.kind || stage2.shape !== stage1.indicator)
    ) {
      return {
        kind: stage2.kind,
        indicator: stage2.shape,
        attention: stage2.attention,
        line: stage2.detail,
      };
    }
    return stage1;
  };

  return (
    <>
      <div ref={pageRef} tabIndex={-1} data-slot="agents" className="flex min-h-0 flex-1 flex-col overflow-y-auto outline-none">
        <div className="flex w-full max-w-waiting-max flex-col gap-5 px-3 pt-4 pb-6 md:px-pad-header">
          {props.onAddAgent ? (
            <div className="flex items-center justify-end">
              <Button tone="primary" size="sm" data-slot="agents-add-button" onClick={props.onAddAgent}>
                New agent
              </Button>
            </div>
          ) : null}
          {statusFailed ? (
            <p role="status" data-slot="agents-notice">
              Live status did not load
              <Button tone="secondary" size="sm" onClick={onRetryStatus}>
                Try again
              </Button>
            </p>
          ) : null}

          {groups.map((group) => {
            // An agent whose owner is not among the people is said to be so. When the people did
            // not load, nothing is said about owners at all.
            const owner = group.owner?.displayName ?? (members === null ? null : "Owner unavailable");
            return (
              <section key={group.owner?.userId ?? "unresolved"} data-slot="agent-group" aria-label={group.owner ? `${owner}'s agents` : (owner ?? "Agents")}>
                {owner ? (
                  <h3 data-slot="agent-owner">
                    {group.owner ? <Avatar id={group.owner.userId} name={owner} size="xs" /> : null}
                    <span data-slot="agent-owner-name">{owner}</span>
                    {group.owner?.isViewer ? <span data-slot="agent-owner-you">You</span> : null}
                  </h3>
                ) : null}
                <ul data-slot="agent-rows">
                  {group.agents.map((agent) => {
                    const live = agentLive(overview, agent.principalId);
                    return (
                      <AgentRow
                        key={agent.principalId}
                        agent={agent}
                        linked={agent.principalId === props.linkedAgentId}
                        tools={seatToolsForAgent(agent, viewerUserId, props.seatTools)}
                        detail={props.detailFor?.(agent)}
                        status={resolveRowStatus(agent)}
                        doing={agentDoingTitle(live)}
                        mayManage={mayManageAgent(agent, members ?? [], viewerUserId)}
                        onRename={(name) => onRenameAgent(agent.principalId, name)}
                        onReload={onReload}
                        onAskRemove={(opener) => {
                          returnFocus.current = opener;
                          ask(props.onBeginRemoval(agent.principalId), props.workspaceName, agent);
                        }}
                        channelOnly={props.channelOnly?.(agent.principalId) === true}
                        onOpenThread={agentStatusActionFor?.(agent.principalId) ?? null}
                      />
                    );
                  })}
                </ul>
              </section>
            );
          })}
        </div>
      </div>
      {removal}
    </>
  );
}
