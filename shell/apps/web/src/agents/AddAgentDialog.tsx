import { useEffect, useRef, useState } from "react";
import { ChevronRightIcon } from "lucide-react";
import {
  accountAgentKind,
  addNeedsDirectory,
  connectableHosts,
  hostRowStatus,
  settleAdd,
  type AccountAgent,
  type AgentAddQuestion,
  type AgentConnectQuestion,
  type AgentHostEntry,
} from "../../../../packages/runtime/src/index.ts";
import { Avatar, Button, Collapsible, CollapsiblePanel, CollapsibleTrigger, Dialog, DialogFooter, DialogHeader, DialogPanel, DialogPopup, DialogTitle } from "../kit/index.ts";
import { AcpAgentOnboardingView } from "./AcpAgentOnboardingView.tsx";
import { LOCAL_ACP_AGENT_CATALOG, type LocalAcpAgentKind } from "./acp-onboarding.ts";
import { ConnectAgentView } from "./ConnectAgentView.tsx";

export interface AddAgentDialogProps {
  readonly open: boolean;
  readonly onClose: () => void;
  /**
   * Open "add an agent". What comes back is bound to the account and the workspace that are
   * open at that moment, and reads and sends only while they still are.
   */
  readonly onBegin: () => AgentAddQuestion;
  /** An agent was added, or joined: read the workspace's agents again. */
  readonly onAdded: () => Promise<void>;
  /** Begin a watch for an agent connecting from its app, bound like `onBegin`. */
  readonly onBeginConnect: () => AgentConnectQuestion;
  readonly workspaceId?: string | null;
  readonly workspaceName: string | null;
  readonly email: string | null;
  /** The names of the agents here, for saying a typed name is taken. */
  readonly agentNames: readonly string[];
  /** This shell opens app links; the desktop shell does not. */
  readonly opensAppLinks: boolean;
  /** Optional local ACP kind to open directly (e.g. from an enrolled host header). */
  readonly initialAcpKind?: LocalAcpAgentKind | null;
  /** `"existing"` focuses on adding the viewer's own existing agents from other workspaces. */
  readonly mode?: "all" | "existing";
  /** Optional jump to launch a brand-new agent when no existing agents are available in `"existing"` mode. */
  readonly onLaunchNewAgent?: () => void;
}

/** One app in the list: its name, who makes it (or that it cannot be connected yet), and that it opens. */
function AppRow({ host, disabled, onOpen }: { readonly host: AgentHostEntry; readonly disabled: boolean; readonly onOpen: (host: AgentHostEntry) => void }) {
  const status = hostRowStatus(host);
  return (
    <li>
      <button type="button" data-slot="add-agent-app" data-app={host.id} disabled={disabled} onClick={() => onOpen(host)}>
        <span data-slot="add-agent-name">{host.name}</span>
        {/* Beside the name: who makes it, or, when it cannot be connected yet, that. One or the other. */}
        {status ? <span data-slot="add-agent-status">{status}</span> : <span data-slot="add-agent-kind">{host.maker}</span>}
        <ChevronRightIcon aria-hidden="true" data-slot="add-agent-opens" />
      </button>
    </li>
  );
}

interface Row {
  readonly status: "idle" | "adding" | "added";
  /** Why the last try did not add it. */
  readonly failed: string | null;
  /**
   * A press for this agent once ended with an outcome nobody knows. It stays so for as long as
   * the dialog is open: nothing read later tells what that request did, only what is true now.
   */
  readonly doubted: boolean;
}

/** One opening of the dialog: its bound question, and what is known so far. */
interface Opening {
  readonly bound: AgentAddQuestion;
  /** `asking`: nothing is said yet. `failed`: it could not be known, which is not "none". */
  readonly agents: "asking" | "failed" | readonly AccountAgent[];
  readonly rows: Readonly<Record<string, Row>>;
}

const IDLE: Row = { status: "idle", failed: null, doubted: false };

/**
 * Add one of the person's own agents to the open workspace (docs/slices/slice-3.md, part 3).
 * The list is the shared filter over the account directory; the server judges each add.
 */
export function AddAgentDialog({ open, onClose, onBegin, onAdded, onBeginConnect, workspaceId = null, workspaceName, email, agentNames, opensAppLinks, initialAcpKind = null, mode = "all", onLaunchNewAgent }: AddAgentDialogProps) {
  const [opening, setOpening] = useState<Opening | null>(null);
  /** The app whose view is open, or null for the list. */
  const [app, setApp] = useState<AgentHostEntry | null>(null);
  /** Local ACP onboarding flow (Hermes / OpenClaw), or null for the list. */
  const [acpKind, setAcpKind] = useState<LocalAcpAgentKind | null>(null);
  /** "More apps" stays as it was left while an app is visited, so its row is there to come back to. */
  const [moreOpen, setMoreOpen] = useState(false);
  /** The app last opened. Back at the list, focus returns to its row: the control that had it is gone. */
  const cameFrom = useRef<string | null>(null);
  const list = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (app) {
      cameFrom.current = `[data-app="${app.id}"]`;
      return;
    }
    if (acpKind) {
      cameFrom.current = `[data-acp-kind="${acpKind}"]`;
      return;
    }
    const row = cameFrom.current ? list.current?.querySelector<HTMLElement>(cameFrom.current) : null;
    cameFrom.current = null;
    row?.focus();
  }, [app, acpKind]);
  /** The question of the opening on screen. An answer for any other one is dropped. */
  const current = useRef<AgentAddQuestion | null>(null);

  const ask = (bound: AgentAddQuestion) => {
    current.current = bound;
    setOpening((was) => ({ bound, agents: "asking", rows: was?.bound === bound ? was.rows : {} }));
    const answered = (agents: Opening["agents"]) => setOpening((now) => (now && now.bound === bound && current.current === bound ? { ...now, agents } : now));
    bound.list().then(
      (agents) => answered(agents),
      () => answered("failed"),
    );
  };

  // Each time the dialog opens it asks again, as a new question. Closed, it keeps nothing.
  useEffect(() => {
    if (!open) {
      current.current = null;
      setOpening(null);
      setApp(null);
      setAcpKind(null);
      setMoreOpen(false);
      cameFrom.current = null;
      return;
    }
    setAcpKind(initialAcpKind);
    ask(onBegin());
    // `onBegin` is the caller's and may change identity; the dialog asks once per opening.
  }, [open, initialAcpKind]); // eslint-disable-line react-hooks/exhaustive-deps

  const setRow = (bound: AgentAddQuestion, id: string, row: Row) =>
    setOpening((now) => (now && now.bound === bound ? { ...now, rows: { ...now.rows, [id]: row } } : now));

  const add = async (agent: AccountAgent) => {
    const bound = opening?.bound;
    if (!bound) return;
    const doubted = (opening?.rows[agent.id] ?? IDLE).doubted;
    setRow(bound, agent.id, { status: "adding", failed: null, doubted });
    const added = () => {
      setRow(bound, agent.id, { status: "added", failed: null, doubted });
      void onAdded().catch(() => {});
    };
    try {
      await bound.add(agent.id);
      added();
    } catch (error) {
      // Its account or workspace is no longer the open one: it sent nothing, and the page resets.
      if (!bound.isCurrent()) return;
      // Whether the directory can settle it, and what is said after, is one rule (`settleAdd`).
      // Only the directory showing the agent in this workspace, live, means it is here. That it
      // is no longer offered proves nothing: a removed agent is not offered either. And once an
      // outcome for this agent was not known, no later refusal is said as "nothing changed".
      // Add is offered again under the same request id.
      const seen = addNeedsDirectory(error, doubted) ? await bound.membership(agent.id).catch(() => "unknown" as const) : null;
      if (!bound.isCurrent()) return;
      const settled = settleAdd(error, doubted, seen);
      if (settled.added) return added();
      setRow(bound, agent.id, { status: "idle", failed: settled.message, doubted: doubted || settled.unknown });
    }
  };

  const agents = opening?.agents ?? "asking";
  const busy = opening ? Object.values(opening.rows).some((row) => row.status === "adding") : false;
  const apps = connectableHosts();
  const existingOnly = mode === "existing";
  const activeWorkspaceCount = (agent: AccountAgent): number =>
    agent.workspaces.filter((w) => w.revokedAt === null && w.archivedAt === null).length;
  if (acpKind) {
    return (
      <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
        <DialogPopup showCloseButton={false} data-add-agent="acp">
          <AcpAgentOnboardingView
            key={acpKind}
            kind={acpKind}
            workspaceId={workspaceId}
            workspaceName={workspaceName}
            agentNames={agentNames}
            onBeginConnect={onBeginConnect}
            onJoined={onAdded}
            onBack={() => setAcpKind(null)}
            onDone={onClose}
          />
        </DialogPopup>
      </Dialog>
    );
  }
  if (app) {
    return (
      <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
        <DialogPopup showCloseButton={false} data-add-agent="app">
          <ConnectAgentView
            key={app.id}
            host={app}
            workspaceName={workspaceName}
            email={email}
            agentNames={agentNames}
            opensAppLinks={opensAppLinks}
            onBeginConnect={onBeginConnect}
            onJoined={onAdded}
            onBack={() => setApp(null)}
            onDone={onClose}
          />
        </DialogPopup>
      </Dialog>
    );
  }
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        // An add that is out cannot be walked away from: it would land with nobody told.
        if (!next && !busy) onClose();
      }}
    >
      <DialogPopup showCloseButton={false} data-add-agent={typeof agents === "string" ? agents : agents.length === 0 ? "none" : "list"} data-add-agent-mode={mode}>
        <DialogHeader>
          <DialogTitle>{existingOnly ? "Add existing agent" : "Add an agent"}</DialogTitle>
        </DialogHeader>
        <DialogPanel scrollFade={false}>
          <div data-slot="add-agent-body" ref={list}>
            {agents === "asking" ? null : agents === "failed" ? (
              <p role="alert" data-slot="add-agent-note" data-failed="">
                Your agents did not load
                <Button tone="secondary" size="sm" onClick={() => opening && ask(opening.bound)}>
                  Try again
                </Button>
              </p>
            ) : agents.length === 0 ? (
              existingOnly ? (
                <div data-slot="add-agent-empty">
                  <p data-slot="add-agent-note">No other owned agents to add here.</p>
                  {onLaunchNewAgent ? (
                    <Button
                      tone="secondary"
                      size="sm"
                      disabled={busy}
                      onClick={() => {
                        onClose();
                        onLaunchNewAgent();
                      }}
                    >
                      New agent
                    </Button>
                  ) : null}
                </div>
              ) : null
            ) : (
              <>
                <p data-slot="add-agent-shared-disclosure">
                  Shared across workspaces: this agent&apos;s thread can access all workspaces you grant it.
                </p>
                <ul data-slot="add-agent-rows">
                  {agents.map((agent) => {
                    const row = opening?.rows[agent.id] ?? IDLE;
                    const wsCount = activeWorkspaceCount(agent);
                    const wsLabel = wsCount === 1 ? "1 workspace" : `${wsCount} workspaces`;
                    return (
                      <li key={agent.id} data-slot="add-agent-row" data-status={row.status}>
                        <Avatar id={agent.id} name={agent.name} size="xs" shape="tile" />
                        <span data-slot="add-agent-name">{agent.name}</span>
                        <span data-slot="add-agent-kind">
                          {accountAgentKind(agent)} ({wsLabel})
                        </span>
                        {row.status === "added" ? (
                          <span data-slot="add-agent-done">Added</span>
                        ) : (
                          <Button tone="secondary" size="sm" disabled={row.status === "adding"} aria-label={`Add ${agent.name}`} onClick={() => void add(agent)}>
                            Add
                          </Button>
                        )}
                        {row.failed ? (
                          <p role="alert" data-slot="add-agent-failed">
                            {row.failed}
                          </p>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              </>
            )}
            {/* The apps an agent can be connected from. Shown once the read of the person's own
                agents has answered, either way, so the list does not move under the pointer. */}
            {agents === "asking" || existingOnly ? null : (
              <ul data-slot="add-agent-apps">
                {apps.primary.map((host) => (
                  <AppRow key={host.id} host={host} disabled={busy} onOpen={setApp} />
                ))}
                {LOCAL_ACP_AGENT_CATALOG.map((spec) => (
                  <li key={spec.kind}>
                    <button
                      type="button"
                      data-slot="add-agent-app"
                      data-acp-kind={spec.kind}
                      disabled={busy}
                      onClick={() => setAcpKind(spec.kind)}
                    >
                      <span data-slot="add-agent-name">{spec.name}</span>
                      <span data-slot="add-agent-kind">{spec.subtitle}</span>
                      <ChevronRightIcon aria-hidden="true" data-slot="add-agent-opens" />
                    </button>
                  </li>
                ))}
                <li>
                  <Collapsible open={moreOpen} onOpenChange={setMoreOpen}>
                    <CollapsibleTrigger data-opens="more">More apps</CollapsibleTrigger>
                    <CollapsiblePanel>
                      <ul data-slot="add-agent-apps">
                        {apps.more.map((host) => (
                          <AppRow key={host.id} host={host} disabled={busy} onOpen={setApp} />
                        ))}
                      </ul>
                    </CollapsiblePanel>
                  </Collapsible>
                </li>
              </ul>
            )}
          </div>
        </DialogPanel>
        <DialogFooter variant="bare">
          <Button tone="quiet" disabled={busy} onClick={onClose}>
            Done
          </Button>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
