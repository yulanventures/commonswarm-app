import { EllipsisIcon } from "lucide-react";
import { useEffect, useRef, useState, type RefObject } from "react";
import type { AgentSeatRecord, WorkspaceMemberRecord } from "../../../../packages/contracts/src/index.ts";
import {
  agentDoingTitle,
  agentLive,
  agentStatus,
  mayManageAgent,
  removalCopy,
  removalNeedsRoster,
  renameRefusal,
  settleRemoval,
  type AgentRemovalQuestion,
  type AgentRemovalScope,
  type AgentStatus,
  type AgentStatusIndicator,
  type WorkspaceOverview,
} from "../../../../packages/runtime/src/index.ts";
import type {
  AgentThreadBindingDescriptor,
  HostDeviceDescriptor,
  HostDeviceShellStore,
} from "../../../../packages/session-client/src/index.ts";
import {
  formatProviderDisplayName,
  groupAgentsByHostDevice,
  resolveHostDevicePresence,
  sanitizeDisplayText,
} from "../agent-dm/model.ts";
import { LocalProjectsSection, type LocalProjectActions } from "./LocalProjectsSection.tsx";
import { localHostDiagnostic, type DesktopLocalHostStatusSnapshot } from "./desktop-onboarding.ts";
import { HostSchedulesSection } from "./HostSchedulesSection.tsx";
import { HostThreadsSection } from "./HostThreadsSection.tsx";
import {
  Avatar,
  Button,
  Dialog,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  Input,
  Menu,
  MenuItem,
  MenuPopup,
  MenuTrigger,
} from "../kit/index.ts";
import { StageNotice } from "../shell/AuthScreen.tsx";

export interface AgentsViewProps {
  /** Who is here: every agent of the workspace. */
  readonly roster: readonly AgentSeatRecord[];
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
  /** Enrolled owner host devices for multi-host grouping (empty = classic owner-grouped layout). */
  readonly hostDevices?: readonly HostDeviceDescriptor[];
  /** Active owner agent thread bindings associating seats with host devices. */
  readonly agentBindings?: readonly AgentThreadBindingDescriptor[];
  /** Host Ed25519 SAS fingerprints keyed by lowercase deviceId. */
  readonly hostFingerprints?: Readonly<Record<string, string>>;
  /** Locally pinned Ed25519 SAS fingerprints keyed by lowercase deviceId. */
  readonly pinnedHostFingerprints?: Readonly<Record<string, string>>;
  /** False once local ControlKeyStore confirms this browser/desktop has no enrolled control key. */
  readonly hasLocalControlKey?: boolean;
  /** Opens Host & Control Key pairing in Settings. */
  readonly onOpenPairing?: ((deviceId?: string) => void) | null;
  /** Unified Stage 2 beacon + Stage 1 live status indicator resolver. */
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  /** Returns a click handler jumping straight to an agent's active live thread (or DM), or null. */
  readonly agentStatusActionFor?: (principalId: string) => (() => void) | null;
  /** Opens a bound owner agent's live `<AgentThreadView>` DM cleanly. */
  readonly onOpenAgentDm?: (principalId: string) => void;
  /** Opens guided local-host onboarding for Hermes or OpenClaw ACP agents. */
  readonly onAddAcpAgent?: (kind: "hermes" | "openclaw") => void;
  /** HostDeviceShellStore accessors for live host Schedules inside each host device group. */
  readonly getHostShellStore?: (deviceId: string) => HostDeviceShellStore | null;
  readonly acquireHostShell?: (deviceId: string) => HostDeviceShellStore | null;
  readonly releaseHostShell?: (deviceId: string) => void;
  /** Jumps directly to a scheduled task's bound host thread. */
  readonly onOpenHostThread?: (deviceId: string, threadId: string) => void;
  /** Opens the unified host launch dialog targeting `deviceId` to launch & bind a new agent. */
  readonly onLaunchAgentOnHost?: (deviceId: string) => void;
  readonly localHost?: DesktopLocalHostStatusSnapshot | null;
  readonly onConnectLocalHost?: () => void;
  readonly localProjects?: LocalProjectActions;
  /** Count of pending/incomplete remote agent launches per lowercase deviceId. */
  readonly pendingLaunchesByDevice?: Readonly<Record<string, number>>;
}

/**
 * One opened removal question. It lives at the page, not in the row, so that a regrouping or a
 * re-read of the list cannot drop it while a removal is out.
 */
interface RemovalQuestion {
  /** Which opening this is. A late answer for an earlier opening is dropped. */
  readonly opening: number;
  /** The question itself: bound to the account and workspace it was opened in, with one request id. */
  readonly bound: AgentRemovalQuestion;
  readonly workspaceName: string | null;
  readonly agent: AgentSeatRecord;
  /** The server's answer, or where the asking stands. `none`: the server says it may not be removed. */
  readonly scope: "asking" | "failed" | "none" | AgentRemovalScope;
  readonly busy: boolean;
  readonly failed: string | null;
  /** The last answer could not be read, and nothing has settled it yet. */
  readonly unknown: boolean;
  /**
   * A press of this question once ended with an outcome nobody knows. It stays so for the
   * question's whole life: nothing read later tells what that request did, only what is true now.
   */
  readonly doubted: boolean;
  /** The button that removes has been pressed at least once. */
  readonly pressed: boolean;
}

/**
 * How often the rows are said again against the clock. A state is true as of a moment: a
 * listener "verified just now" stops being verified three minutes later whether or not a new
 * read arrives, and the shared status function says so when it is asked again.
 */
const CLOCK_TICK_MS = 5000;

/** The server's rule for an agent's name is 1 to 80 characters; the field allows no more. */
const AGENT_NAME_MAX = 80;

function AgentRow({ agent, status, doing, mayManage, onRename, onReload, onAskRemove, onOpenDm, onOpenStatus }: {
  readonly agent: AgentSeatRecord;
  /** Null when nothing is known about any agent's state: the page says that once, not per row. */
  readonly status: Pick<AgentStatus, "kind" | "indicator" | "attention" | "line"> | null;
  readonly doing: string | null;
  /** The server lets this reader rename and remove it: its owner, or an owner or admin here. */
  readonly mayManage: boolean;
  readonly onRename: (name: string) => Promise<void>;
  readonly onReload: () => Promise<void>;
  /** Open the removal question. The button that asked is passed so focus can return to it. */
  readonly onAskRemove: (opener: HTMLElement | null) => void;
  /** Opens the agent's live DM thread when owned and bound to an enrolled host. */
  readonly onOpenDm?: (() => void) | null;
  /** Opens the agent's active live host thread (or DM) when clicking its status indicator. */
  readonly onOpenStatus?: (() => void) | null;
}) {
  const [renaming, setRenaming] = useState(false);
  const [name, setName] = useState(agent.name);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const draft = name.trim();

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
    <li data-slot="agent-row" data-status={status?.kind ?? "unknown"} data-attention={status?.attention ? "" : undefined}>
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
          {onOpenDm ? (
            <button
              type="button"
              data-slot="agent-open-dm"
              data-open-agent-dm={agent.principalId}
              onClick={onOpenDm}
            >
              {agent.name}
            </button>
          ) : (
            <span data-slot="agent-name">{agent.name}</span>
          )}
          {mayManage ? (
            <Menu>
              <MenuTrigger render={<Button ref={opener} tone="quiet" size="xs" iconOnly aria-label={`Actions for ${agent.name}`} data-agent-actions="" />}>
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
                <MenuItem onClick={() => onAskRemove(opener.current)}>Remove</MenuItem>
              </MenuPopup>
            </Menu>
          ) : null}
          <span data-slot="agent-doing" title={doing ?? undefined}>
            {doing}
          </span>
          {status?.line && onOpenStatus ? (
            <button
              type="button"
              data-slot="agent-status"
              data-interactive=""
              aria-label={`Open ${agent.name}'s live thread (${status.line})`}
              onClick={onOpenStatus}
            >
              {status.line}
            </button>
          ) : (
            <span data-slot="agent-status">{status?.line}</span>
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
    hostDevices = [],
    agentBindings = [],
    hostFingerprints = {},
    pinnedHostFingerprints,
    hasLocalControlKey = true,
    onOpenPairing = null,
    agentStatusFor,
    agentStatusActionFor,
    onOpenAgentDm,
    onAddAcpAgent,
    getHostShellStore,
    acquireHostShell,
    releaseHostShell,
    onOpenHostThread,
    onLaunchAgentOnHost,
    pendingLaunchesByDevice,
  } = props;
  const [question, setQuestion] = useState<RemovalQuestion | null>(null);
  const openings = useRef(0);
  const pageRef = useRef<HTMLDivElement>(null);
  /**
   * Where focus goes when the question closes: the button that asked, or, once its row is gone,
   * the list (the dialog then puts focus on the first control in it).
   */
  const returnFocus = useRef<HTMLElement | null>(null);

  // Ask the server what a removal would do. The answer is kept only for this opening: a late
  // answer for an earlier one, or for another agent, words nothing.
  const ask = (bound: AgentRemovalQuestion, workspaceName: string | null, agent: AgentSeatRecord) => {
    openings.current += 1;
    const opening = openings.current;
    setQuestion((was) => ({ opening, bound, workspaceName, agent, scope: "asking", busy: false, failed: null, unknown: false, pressed: was?.bound === bound ? was.pressed : false, doubted: was?.bound === bound ? was.doubted : false }));
    const answered = (scope: RemovalQuestion["scope"]) => setQuestion((current) => (current && current.opening === opening ? { ...current, scope } : current));
    bound.readScope().then(
      (scope) => answered(scope ?? "none"),
      // The account or the workspace changed: the question is over, not failed.
      () => (bound.isCurrent() ? answered("failed") : setQuestion((current) => (current && current.opening === opening ? null : current))),
    );
  };
  const closeQuestion = () => setQuestion((current) => (current && !current.busy ? null : current));

  const remove = async () => {
    const asked = question;
    if (!asked || asked.busy || (asked.scope !== "workspace" && asked.scope !== "permanent")) return;
    const scope = asked.scope;
    const mine = (current: RemovalQuestion | null): current is RemovalQuestion => current !== null && current.opening === asked.opening;
    setQuestion({ ...asked, busy: true, failed: null, unknown: false, pressed: true });
    try {
      await asked.bound.remove(scope);
      // Its row is about to go, so focus returns to the page.
      returnFocus.current = pageRef.current;
      setQuestion((current) => (mine(current) ? null : current));
      void onReload().catch(() => {});
    } catch (error) {
      // The question refuses by itself once its account or workspace is no longer the open one
      // (it sent nothing). That is the question being over, not a removal that failed.
      if (!asked.bound.isCurrent()) return setQuestion((current) => (mine(current) ? null : current));
      // Whether the roster can settle it, and what is said after, is one rule (`settleRemoval`):
      // from this workspace, the agent's own row marked removed means it is out; a permanent
      // removal closes on the server's own answer and on nothing else; and once an outcome of
      // this question was not known, no later refusal is said as "nothing changed".
      const seen = removalNeedsRoster(scope, error, asked.doubted) ? await asked.bound.outcome().catch(() => "unknown" as const) : null;
      if (!asked.bound.isCurrent()) return setQuestion((current) => (mine(current) ? null : current));
      const settled = settleRemoval(scope, error, asked.doubted, seen);
      if (settled.removed) {
        returnFocus.current = pageRef.current;
        setQuestion((current) => (mine(current) ? null : current));
        return void onReload().catch(() => {});
      }
      // The row left the list while the request was out. Back now, its button is a new element.
      if (!returnFocus.current?.isConnected) returnFocus.current = pageRef.current;
      setQuestion((current) => (mine(current) ? { ...current, busy: false, failed: settled.message, unknown: settled.unknown, doubted: current.doubted || settled.unknown } : current));
    }
  };

  // A question nobody has pressed claims nothing, so it goes when its agent leaves the list
  // (someone else removed it). One that has been pressed stays until it is answered or closed:
  // an agent missing from the list is not an answer.
  const stillListed = question ? roster.some((agent) => agent.principalId === question.agent.principalId) : true;
  useEffect(() => {
    if (question && !question.pressed && !question.busy && !stillListed) setQuestion(null);
  }, [question, stillListed]);

  const [, setTick] = useState(0);
  useEffect(() => {
    const timer = window.setInterval(() => setTick((tick) => tick + 1), CLOCK_TICK_MS);
    return () => window.clearInterval(timer);
  }, []);
  // One clock reading for the page, so every row counts from the same moment.
  const now = Date.now();
  const removal = (
    <RemovalDialog
      question={question}
      returnFocus={returnFocus}
      onClose={closeQuestion}
      onCheckAgain={() => question && ask(question.bound, question.workspaceName, question.agent)}
      onRemove={() => void remove()}
    />
  );
  // The question is drawn whether or not there are rows left, at the same place in the tree: it
  // must not vanish with the last row and come back, still open, when an agent is next added.
  if (roster.length === 0 && hostDevices.length === 0) {
    return (
      <>
        <StageNotice title="No agents here yet" />
        {removal}
      </>
    );
  }
  const grouped = groupAgentsByHostDevice({
    roster,
    members,
    viewerUserId,
    hostDevices,
    bindings: agentBindings,
    hostFingerprints,
    agentStatusFor,
    nowMs: now,
  });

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

  const local = props.localHost?.mode === "embedded" ? props.localHost : null;
  const diagnostic = local && localHostDiagnostic(local);
  return (
    <>
      <div ref={pageRef} tabIndex={-1} data-slot="agents" className="flex min-h-0 flex-1 flex-col overflow-y-auto outline-none">
        <div className="flex w-full max-w-waiting-max flex-col gap-5 px-3 pt-4 pb-6 md:px-pad-header">
          {diagnostic && local && <div role="status" data-slot="agents-notice">
            {diagnostic}
            {props.onConnectLocalHost && local.engineBundled && local.state !== "starting" && local.state !== "stopping" &&
              <Button tone="secondary" size="sm" data-local-host-setup-open="" onClick={props.onConnectLocalHost}>
                {local.state === "needs_setup" ? "Set up this Mac" : "Connect this Mac"}
              </Button>}
          </div>}
          {statusFailed ? (
            <p role="status" data-slot="agents-notice">
              Live status did not load
              <Button tone="secondary" size="sm" onClick={onRetryStatus}>
                Try again
              </Button>
            </p>
          ) : null}

          {grouped.hasHostDevices
            ? grouped.hostGroups.map((hostGroup) => {
                const { device, online: lastSeenOnline, sasFingerprint, capabilities, agents: boundAgents } = hostGroup;
                const isLocal = local?.deviceId === device.deviceId && local.ownerUserId === viewerUserId &&
                  local.deviceGeneration === device.deviceGeneration;
                const presence = resolveHostDevicePresence({
                  device,
                  nowMs: now,
                  hasLiveAgentBeacon: lastSeenOnline,
                  isLocalHost: isLocal,
                  localRuntime: isLocal && local
                    ? {
                        state: local.state,
                        brokerReady: local.brokerReady,
                        engineReady: local.engineReady,
                        relayReady: local.relayReady,
                      }
                    : null,
                });
                const online = presence.reachable;
                const pendingCount = pendingLaunchesByDevice?.[device.deviceId.toLowerCase()] ?? 0;
                const showCardLaunchButton = Boolean(
                  hasLocalControlKey && onLaunchAgentOnHost && (!isLocal || pendingCount > 0),
                );
                const shownProviders = capabilities.providers.slice(0, 4);
                const extraProviders = capabilities.providers.length - shownProviders.length;
                const rawDeviceLabel = sanitizeDisplayText(device.label);
                const deviceHeading =
                  isLocal && (!rawDeviceLabel || rawDeviceLabel.toLowerCase() === "local host")
                    ? "This Mac"
                    : rawDeviceLabel || "Host";
                return (
                  <section
                    key={device.deviceId}
                    data-slot="host-device-group"
                    data-device-id={device.deviceId}
                    data-online={online ? "true" : "false"}
                    data-host-presence={presence.kind}
                    aria-label={deviceHeading}
                  >
                    <h3 data-slot="host-device-head">
                      <span
                        data-slot="host-device-dot"
                        data-online={online ? "true" : "false"}
                        aria-hidden="true"
                      />
                      <span data-slot="host-device-label">{deviceHeading}</span>
                      {isLocal && deviceHeading !== "This Mac" ? (
                        <span data-slot="host-device-badge" data-host-local-badge="">This Mac</span>
                      ) : null}
                      {capabilities.platform ? (
                        <span data-slot="host-device-badge">{capabilities.platform}</span>
                      ) : null}
                      {shownProviders.map((provider) => (
                        <span key={provider} data-slot="host-device-badge">
                          {formatProviderDisplayName(provider)}
                        </span>
                      ))}
                      {extraProviders > 0 ? (
                        <span data-slot="host-device-badge">+{extraProviders}</span>
                      ) : null}
                      {sasFingerprint ? (
                        <code data-slot="host-device-sas" title={`Host SAS ${sasFingerprint}`}>
                          {sasFingerprint}
                        </code>
                      ) : null}
                      {onOpenPairing &&
                      (!hasLocalControlKey ||
                        (pinnedHostFingerprints !== undefined &&
                          !pinnedHostFingerprints[device.deviceId.toLowerCase()])) ? (
                        <Button
                          tone="quiet"
                          size="xs"
                          type="button"
                          data-host-open-pairing={device.deviceId.toLowerCase()}
                          onClick={() => onOpenPairing(device.deviceId)}
                        >
                          {!hasLocalControlKey ? "Pair" : "Verify"}
                        </Button>
                      ) : null}
                      {showCardLaunchButton ? (
                        <Button
                          tone="secondary"
                          size="xs"
                          type="button"
                          disabled={!online && !pendingCount}
                          data-host-new-agent={device.deviceId.toLowerCase()}
                          onClick={() => onLaunchAgentOnHost!(device.deviceId)}
                        >
                          {pendingCount > 0 ? `Pending (${pendingCount})` : "New agent"}
                        </Button>
                      ) : null}
                      {onAddAcpAgent ? (
                        <Button
                          tone="quiet"
                          size="xs"
                          type="button"
                          data-host-add-acp={device.deviceId.toLowerCase()}
                          onClick={() => onAddAcpAgent("hermes")}
                        >
                          Add Hermes / OpenClaw
                        </Button>
                      ) : null}
                      <span
                        data-slot="host-device-state"
                        data-online={online ? "true" : "false"}
                        data-host-presence={presence.kind}
                        title={presence.detail ?? undefined}
                      >
                        {presence.detail ? `${presence.label} (${presence.detail})` : presence.label}
                      </span>
                    </h3>
                    {boundAgents.length > 0 ? (
                      <ul data-slot="agent-rows">
                        {boundAgents.map(({ agent }) => {
                          const live = agentLive(overview, agent.principalId);
                          return (
                            <AgentRow
                              key={agent.principalId}
                              agent={agent}
                              status={resolveRowStatus(agent)}
                              doing={agentDoingTitle(live)}
                              mayManage={mayManageAgent(agent, members ?? [], viewerUserId)}
                              onRename={(name) => onRenameAgent(agent.principalId, name)}
                              onReload={onReload}
                              onAskRemove={(opener) => {
                                returnFocus.current = opener;
                                ask(props.onBeginRemoval(agent.principalId), props.workspaceName, agent);
                              }}
                              onOpenDm={onOpenAgentDm ? () => onOpenAgentDm(agent.principalId) : null}
                              onOpenStatus={agentStatusActionFor?.(agent.principalId) ?? null}
                            />
                          );
                        })}
                      </ul>
                    ) : (
                      <p data-slot="host-device-empty">No bound agents</p>
                    )}
                    {props.localProjects?.deviceId === device.deviceId && acquireHostShell && releaseHostShell && (
                      <LocalProjectsSection actions={props.localProjects} acquire={acquireHostShell} release={releaseHostShell} />
                    )}
                    {hasLocalControlKey && getHostShellStore && acquireHostShell && releaseHostShell ? (
                      <>
                        <HostThreadsSection
                          device={device}
                          online={online}
                          getStore={getHostShellStore}
                          acquireStore={acquireHostShell}
                          releaseStore={releaseHostShell}
                          onOpenThread={onOpenHostThread ?? null}
                        />
                        <HostSchedulesSection
                          device={device}
                          online={online}
                          getStore={getHostShellStore}
                          acquireStore={acquireHostShell}
                          releaseStore={releaseHostShell}
                          onOpenThread={onOpenHostThread ?? null}
                        />
                      </>
                    ) : null}
                  </section>
                );
              })
            : null}

          {grouped.fallbackOwnerGroups.map((group) => {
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
                        status={resolveRowStatus(agent)}
                        doing={agentDoingTitle(live)}
                        mayManage={mayManageAgent(agent, members ?? [], viewerUserId)}
                        onRename={(name) => onRenameAgent(agent.principalId, name)}
                        onReload={onReload}
                        onAskRemove={(opener) => {
                          returnFocus.current = opener;
                          ask(props.onBeginRemoval(agent.principalId), props.workspaceName, agent);
                        }}
                        onOpenStatus={agentStatusActionFor?.(agent.principalId) ?? null}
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

/**
 * The removal question. What it says and what its button sends both come from the scope the
 * server answered, so they cannot part. With no answer there is no button that removes.
 */
function RemovalDialog({ question, returnFocus, onClose, onCheckAgain, onRemove }: {
  readonly question: RemovalQuestion | null;
  readonly returnFocus: RefObject<HTMLElement | null>;
  readonly onClose: () => void;
  readonly onCheckAgain: () => void;
  readonly onRemove: () => void;
}) {
  const scope = question?.scope ?? "asking";
  const copy = question && (scope === "workspace" || scope === "permanent") ? removalCopy(scope, question.agent.name, question.workspaceName, question.agent.transport) : null;
  const busy = question?.busy ?? false;
  return (
    <Dialog
      open={question !== null}
      onOpenChange={(next) => {
        // A removal that is out cannot be walked away from: it would land with nobody told.
        if (!next) onClose();
      }}
    >
      <DialogPopup showCloseButton={false} finalFocus={returnFocus} data-agent-removal={scope}>
        <DialogHeader>
          <DialogTitle>{copy?.title ?? `Remove ${question?.agent.name ?? "agent"}?`}</DialogTitle>
        </DialogHeader>
        <DialogPanel scrollFade={false}>
          {copy ? (
            <ul data-slot="removal-facts">
              {copy.ends.map((line) => (
                <li key={line} data-fact="ends">
                  {line}
                </li>
              ))}
              {copy.stays.map((line) => (
                <li key={line} data-fact="stays">
                  {line}
                </li>
              ))}
            </ul>
          ) : (
            <p data-slot="removal-note" role={scope === "failed" ? "alert" : "status"}>
              {scope === "asking"
                ? "Checking what removing it would do"
                : scope === "none"
                  ? "This agent cannot be removed from here."
                  : "Could not check what removing it would do."}
            </p>
          )}
          {question?.failed ? (
            <p role="alert" data-slot="removal-failed">
              {question.failed}
            </p>
          ) : null}
        </DialogPanel>
        <DialogFooter variant="bare">
          {/* The question always opens while the server is still being asked, when Cancel is the
              only button there is. So first focus is on Cancel, and the button that removes
              arrives afterwards without taking it. */}
          <Button tone="quiet" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          {copy ? (
            <Button tone="danger" disabled={busy} data-remove-agent={scope} onClick={onRemove}>
              {question?.unknown ? "Check again" : copy.action}
            </Button>
          ) : scope === "failed" ? (
            <Button tone="secondary" onClick={onCheckAgain}>
              Check again
            </Button>
          ) : null}
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
