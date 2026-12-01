/**
 * Capture harness. Mounts real shell screens on seeded state so `scripts/capture-screens.mjs`
 * can screenshot and audit them from a production-mode build under the production CSP.
 *
 *   capture.html?state=<id>
 */
import "../dark.ts";
import { StrictMode, useMemo, useRef, useState, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import "../styles/index.css";
import { SignedInApp } from "../App.tsx";
import type { WebShellRuntime } from "../bootstrap.ts";
import { KitProvider } from "../kit/index.ts";
import { AuthScreen } from "../shell/AuthScreen.tsx";
import type { ActiveFeedTarget, SignalAuthor, SignalRecord } from "../../../../packages/contracts/src/index.ts";
import {
  ChatSendRefusedError,
  mayManageAgent,
  mentionsForBody,
  removalCommand,
  workspaceMentionTargets,
  type AgentRemovalQuestion,
  type AgentRemovalScope,
  type WorkspaceControllerState,
} from "../../../../packages/runtime/src/index.ts";
import { CloudTransportError } from "../../../../packages/cloud-transport/src/cloud-adapter.ts";
import { captureInvitations } from "./invitations.ts";
import { SERVER_NAME_RULE, SERVER_NAME_TAKEN, nameWithinServerRule } from "./rename-script.ts";
import { KitSheet } from "./KitSheet.tsx";
import { SEED_DM_SIGNALS, SEED_FLEET, SEED_OLDER_SIGNALS, SEED_OVERVIEW, SEED_OVERVIEW_PARTIAL, SEED_STATE } from "./seed.ts";

/** A runtime whose every method resolves and does nothing: captures never reach the network. */
function inertRuntime(state: WorkspaceControllerState): WebShellRuntime {
  const inert = (overrides: Record<string, unknown>) =>
    new Proxy(overrides, {
      get: (target, key) => (key in target ? target[key as string] : () => Promise.resolve(undefined)),
    });
  return {
    controller: inert({ getState: () => state, subscribe: () => () => {}, getInlineOfferTerms: () => null, setSection: () => {}, setActiveThreadRoot: () => {} }),
    accounts: inert({ getActiveAccount: () => state.activeAccount, pinContext: () => null }),
    localExecution: null,
    h0LinkJoinEnabled: true,
    authCallbackError: null,
    // The real invitation review, over a scripted server (see ./invitations.ts).
    invitations: captureInvitations(new URLSearchParams(window.location.search).get("invite")),
  } as unknown as WebShellRuntime;
}

declare global {
  interface Window {
    /** Capture only: a message arrives from someone else. */
    __captureIncoming?: (body: string) => void;
    /** How many times the app has reported the open place read. */
    __captureReadReports?: number;
    /** How many times the app read its list of workspaces again. */
    __captureWorkspaceReloads?: number;
    /** The workspace the app was asked to open last. */
    __captureOpenedWorkspace?: string;
    /** Every rename the app asked for, in order, with what the scripted server answered. */
    __captureRenameRequests?: Array<{ readonly principalId: string; readonly name: string; readonly answer: string }>;
    /** How many times the app read the people and agents again. */
    __capturePeopleReads?: number;
    /** Capture only: the other signed-in account becomes the active one, in the same workspace. */
    __captureSwitchAccount?: () => void;
    /** Each time the app asked what removing an agent would do: which agent. */
    __captureScopeReads?: string[];
    /** Every removal the app sent: the agent, the command kind and the request id. */
    __captureRemovals?: Array<{ readonly principalId: string; readonly kind: string; readonly commandId: string; readonly answer: string }>;
    /** How many times the app read what the agents are doing again. */
    __captureOverviewReads?: number;
    /** Each retry of failed lists, with the lists it was told to leave alone. */
    __captureRetries?: string[][];
    /** The server's own sentence for a name already in use, for comparing with the screen. */
    __captureRenameFacts?: { readonly taken: string };
  }
}

/**
 * The shell on seeded state, behaving the way the live controller does where chat depends on it:
 *
 * - `postSignal` appends the message and leaves the root's reply count alone (the server's count
 *   arrives later), rejects when `?send=fail`, and resolves after a tick, not in the same task.
 * - `selectFeed` first empties the list, then loads it; with a cursor it puts the older page on top.
 * - A message can arrive from someone else (`window.__captureIncoming`).
 * - Each report that the open place was read is counted (`window.__captureReadReports`).
 * - `renameAgent` answers as the server's reducer does for `rename_agent`, with the reducer's own
 *   reason code and sentence and the transport's own error: a name outside the rule is refused,
 *   a name another agent uses (ignoring case) is refused, the same name changes nothing. With
 *   `?rename=lost` the rename happens and its answer is lost, once.
 * - `retryFailedReads` lets a live status that did not load, load.
 * - `beginAgentRemoval` gives a question bound to the open account and workspace, as the
 *   controller's is. Its scope read answers by the server's rule (`swarm_read.agent_removal_scope`): null
 *   to someone who may not manage the agent; `workspace` for a hosted agent and for a local one
 *   first connected elsewhere; `permanent` for a local agent first connected here. `?scope=`
 *   makes the read fail once (`fail`), answer null (`none`), or take three seconds the first
 *   time only (`slow-first`) or every time (`slow`).
 * - Its removal records the command the real controller would send for the scope it was given
 *   (`removalCommand`), then takes the agent off the roster. `?remove=` makes the server refuse
 *   (`refused`), lose the answer once after removing (`lost`), or take two seconds (`slow`).
 */
function LiveShell({ initial }: { readonly initial: WorkspaceControllerState }) {
  const [state, setState] = useState(initial);
  const stateRef = useRef(state);
  stateRef.current = state;
  const runtime = useMemo(() => {
    const failSends = new URLSearchParams(window.location.search).get("send") === "fail";
    const later = <T,>(value: T, ms = 60) => new Promise<T>((done) => window.setTimeout(() => done(value), ms));
    const feedSignals = (target: ActiveFeedTarget) =>
      target.kind === "conversation" ? SEED_DM_SIGNALS : target.channelId === "ch-launch" ? initial.signals : [];
    const append = (body: string, parentSignalId: string | null, author: SignalAuthor, mentions: SignalRecord["mentions"] = []) => {
      let created: SignalRecord | null = null;
      setState((current) => {
        const feed = current.activeFeed;
        created = {
          mentions,
          id: `live-${current.signals.length + 1}`,
          workspaceId: current.activeWorkspaceId ?? "",
          channelId: feed?.kind === "channel" ? feed.channelId : null,
          conversationId: feed?.kind === "conversation" ? feed.conversationId : null,
          parentSignalId,
          kind: "note",
          body,
          author,
          createdAt: new Date().toISOString(),
          replyCount: 0,
          attachmentFileIds: [],
        };
        return { ...current, signals: [...current.signals, created] };
      });
      return created;
    };
    window.__captureIncoming = (body) => void append(body, null, { kind: "user", id: "u-dev", displayName: "Dev Raman" });
    // The person switches to their other signed-in account, with the same workspace open.
    window.__captureSwitchAccount = () => setState((current) => ({ ...current, activeAccount: current.accounts.find((account) => account.loginId !== current.activeAccount?.loginId) ?? current.activeAccount }));
    const renames: NonNullable<Window["__captureRenameRequests"]> = [];
    window.__captureRenameRequests = renames;
    window.__captureRenameFacts = { taken: SERVER_NAME_TAKEN.sentence };
    const slowPeople = new URLSearchParams(window.location.search).get("people") === "slow";
    const scopeMode = new URLSearchParams(window.location.search).get("scope");
    const removeMode = new URLSearchParams(window.location.search).get("remove");
    const scopeReads: string[] = [];
    window.__captureScopeReads = scopeReads;
    const removals: NonNullable<Window["__captureRemovals"]> = [];
    window.__captureRemovals = removals;
    let commandIds = 0;
    let lostRemoval: (() => void) | null = null;
    let loseRename = new URLSearchParams(window.location.search).get("rename") === "lost";
    let lostRename: (() => void) | null = null;
    const base = inertRuntime(initial);
    const overrides: Record<string, unknown> = {
      postSignal: async (input: { body: string; parentSignalId?: string | null }) => {
        // As the controller does: in a channel the body's tags are read first, and a send that
        // cannot name who it means stops here. What is stored is what the sender wrote.
        const inChannel = stateRef.current.activeFeed?.kind === "channel";
        const outcome = inChannel
          ? mentionsForBody(input.body, workspaceMentionTargets(stateRef.current.members, stateRef.current.roster))
          : { ok: true as const, mentions: [] };
        if (!outcome.ok) throw new ChatSendRefusedError(outcome.reason);
        await later(null);
        if (failSends) throw new Error("command failed");
        return append(
          input.body,
          input.parentSignalId ?? null,
          { kind: "user", id: "u-maya", displayName: "Maya Okafor" },
          outcome.mentions.map((mention) => ({ ...mention, source: "author" })),
        );
      },
      refreshWorkspaces: async () => {
        window.__captureWorkspaceReloads = (window.__captureWorkspaceReloads ?? 0) + 1;
      },
      renameAgent: async (principalId: string, name: string) => {
        const asked = (answer: string) => renames.push({ principalId, name, answer });
        await later(null, 90);
        const roster = stateRef.current.roster;
        if (!nameWithinServerRule(name)) {
          asked("invalid");
          // The edge answers a name outside the rule with HTTP 400 and the rule in `message`.
          throw new CloudTransportError(400, "invalid_request", SERVER_NAME_RULE, SERVER_NAME_RULE);
        }
        if (roster.find((agent) => agent.principalId === principalId)?.name === name) return void asked("unchanged");
        if (roster.some((agent) => agent.principalId !== principalId && agent.name.toLowerCase() === name.toLowerCase())) {
          asked("refused");
          throw new CloudTransportError(409, SERVER_NAME_TAKEN.code, `The server rejected the command (${SERVER_NAME_TAKEN.code}).`, SERVER_NAME_TAKEN.sentence);
        }
        const apply = () => setState((current) => ({ ...current, roster: current.roster.map((agent) => (agent.principalId === principalId ? { ...agent, name } : agent)) }));
        if (loseRename) {
          // It happened on the server; the answer never arrived. The list shows it at the next read.
          loseRename = false;
          lostRename = apply;
          asked("lost");
          throw new TypeError("Failed to fetch");
        }
        apply();
        asked("accepted");
      },
      refreshPeople: async () => {
        window.__capturePeopleReads = (window.__capturePeopleReads ?? 0) + 1;
        // `?people=slow`: the read takes three seconds, long enough to leave the page meanwhile.
        await later(null, slowPeople ? 3000 : 90);
        lostRename?.();
        lostRename = null;
        lostRemoval?.();
        lostRemoval = null;
      },
      // As the controller does: the question is bound to the account and the workspace that
      // are open when it is opened, has one request id, and asks and sends nothing once either
      // has changed.
      beginAgentRemoval: (principalId: string): AgentRemovalQuestion => {
        const opened = { login: stateRef.current.activeAccount?.loginId ?? null, workspace: stateRef.current.activeWorkspaceId };
        const commandId = `00000000-0000-4000-8000-${String((commandIds += 1)).padStart(12, "0")}`;
        const isCurrent = () => (stateRef.current.activeAccount?.loginId ?? null) === opened.login && stateRef.current.activeWorkspaceId === opened.workspace;
        const stillOpenedContext = () => {
          if (!isCurrent()) throw Object.assign(new Error("The account or the workspace changed since this question was opened."), { name: "StaleContextError" });
        };
        return {
          principalId,
          isCurrent,
          readScope: async () => {
            stillOpenedContext();
            scopeReads.push(principalId);
            const first = scopeReads.length === 1;
            await later(null, scopeMode === "slow" || (scopeMode === "slow-first" && first) ? 3000 : 90);
            stillOpenedContext();
            if (scopeMode === "fail" && first) throw new CloudTransportError(503, "http_503", "Cloud read failed (http_503).");
            if (scopeMode === "none") return null;
            const current = stateRef.current;
            const agent = current.roster.find((entry) => entry.principalId === principalId);
            if (!agent || !mayManageAgent(agent, current.members, current.activeAccount?.userId ?? null)) return null;
            return agent.transport === "hosted_mcp" || FIRST_CONNECTED_ELSEWHERE.has(principalId) ? "workspace" : "permanent";
          },
          remove: async (scope: AgentRemovalScope) => {
            stillOpenedContext();
            const sent = (answer: string) => removals.push({ principalId, kind: removalCommand(scope, principalId).kind, commandId, answer });
            await later(null, removeMode === "slow" ? 2000 : 90);
            if (removeMode === "refused") {
              sent("refused");
              throw new CloudTransportError(403, "forbidden", "Cloud command failed (forbidden).");
            }
            const apply = () => setState((current) => ({ ...current, roster: current.roster.filter((agent) => agent.principalId !== principalId) }));
            if (removeMode === "lost" && !removals.some((removal) => removal.answer === "lost")) {
              // It happened on the server; the answer never arrived. The roster shows it at the next read.
              lostRemoval = apply;
              sent("lost");
              throw new TypeError("Failed to fetch");
            }
            apply();
            sent("accepted");
          },
        };
      },
      refreshOverview: async () => {
        window.__captureOverviewReads = (window.__captureOverviewReads ?? 0) + 1;
      },
      retryFailedReads: async (options: { except?: string[] } = {}) => {
        (window.__captureRetries ??= []).push(options.except ?? []);
        if (options.except?.includes("overview")) return;
        await later(null, 90);
        setState((current) => (current.failedReads.includes("overview") ? { ...current, overview: SEED_OVERVIEW, failedReads: current.failedReads.filter((list) => list !== "overview") } : current));
      },
      openWorkspace: async (workspaceId: string) => {
        window.__captureOpenedWorkspace = workspaceId;
      },
      markActiveRead: async () => {
        window.__captureReadReports = (window.__captureReadReports ?? 0) + 1;
      },
      setActiveThreadRoot: (id: string | null) => setState((current) => ({ ...current, activeThreadRootId: id })),
      setSection: (section: WorkspaceControllerState["section"]) => setState((current) => ({ ...current, section })),
      selectFeed: async (target: ActiveFeedTarget, cursor?: string | null) => {
        setState((current) => ({
          ...current,
          activeFeed: target,
          ...(cursor ? {} : { signals: [], signalsNextCursor: null, activeThreadRootId: null }),
        }));
        await later(null, 120);
        setState((current) =>
          cursor
            ? { ...current, signals: [...SEED_OLDER_SIGNALS, ...current.signals], signalsNextCursor: null }
            : { ...current, signals: feedSignals(target), signalsNextCursor: target.kind === "channel" && target.channelId === "ch-launch" ? "older" : null },
        );
      },
    };
    const controller = new Proxy(base.controller, {
      get: (target, key, receiver) => (typeof key === "string" && key in overrides ? overrides[key] : Reflect.get(target, key, receiver)),
    });
    return { ...base, controller } as WebShellRuntime;
  }, [initial]);
  return <SignedInApp runtime={runtime} state={state} onReauthenticate={() => {}} />;
}

function shell(overrides: Partial<WorkspaceControllerState> = {}): ReactNode {
  return <LiveShell initial={{ ...SEED_STATE, ...overrides }} />;
}

/** Local agents of the seeded fleet that were first connected in another workspace. */
const FIRST_CONNECTED_ELSEWHERE = new Set(["a-scout"]);

/** The overview of a workspace nobody has connected an agent to. */
const workspaceOverviewNone = { ...SEED_OVERVIEW, agents: {} };

const STATES: Record<string, () => ReactNode> = {
  auth: () => <AuthScreen error={null} onSignIn={() => {}} />,
  "auth-error": () => <AuthScreen error="Sign-in was cancelled before it finished. Try again." onSignIn={() => {}} />,
  workspace: () => shell(),
  thread: () => shell({ activeThreadRootId: "s2" }),
  dm: () => shell({ activeFeed: { kind: "conversation", conversationId: "dm-dev" }, signals: SEED_DM_SIGNALS }),
  "empty-channel": () => shell({ activeFeed: { kind: "channel", channelId: "ch-design" }, signals: [] }),
  waiting: () => shell({ section: "todos" }),
  agents: () => shell({ section: "roster", roster: SEED_FLEET }),
  // The reader is a plain member: the server lets them rename only their own agents.
  "agents-member": () => shell({ section: "roster", roster: SEED_FLEET, members: SEED_STATE.members.map((member) => (member.userId === "u-maya" ? { ...member, role: "member" } : member)) }),
  // What a real answer can lack: an agent the overview does not describe, a state word this
  // build does not know, and an agent whose owner is not among the members.
  "agents-partial": () => shell({
    section: "roster",
    roster: [...SEED_FLEET, { principalId: "a-courier", name: "Courier", ownerUserId: "u-gone", transport: "local", model: null }],
    overview: SEED_OVERVIEW_PARTIAL,
  }),
  // The agents loaded; what they are doing did not.
  "agents-status-failed": () => shell({ section: "roster", roster: SEED_FLEET, overview: null, failedReads: ["overview"] }),
  "agents-failed": () => shell({ section: "roster", roster: [], overview: null, failedReads: ["roster", "overview"] }),
  // The people did not load: the agents are listed, under no one, and only the reader's own can be renamed.
  "agents-people-failed": () => shell({ section: "roster", roster: SEED_FLEET, members: [], failedReads: ["members"] }),
  // A workspace was just opened and its lists have not been read yet: they are empty, as the
  // controller leaves them, and nothing has said there are no agents.
  "agents-loading": () => shell({ section: "roster", roster: [], members: [], overview: null, loading: true, listsLoaded: false }),
  "agents-none": () => shell({ section: "roster", roster: [], overview: workspaceOverviewNone }),
  brain: () => shell({ section: "brain" }),
  files: () => shell({ section: "files" }),
  "files-failed": () => shell({ section: "files", files: [], failedReads: ["files"] }),
  // The server refused the to-do list and said why.
  "todos-refused": () => shell({ section: "todos", todos: [], failedReads: ["todos"], todosRefusal: "content_consent_required" }),
  "todos-failed": () => shell({ section: "todos", todos: [], failedReads: ["todos"], todosRefusal: null }),
  invitations: () => shell({ section: "invitations" }),
  settings: () => shell({ section: "settings" }),
  reconnecting: () => shell({ connectionStatus: "reconnecting", error: "Connection lost. Messages will send when you are back online." }),
  kit: () => <KitSheet />,
};

const id = new URLSearchParams(window.location.search).get("state") ?? "workspace";
const render = STATES[id];
const root = document.getElementById("root")!;
document.documentElement.dataset.captureState = id;

createRoot(root).render(
  <StrictMode>
    <KitProvider>{render ? render() : <p role="alert">Unknown capture state: {id}</p>}</KitProvider>
  </StrictMode>,
);

// Captures wait for this: fonts loaded and two frames painted.
void document.fonts.ready.then(() =>
  requestAnimationFrame(() => requestAnimationFrame(() => document.documentElement.setAttribute("data-capture-ready", ""))),
);
