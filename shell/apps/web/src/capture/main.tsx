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
import { CompanyWorkspace } from "../company/workspace.tsx";
import { CompanyChat } from "../company/CompanyChat.tsx";
import { CompanyBrain } from "../company/CompanyBrain.tsx";
import { CompanyFiles } from "../company/CompanyFiles.tsx";
import { CompanyRoster } from "../company/CompanyRoster.tsx";
import { CompanyTodos } from "../company/CompanyTodos.tsx";
import { CompanySettingsPage } from "../company/CompanySettings.tsx";
import "../company/surfaces.css";
import { createBrowserDraftStorage, type WebShellRuntime } from "../bootstrap.ts";
import { KitProvider } from "../kit/index.ts";
import { BrowserUpdateNotice } from "../shell/BrowserUpdateNotice.tsx";
import { AuthScreen } from "../shell/AuthScreen.tsx";
import { FILE_CONTENT_WARNING, type ActiveFeedTarget, type SignalAuthor, type SignalRecord, type TodoItem, type TodoParty } from "../../../../packages/contracts/src/index.ts";
import {
  ChatSendRefusedError,
  ComposerDraftStore,
  applyReactionToggle,
  createInProcessLockPort,
  hasViewerReacted,
  mayManageAgent,
  channelMentions,
  removalCommand,
  validateWorkspaceUploadFile,
  type AccountAgent,
  type ChannelLead,
  type AgentAddQuestion,
  type AgentConnectQuestion,
  type DraftOwnershipCoordinator,
  HouseholdRefusedError,
  type ListsAccessQuestion,
  type LockedLoginErasureHook,
  type ReactionToggleResult,
  type AgentRemovalQuestion,
  type AgentRemovalScope,
  type WorkspaceControllerState,
  type WorkspaceFileRemoveResult,
  type WorkspaceFileUploadResult,
} from "../../../../packages/runtime/src/index.ts";
import { CloudTransportError } from "../../../../packages/cloud-transport/src/cloud-adapter.ts";
import { addableAccountAgents, isLiveInWorkspace } from "../../../../../src/protocol/account-agents.ts";
import { joinAttemptMatch } from "../../../../../src/protocol/agent-join-match.ts";
import { captureNewAgent } from "./new-agent.tsx";
import { captureInvitations } from "./invitations.ts";
import { SERVER_NAME_RULE, SERVER_NAME_TAKEN, nameWithinServerRule } from "./rename-script.ts";
import { KitSheet } from "./KitSheet.tsx";
import {
  SEED_DM_SIGNALS,
  SEED_FILES,
  SEED_FLEET,
  SEED_LONG_THREAD_REPLIES,
  SEED_OLDER_SIGNALS,
  SEED_OVERVIEW,
  SEED_OVERVIEW_PARTIAL,
  SEED_STATE,
  SEED_UNREAD_CHANNEL_SIGNALS,
  SEED_UNREAD_CURSOR,
} from "./seed.ts";

/** A runtime whose every method resolves and does nothing: captures never reach the network. */
function createCaptureOwnership(getState: () => WorkspaceControllerState): DraftOwnershipCoordinator & {
  notifyChange(): void;
  runLockedErasure(loginIds: readonly string[], options: { readonly all: boolean }): Promise<void>;
} {
  const locks = createInProcessLockPort();
  const changeListeners = new Set<() => void>();
  const erasureHooks = new Set<LockedLoginErasureHook>();
  const hasOwnership = (loginId: string) => getState().accounts.some((account) => account.loginId === loginId);
  return {
    hasDurableOwnership: hasOwnership,
    withOwnedLoginLock: async (loginId, fn) =>
      locks.request("capture:registry", () => locks.request(`capture:slot:${loginId}`, async () => fn(hasOwnership(loginId)))),
    onLockedLoginErasure: (hook) => {
      erasureHooks.add(hook);
      return () => erasureHooks.delete(hook);
    },
    getAccounts: () => getState().accounts,
    getActiveAccount: () => getState().activeAccount,
    onChange: (listener) => {
      changeListeners.add(listener);
      return () => changeListeners.delete(listener);
    },
    notifyChange: () => {
      for (const listener of changeListeners) listener();
    },
    runLockedErasure: async (loginIds, options) => {
      await locks.request("capture:registry", async () => {
        for (const hook of erasureHooks) hook(loginIds, options);
      });
    },
  };
}

function inertRuntime(state: WorkspaceControllerState, ownership?: DraftOwnershipCoordinator): WebShellRuntime {
  const inert = (overrides: Record<string, unknown>) =>
    new Proxy(overrides, {
      get: (target, key) => (key in target ? target[key as string] : () => Promise.resolve(undefined)),
    });
  const drafts = new ComposerDraftStore({
    originHash: "capture",
    storage: createBrowserDraftStorage(),
    accounts: ownership ?? createCaptureOwnership(() => state),
  });
  return {
    controller: inert({ getState: () => state, subscribe: () => () => {}, getInlineOfferTerms: () => null, setSection: () => {}, setActiveThreadRoot: () => {} }),
    accounts: inert({
      getActiveAccount: () => state.activeAccount,
      getAccounts: () => state.accounts,
      pinContext: () => captureTools && state.activeAccount ? {
        loginId: state.activeAccount.loginId, workspaceId: state.activeWorkspaceId, viewGeneration: 1,
        userId: state.activeAccount.userId, isCurrent: () => true,
      } : null,
      // useCompanyContextScopeKey reads this snapshot synchronously and subscribes to it.
      getViewGeneration: () => 1,
      onChange: () => () => {},
    }),
    drafts,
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
    /** Capture only: a thread reply arrives from someone else. */
    __captureIncomingThreadReply?: (rootId: string, body: string) => void;
    /** Capture only: switch to another workspace for cross-workspace draft isolation proofs. */
    __captureSwitchWorkspace?: (workspaceId: string) => void;
    /** Capture only: sign out one account (or the active account) to prove draft erasure. */
    __captureSignOut?: (loginId?: string) => void;
    /** Capture only: sign out all accounts to prove full draft sweep. */
    __captureSignOutAll?: () => void;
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
    /** Every add the app sent: the agent, the request id and what the scripted server answered. */
    __captureAdds?: Array<{ readonly principalId: string; readonly commandId: string; readonly answer: string }>;
    /** Every Lists & docs confirmation sent, with its request id and how it was answered, and the read-backs. */
    __captureAccessSends?: Array<{ readonly commandId: string; readonly role: string; readonly answer: string }>;
    __captureAccessReads?: number;
    /** How many watches for a join have begun, and how many times one has read the agents. */
    __captureConnectBegins?: number;
    __captureConnectReads?: number;
    /** An agent joins on the server (by default the viewer's own, through an app). */
    __captureJoin?: (name: string, as?: { readonly owner?: string; readonly transport?: "local" | "hosted_mcp" }) => void;
    /** How many times the app read the account directory. */
    __captureAddLists?: number;
    /** Each time the app asked whether an agent is now a live member here: which agent. */
    __captureAddMemberships?: string[];
    /** Capture only: open another section without a click. */
    __captureGoTo?: (section: WorkspaceControllerState["section"]) => void;
    /** Capture only: the other signed-in account becomes the active one, in the same workspace. */
    __captureSwitchAccount?: () => void;
    /** Each time the app asked the roster what became of an agent after a removal: which agent. */
    __captureRemovalOutcomes?: string[];
    /** Capture only: an agent leaves the roster, as when someone else removes it. */
    __captureDropAgent?: (principalId: string) => void;
    /** Capture only: read the people and agents again, as the timer does. */
    __captureRefreshPeople?: () => Promise<void>;
    /** Each time the app asked what removing an agent would do: which agent. */
    __captureScopeReads?: string[];
    /** Every removal the app sent: the agent, the command kind and the request id. */
    __captureRemovals?: Array<{ readonly principalId: string; readonly kind: string; readonly commandId: string; readonly answer: string }>;
    /** How many times the app read what the agents are doing again. */
    __captureOverviewReads?: number;
    /** Capture only: script how `refreshOverview` answers (for failure, visibility aging, and recovery proofs). */
    __captureOverviewScript?: {
      mode: "noop" | "refresh" | "refresh-no-title" | "fail" | "hold";
      resolveHeld?: (outcome: "refresh" | "refresh-no-title" | "fail") => void;
    };
    /** Capture only: trigger `refreshOverview` directly. */
    __captureRefreshOverview?: () => Promise<void>;
    /** Each retry of failed lists, with the lists it was told to leave alone. */
    __captureRetries?: string[][];
    /** The server's own sentence for a name already in use, for comparing with the screen. */
    __captureRenameFacts?: { readonly taken: string };
    /** Every reaction toggle triggered in capture mode. */
    __captureReactions?: Array<{ readonly signalId: string; readonly emoji: string; readonly mode: "add" | "remove" }>;
    /** File actions triggered in capture mode. */
    __captureFileDownloads?: Array<{ readonly fileId: string; readonly versionN: number | null }>;
    __captureFileUploads?: Array<{ readonly name: string; readonly size: number; readonly contentType: string }>;
    __captureFileRemovals?: string[];
    __captureFileRefreshes?: number;
    /** OAuth providers requested via Add account in Settings during capture mode. */
    __captureAddAccountProviders?: string[];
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
 * - `beginAgentAdd` is bound the same way. Its list is the shared filter over a seeded account
 *   directory; its add puts the agent on the roster. `?add=` makes the list fail once
 *   (`listfail`), fail late on the first read only (`late`) or come back empty (`none`), and the add be refused with the edge's bare 403
 *   (`refused`), lose its answer once after adding (`lost`), lose its answer without adding
 *   while the agent stops being offered (`lost-removed`, `lost-missing`), or take two seconds
 *   (`slow`). Its membership check reads the same directory.
 * - `beginAgentRemoval` gives a question bound to the open account and workspace, as the
 *   controller's is. Its scope read answers by the server's rule (`swarm_read.agent_removal_scope`): null
 *   to someone who may not manage the agent; `workspace` for a hosted agent and for a local one
 *   first connected elsewhere; `permanent` for a local agent first connected here. `?scope=`
 *   makes the read fail once (`fail`), answer null (`none`), or take three seconds the first
 *   time only (`slow-first`) or every time (`slow`).
 * - Its `outcome` answers what the roster shows for that agent: removed, still here, or no row.
 * - Its removal records the command the real controller would send for the scope it was given
 *   (`removalCommand`), then takes the agent off the roster. `?remove=` makes the server refuse
 *   (`refused`), lose the answer once after removing (`lost`), lose it without removing while
 *   the roster stops holding the agent's row (`lost-missing`) or still shows it (`lost-still`),
 *   refuse the permanent command because someone else already took the agent out of this
 *   workspace (`already`), or take two seconds (`slow`). Three more lose the first answer and
 *   refuse the second press with a 403: the removal had happened and the roster cannot be read
 *   the first time (`lost-refused`), it had not and the roster has no row for the agent
 *   (`lost-refused-missing`), and the roster shows the agent live (`lost-refused-still`: the
 *   first request did nothing, or it removed the agent and someone added it back; the page
 *   cannot tell which).
 */
function LiveShell({ initial }: { readonly initial: WorkspaceControllerState }) {
  const [state, setState] = useState(initial);
  const stateRef = useRef(state);
  stateRef.current = state;
  const runtime = useMemo(() => {
    const failSends = new URLSearchParams(window.location.search).get("send") === "fail";
    const reactMode = new URLSearchParams(window.location.search).get("react");
    const filesMode = new URLSearchParams(window.location.search).get("files");
    const makeCapturePngBlob = async (): Promise<Blob> => {
      const canvas = document.createElement("canvas");
      canvas.width = 640;
      canvas.height = 360;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.fillStyle = "#121318";
        ctx.fillRect(0, 0, 640, 360);
        ctx.strokeStyle = "#1F2128";
        ctx.lineWidth = 1;
        for (let y = 72; y < 320; y += 56) {
          ctx.beginPath();
          ctx.moveTo(48, y);
          ctx.lineTo(592, y);
          ctx.stroke();
        }
        ctx.strokeStyle = "#80963A";
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        const pts: ReadonlyArray<readonly [number, number]> = [
          [48, 286], [120, 272], [190, 260], [260, 210], [320, 148],
          [380, 176], [440, 240], [510, 264], [592, 278],
        ];
        pts.forEach(([x, y], idx) => (idx === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y)));
        ctx.stroke();
        ctx.fillStyle = "#F0F0ED";
        ctx.font = "600 15px Outfit, sans-serif";
        ctx.fillText("Staging backfill lock duration (max 180ms)", 48, 44);
      }
      const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/png"));
      if (blob) return blob;
      const raw = atob("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==");
      return new Blob([Uint8Array.from(raw, (c) => c.charCodeAt(0))], { type: "image/png" });
    };
    const later = <T,>(value: T, ms = 60) => new Promise<T>((done) => window.setTimeout(() => done(value), ms));
    const feedSignals = (target: ActiveFeedTarget) =>
      target.kind === "conversation"
        ? SEED_DM_SIGNALS
        : target.channelId === "ch-launch"
          ? initial.signals
          : target.channelId === "ch-billing"
            ? SEED_UNREAD_CHANNEL_SIGNALS
            : [];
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
    const ownership = createCaptureOwnership(() => stateRef.current);
    const base = inertRuntime(initial, ownership);
    const applyAccountChange = (nextAccounts: WorkspaceControllerState["accounts"], nextActive: WorkspaceControllerState["activeAccount"]) => {
      const removed = stateRef.current.accounts
        .map((account) => account.loginId)
        .filter((loginId) => !nextAccounts.some((account) => account.loginId === loginId));
      stateRef.current = { ...stateRef.current, accounts: nextAccounts, activeAccount: nextActive };
      if (removed.length > 0 || nextAccounts.length === 0) {
        void ownership.runLockedErasure(removed, { all: nextAccounts.length === 0 });
      }
      base.drafts.reconcileAccounts(nextAccounts, nextActive?.loginId ?? null);
      setState((current) => ({ ...current, accounts: nextAccounts, activeAccount: nextActive }));
    };
    window.__captureIncoming = (body) => void append(body, null, { kind: "user", id: "u-dev", displayName: "Dev Raman" });
    window.__captureIncomingThreadReply = (rootId, body) =>
      void append(body, rootId, { kind: "user", id: "u-dev", displayName: "Dev Raman" });
    // Another section is opened by something other than a click on the page (a dialog covers the
    // navigation while it is open, so a claim cannot get there by clicking).
    window.__captureGoTo = (section) => setState((current) => ({ ...current, section }));
    // The person switches to their other signed-in account, with the same workspace open.
    window.__captureSwitchAccount = () => {
      const current = stateRef.current;
      const next = current.accounts.find((account) => account.loginId !== current.activeAccount?.loginId) ?? current.activeAccount;
      applyAccountChange(current.accounts, next);
    };
    window.__captureSwitchWorkspace = (workspaceId) =>
      setState((current) => ({ ...current, activeWorkspaceId: workspaceId }));
    window.__captureSignOut = (loginId) => {
      const current = stateRef.current;
      const targetId = loginId ?? current.activeAccount?.loginId ?? null;
      if (!targetId) return;
      const remaining = current.accounts.filter((account) => account.loginId !== targetId);
      const nextActive = current.activeAccount?.loginId === targetId ? (remaining[0] ?? null) : current.activeAccount;
      applyAccountChange(remaining, nextActive);
    };
    window.__captureSignOutAll = () => {
      applyAccountChange([], null);
    };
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
    const removedOnServer = new Set<string>();
    const hiddenFromRoster = new Set<string>();
    const outcomes: string[] = [];
    window.__captureRemovalOutcomes = outcomes;
    const addMode = new URLSearchParams(window.location.search).get("add");
    const adds: NonNullable<Window["__captureAdds"]> = [];
    window.__captureAdds = adds;
    let addLists = 0;
    let directory: AccountAgent[] = SEED_DIRECTORY;
    const memberships: string[] = [];
    window.__captureAddMemberships = memberships;
    // A watch for an agent that joins from its app. `?connect=beginfail`: the first read of
    // the agents that are here fails. `?connect=readfail`: the first two reads of the watch fail.
    const connectMode = new URLSearchParams(window.location.search).get("connect");
    let connectBegins = 0;
    let connectReads = 0;
    const arrived: Array<WorkspaceControllerState["roster"][number]> = [];
    window.__captureJoin = (name, as = {}) => {
      arrived.push({ principalId: `a-joined-${arrived.length + 1}`, name, ownerUserId: as.owner ?? stateRef.current.activeAccount?.userId ?? "", transport: as.transport ?? "hosted_mcp", model: null });
    };
    /** The server's agents for this workspace: the page's list, and those that have joined since it was read. */
    const serverAgents = () => [...stateRef.current.roster, ...arrived.filter((agent) => !stateRef.current.roster.some((seat) => seat.principalId === agent.principalId))];
    // Lists & docs access. `?access=refused`: the server refuses (Lists & docs here is someone's
    // "Just me"). `lost`: the first answer is lost and it had happened. `lost-not`: the first answer
    // is lost and it had not. `lost-refused`: the first answer is lost (not happened), and the second
    // press is refused. `slow`: two seconds.
    const accessMode = new URLSearchParams(window.location.search).get("access");
    const accessSends: NonNullable<Window["__captureAccessSends"]> = [];
    window.__captureAccessSends = accessSends;
    let accessOnServer = false;
    let accessReads = 0;
    let loseRename = new URLSearchParams(window.location.search).get("rename") === "lost";
    let lostRename: (() => void) | null = null;
    const overrides: Record<string, unknown> = {
      postSignal: async (input: { body: string; parentSignalId?: string | null; inReplyToId?: string | null }) => {
        // As the controller does: in a channel the body's tags are read first, and a send that
        // cannot name who it means stops here. What is stored is what the sender wrote.
        const { activeFeed, channels, members, roster, channelMembersByChannel, activeAccount } = stateRef.current;
        const channel = activeFeed?.kind === "channel" && !input.inReplyToId
          ? channels.find((row) => row.channelId === activeFeed.channelId) : null;
        const outcome = channel
          ? channelMentions({
              channel, members, agents: roster, viewerUserId: activeAccount?.userId ?? null,
              channelMembers: channelMembersByChannel[channel.channelId.toLowerCase()] ?? [],
            }).resolve(input.body)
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
        // Agents that joined since the list was read are on it now.
        setState((current) => ({ ...current, roster: [...current.roster, ...arrived.filter((agent) => !current.roster.some((seat) => seat.principalId === agent.principalId))] }));
      },
      // As the controller does: bound to the account and workspace open when it is opened; the
      // person's own live agents are read by the watch itself and remembered; a join is one that
      // is not among them. Nothing is sent.
      beginAgentConnect: (): AgentConnectQuestion => {
        const opened = { login: stateRef.current.activeAccount?.loginId ?? null, user: stateRef.current.activeAccount?.userId ?? "", workspace: stateRef.current.activeWorkspaceId };
        const isCurrent = () => (stateRef.current.activeAccount?.loginId ?? null) === opened.login && stateRef.current.activeWorkspaceId === opened.workspace;
        const stillOpenedContext = () => {
          if (!isCurrent()) throw Object.assign(new Error("The account or the workspace changed since this was opened."), { name: "StaleContextError" });
        };
        const mine = () => serverAgents().filter((agent) => agent.ownerUserId === opened.user);
        let known: ReadonlySet<string> | null = null;
        return {
          isCurrent,
          begin: async () => {
            stillOpenedContext();
            known = null;
            connectBegins += 1;
            window.__captureConnectBegins = connectBegins;
            await later(null, 90);
            stillOpenedContext();
            if (connectMode === "beginfail" && connectBegins === 1) throw new CloudTransportError(503, "http_503", "Cloud read failed (http_503).");
            known = new Set(mine().map((agent) => agent.principalId));
          },
          joined: async (name: string) => {
            stillOpenedContext();
            if (known === null) throw new Error("This watch has not read the agents that were here when it began.");
            connectReads += 1;
            window.__captureConnectReads = connectReads;
            await later(null, 90);
            stillOpenedContext();
            if (connectMode === "readfail" && connectReads <= 2) throw new CloudTransportError(503, "http_503", "Cloud read failed (http_503).");
            return joinAttemptMatch(mine(), { ownerUserId: opened.user, known, name });
          },
        };
      },
      // As the controller does: bound to the account and workspace open when it is opened; one
      // request id per role for this opening.
      beginListsAccess: (): ListsAccessQuestion => {
        const opened = { login: stateRef.current.activeAccount?.loginId ?? null, workspace: stateRef.current.activeWorkspaceId };
        const isCurrent = () => (stateRef.current.activeAccount?.loginId ?? null) === opened.login && stateRef.current.activeWorkspaceId === opened.workspace;
        const stillOpenedContext = () => {
          if (!isCurrent()) throw Object.assign(new Error("The account or the workspace changed since this was opened."), { name: "StaleContextError" });
        };
        const ids = new Map<string, string>();
        return {
          isCurrent,
          confirm: async (role) => {
            stillOpenedContext();
            const commandId = ids.get(role) ?? `00000000-0000-4000-8000-${String((commandIds += 1)).padStart(12, "0")}`;
            ids.set(role, commandId);
            const first = accessSends.length === 0;
            const sent = (answer: string) => accessSends.push({ commandId, role, answer });
            await later(null, accessMode === "slow" ? 2000 : 90);
            stillOpenedContext();
            if (accessMode === "refused") {
              sent("refused");
              throw new HouseholdRefusedError("workspace_boundary_mismatch");
            }
            if (accessMode === "lost" && first) {
              accessOnServer = true;
              sent("lost");
              throw new TypeError("Failed to fetch");
            }
            if ((accessMode === "lost-not" || accessMode === "lost-refused") && first) {
              sent("lost, not confirmed");
              throw new TypeError("Failed to fetch");
            }
            if (accessMode === "lost-refused") {
              sent("refused");
              throw new HouseholdRefusedError("human_confirmation_required");
            }
            accessOnServer = true;
            sent("committed");
          },
          readBack: async () => {
            stillOpenedContext();
            accessReads += 1;
            window.__captureAccessReads = accessReads;
            await later(null, 90);
            return accessOnServer ? "confirmed" : "not_confirmed";
          },
        };
      },
      beginAgentAdd: (): AgentAddQuestion => {
        const opened = { login: stateRef.current.activeAccount?.loginId ?? null, workspace: stateRef.current.activeWorkspaceId };
        const isCurrent = () => (stateRef.current.activeAccount?.loginId ?? null) === opened.login && stateRef.current.activeWorkspaceId === opened.workspace;
        const stillOpenedContext = () => {
          if (!isCurrent()) throw Object.assign(new Error("The account or the workspace changed since this was opened."), { name: "StaleContextError" });
        };
        const ids = new Map<string, string>();
        return {
          isCurrent,
          list: async () => {
            stillOpenedContext();
            addLists += 1;
            const thisRead = addLists;
            window.__captureAddLists = addLists;
            await later(null, 90);
            if (addMode === "listfail" && addLists === 1) throw new CloudTransportError(503, "http_503", "Cloud read failed (http_503).");
            // `late`: the first read takes three seconds and then fails; later ones answer at once.
            if (addMode === "late" && thisRead === 1) {
              await later(null, 3000);
              throw new CloudTransportError(503, "http_503", "Cloud read failed (http_503).");
            }
            if (addMode === "none") return [];
            const workspace = stateRef.current.workspaces.find((entry) => entry.workspaceId === opened.workspace);
            return addableAccountAgents(directory, opened.workspace ?? "", workspace?.orgId ?? "").sort((a, b) => a.name.localeCompare(b.name));
          },
          membership: async (principalId: string) => {
            stillOpenedContext();
            memberships.push(principalId);
            await later(null, 90);
            // `lost-refused-member`: the directory cannot be read the first time it is asked.
            if (addMode === "lost-refused-member" && memberships.length === 1) throw new CloudTransportError(503, "http_503", "Cloud read failed (http_503).");
            const row = directory.find((entry) => entry.id === principalId);
            if (!row) return "unknown";
            if (isLiveInWorkspace(row, opened.workspace ?? "")) return "member";
            // As the controller does: "not here" only when a row shows it.
            return row.revokedAt !== null || row.workspaces.some((place) => place.id === opened.workspace && place.revokedAt !== null) ? "not_member" : "unknown";
          },
          add: async (principalId: string) => {
            stillOpenedContext();
            const commandId = ids.get(principalId) ?? `00000000-0000-4000-8000-${String((commandIds += 1)).padStart(12, "0")}`;
            ids.set(principalId, commandId);
            const sent = (answer: string) => adds.push({ principalId, commandId, answer });
            await later(null, addMode === "slow" ? 2000 : 90);
            const agent = directory.find((entry) => entry.id === principalId);
            // The edge refuses with a bare 403 for every reason it has. Here: a connected app with no live connection.
            if (!agent || agent.revokedAt !== null || (addMode === "refused" && agent.transport === "hosted_mcp")) {
              sent("refused");
              throw new CloudTransportError(403, "forbidden", "Cloud command failed (forbidden).");
            }
            const apply = () => {
              directory = directory.map((entry) => (entry.id === principalId ? { ...entry, workspaces: [...entry.workspaces.filter((w) => w.id !== opened.workspace), { id: opened.workspace ?? "", name: "Northwind", orgId: "org-northwind", orgName: "Northwind", revokedAt: null, archivedAt: null }] } : entry));
              setState((current) => ({ ...current, roster: [...current.roster.filter((seat) => seat.principalId !== principalId), { principalId, name: agent.name, ownerUserId: "u-maya", transport: agent.transport === "hosted_mcp" ? "hosted_mcp" : "local", model: agent.model }] }));
            };
            if (addMode === "lost" && !adds.some((add) => add.answer === "lost")) {
              apply();
              sent("lost");
              throw new TypeError("Failed to fetch");
            }
            // `lost-refused-member`: the answer is lost and the add DID happen; the second press is
            // refused with a 403 (as the server does once something else has changed since).
            if (addMode === "lost-refused-member") {
              if (!adds.some((add) => add.answer === "lost")) {
                apply();
                sent("lost");
                throw new TypeError("Failed to fetch");
              }
              sent("refused");
              throw new CloudTransportError(403, "forbidden", "Cloud command failed (forbidden).");
            }
            // `lost-taken-out`: the answer is lost; the add DID happen, and someone took the agent
            // out again before the directory was read. Its place here is marked removed. The second
            // press is refused, as the server does for a resend once the agent is out again.
            // `lost-noplace`: the answer is lost, the add did not happen, and the directory row has
            // no entry for this workspace at all. The second press is refused.
            if (addMode === "lost-taken-out" || addMode === "lost-noplace") {
              if (!adds.some((add) => add.answer.startsWith("lost"))) {
                if (addMode === "lost-taken-out") {
                  directory = directory.map((entry) => (entry.id === principalId ? { ...entry, workspaces: [...entry.workspaces.filter((w) => w.id !== opened.workspace), { id: opened.workspace ?? "", name: "Northwind", orgId: "org-northwind", orgName: "Northwind", revokedAt: "2026-11-30T17:41:00Z", archivedAt: null }] } : entry));
                  sent("lost");
                } else {
                  sent("lost, not added");
                }
                throw new TypeError("Failed to fetch");
              }
              sent("refused");
              throw new CloudTransportError(403, "forbidden", "Cloud command failed (forbidden).");
            }
            // `lost-removed`: the answer is lost, the add did NOT happen, and by the next read the
            // agent has been removed for good, so it is no longer offered either. Once.
            if (addMode === "lost-removed" && !adds.some((add) => add.answer === "lost, not added")) {
              directory = directory.map((entry) => (entry.id === principalId ? { ...entry, revokedAt: "2026-11-30T17:42:00Z" } : entry));
              sent("lost, not added");
              throw new TypeError("Failed to fetch");
            }
            // `lost-missing`: the same, and the directory's next answer does not hold its row at all.
            if (addMode === "lost-missing" && !adds.some((add) => add.answer === "lost, not added")) {
              directory = directory.filter((entry) => entry.id !== principalId);
              sent("lost, not added");
              throw new TypeError("Failed to fetch");
            }
            apply();
            sent("accepted");
          },
        };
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
          outcome: async () => {
            stillOpenedContext();
            outcomes.push(principalId);
            await later(null, 90);
            // `lost-refused`: the roster cannot be read the first time it is asked.
            if (removeMode === "lost-refused" && outcomes.length === 1) throw new CloudTransportError(503, "http_503", "Cloud read failed (http_503).");
            // The roster's answer, read for this one agent: its row marked removed, its row live,
            // or no row for it at all (as when the read is cut short).
            if (removedOnServer.has(principalId)) return "removed";
            return hiddenFromRoster.has(principalId) ? "unknown" : "still_here";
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
              removedOnServer.add(principalId);
              lostRemoval = apply;
              sent("lost");
              throw new TypeError("Failed to fetch");
            }
            // `lost-missing`: the answer is lost and the removal did NOT happen; the roster's next
            // answer does not hold the agent's row (the read is cut at the server's row cap). Once.
            if (removeMode === "lost-missing" && !removals.some((removal) => removal.answer === "lost, not removed")) {
              hiddenFromRoster.add(principalId);
              lostRemoval = apply;
              sent("lost, not removed");
              throw new TypeError("Failed to fetch");
            }
            // `already`: someone else took the agent out of this workspace only, a moment ago. The
            // permanent command is refused as already revoked; the roster marks the row removed
            // and stops listing it at the next read. The agent lives on in its other workspaces.
            if (removeMode === "already") {
              removedOnServer.add(principalId);
              lostRemoval = apply;
              sent("refused: principal_revoked");
              throw new CloudTransportError(409, "principal_revoked", "The server rejected the command (principal_revoked).", "agent principal is already revoked");
            }
            // The first answer is lost; the second press is refused with a 403. Whether the first
            // request removed the agent, and what the roster can say about it, is the mode's.
            if (removeMode === "lost-refused" || removeMode === "lost-refused-missing" || removeMode === "lost-refused-still") {
              if (!removals.some((removal) => removal.answer.startsWith("lost"))) {
                if (removeMode === "lost-refused") {
                  removedOnServer.add(principalId);
                  lostRemoval = apply;
                  sent("lost");
                } else {
                  if (removeMode === "lost-refused-missing") hiddenFromRoster.add(principalId);
                  sent("lost, not removed");
                }
                throw new TypeError("Failed to fetch");
              }
              sent("refused");
              throw new CloudTransportError(403, "forbidden", "Cloud command failed (forbidden).");
            }
            // `lost-still`: the answer is lost, the removal did not happen, and the roster still shows it. Once.
            if (removeMode === "lost-still" && !removals.some((removal) => removal.answer === "lost, not removed")) {
              sent("lost, not removed");
              throw new TypeError("Failed to fetch");
            }
            removedOnServer.add(principalId);
            apply();
            sent("accepted");
          },
        };
      },
      refreshOverview: async () => {
        window.__captureOverviewReads = (window.__captureOverviewReads ?? 0) + 1;
        const script = window.__captureOverviewScript;
        if (!script || script.mode === "noop") return;
        const applyOutcome = (outcome: "refresh" | "refresh-no-title" | "fail") => {
          if (outcome === "fail") {
            setState((current) => ({
              ...current,
              overview: null,
              failedReads: current.failedReads.includes("overview") ? current.failedReads : [...current.failedReads, "overview"],
            }));
            return;
          }
          const receivedAtMs = Date.now();
          const nextOverview =
            outcome === "refresh-no-title"
              ? {
                  ...SEED_OVERVIEW,
                  receivedAtMs,
                  agents: {
                    ...SEED_OVERVIEW.agents,
                    "a-builder": {
                      ...SEED_OVERVIEW.agents["a-builder"]!,
                      facts: {
                        ...SEED_OVERVIEW.agents["a-builder"]!.facts,
                        doing: SEED_OVERVIEW.agents["a-builder"]!.facts.doing
                          ? { ...SEED_OVERVIEW.agents["a-builder"]!.facts.doing, title: null }
                          : null,
                      },
                    },
                  },
                }
              : { ...SEED_OVERVIEW, receivedAtMs };
          setState((current) => ({
            ...current,
            overview: nextOverview,
            failedReads: current.failedReads.filter((list) => list !== "overview"),
          }));
        };
        if (script.mode === "hold") {
          const outcome = await new Promise<"refresh" | "refresh-no-title" | "fail">((resolve) => {
            script.resolveHeld = resolve;
          });
          applyOutcome(outcome);
          return;
        }
        applyOutcome(script.mode);
      },
      refreshWaiting: async () => {},
      answerChoice: async (signalId: string) => {
        await later(null, 50);
        setState((current) => {
          const remaining = current.waitingAsks.filter((ask) => ask.signal_id !== signalId);
          return { ...current, waitingAsks: remaining, waitingAsksTotal: remaining.length };
        });
        return { ok: true as const };
      },
      answerPlainAsk: async (signalId: string) => {
        await later(null, 50);
        setState((current) => {
          const remaining = current.waitingAsks.filter((ask) => ask.signal_id !== signalId);
          return { ...current, waitingAsks: remaining, waitingAsksTotal: remaining.length };
        });
        return { ok: true as const };
      },
      assignTodo: async (todo: TodoItem, input: { to: TodoParty | null; start?: "now" | "queue" }) => {
        const updated = { ...todo, assignee: input.to, version: todo.version + 1,
          state: input.start === "now" ? "doing" as const : todo.state };
        setState((current) => ({ ...current, todos: current.todos.map((item) => item.todoId === todo.todoId ? updated : item),
          activeTodoDetail: current.activeTodoDetail?.todoId === todo.todoId ? updated : current.activeTodoDetail,
          waitingTodos: current.waitingTodos.filter((item) => item.todo_id !== todo.todoId),
          waitingTodosTotal: current.waitingTodos.filter((item) => item.todo_id !== todo.todoId).length }));
        return { status: "committed", todo: updated };
      },
      readTodoDetail: async (todoId: string, openDetail = true) => {
        const found = stateRef.current.todos.find((item) => item.todoId === todoId) ?? null;
        if (openDetail) setState((current) => ({ ...current, activeTodoDetail: found, activeTodoComments: [] }));
        return found;
      },
      closeTodoDetail: () => setState((current) => ({ ...current, activeTodoDetail: null, activeTodoComments: [] })),
      decideApprovalEntry: async (entry: { todoId: string }, decision: "approve" | "decline") => {
        await later(null, 50);
        setState((current) => {
          const remaining = current.waitingTodos.filter((item) => item.todo_id !== entry.todoId);
          return {
            ...current,
            waitingTodos: remaining,
            waitingTodosTotal: remaining.length,
            todos: current.todos.map((item) =>
              item.todoId === entry.todoId
                ? { ...item, state: "done", decisionStatus: decision === "approve" ? "approved" : "declined" }
                : item,
            ),
          };
        });
        return { status: "committed" as const, todo: stateRef.current.todos[0]! };
      },
      decideApproval: async (todo: { todoId: string }, decision: "approve" | "decline") => {
        await later(null, 50);
        setState((current) => {
          const remaining = current.waitingTodos.filter((item) => item.todo_id !== todo.todoId);
          return {
            ...current,
            waitingTodos: remaining,
            waitingTodosTotal: remaining.length,
            activeTodoDetail: null,
            todos: current.todos.map((item) =>
              item.todoId === todo.todoId
                ? { ...item, state: "done", decisionStatus: decision === "approve" ? "approved" : "declined" }
                : item,
            ),
          };
        });
        return { status: "committed" as const, todo: stateRef.current.todos[0]! };
      },
      answerOffer: async (todo: { todoId: string }) => {
        await later(null, 50);
        setState((current) => {
          const remaining = current.waitingTodos.filter((item) => item.todo_id !== todo.todoId);
          return {
            ...current,
            waitingTodos: remaining,
            waitingTodosTotal: remaining.length,
            activeTodoDetail: null,
            todos: current.todos.map((item) => (item.todoId === todo.todoId ? { ...item, offer: null } : item)),
          };
        });
        return { status: "committed" as const, todo: stateRef.current.todos[0]! };
      },
      answerOfferEntry: async (entry: { todoId: string }) => {
        await later(null, 50);
        setState((current) => {
          const remaining = current.waitingTodos.filter((item) => item.todo_id !== entry.todoId);
          return {
            ...current,
            waitingTodos: remaining,
            waitingTodosTotal: remaining.length,
            todos: current.todos.map((item) => (item.todoId === entry.todoId ? { ...item, offer: null } : item)),
          };
        });
        return { status: "committed" as const, todo: stateRef.current.todos[0]! };
      },
      markWaitingTodoDone: async (entry: { todoId: string }) => {
        await later(null, 50);
        setState((current) => {
          const remaining = current.waitingTodos.filter((item) => item.todo_id !== entry.todoId);
          return {
            ...current,
            waitingTodos: remaining,
            waitingTodosTotal: remaining.length,
            todos: current.todos.map((item) => (item.todoId === entry.todoId ? { ...item, state: "done" } : item)),
          };
        });
        return { status: "committed" as const, todo: stateRef.current.todos[0]! };
      },
      retryFailedReads: async (options: { except?: string[] } = {}) => {
        (window.__captureRetries ??= []).push(options.except ?? []);
        // As the controller does: every failed list but the ones left out is read again.
        await later(null, 90);
        // Lists & docs access confirmed on the server: the to-do list now reads.
        if (accessOnServer) setState((current) => (current.failedReads.includes("todos") ? { ...current, todos: SEED_STATE.todos, waitingTodos: SEED_STATE.waitingTodos, waitingTodosTotal: SEED_STATE.waitingTodosTotal, todosRefusal: null, failedReads: current.failedReads.filter((list) => list !== "todos") } : current));
        if (options.except?.includes("overview")) return;
        setState((current) => (current.failedReads.includes("overview") ? { ...current, overview: { ...SEED_OVERVIEW, receivedAtMs: Date.now() }, failedReads: current.failedReads.filter((list) => list !== "overview") } : current));
      },
      openWorkspace: async (workspaceId: string) => {
        window.__captureOpenedWorkspace = workspaceId;
      },
      markActiveRead: async () => {
        window.__captureReadReports = (window.__captureReadReports ?? 0) + 1;
        setState((current) => {
          const feed = current.activeFeed;
          const newest = current.signals.at(-1);
          if (!feed || !newest) return current;
          if (feed.kind === "channel") {
            return {
              ...current,
              channels: current.channels.map((c) =>
                c.channelId === feed.channelId
                  ? { ...c, unreadCount: 0, readThroughAt: newest.createdAt, readThroughId: newest.id }
                  : c,
              ),
            };
          }
          return {
            ...current,
            conversations: current.conversations.map((c) =>
              c.conversationId === feed.conversationId
                ? { ...c, unreadCount: 0, readThroughAt: newest.createdAt, readThroughId: newest.id }
                : c,
            ),
          };
        });
      },
      setActiveThreadRoot: (id: string | null) => setState((current) => ({ ...current, activeThreadRootId: id })),
      toggleReaction: async (signalId: string, emoji: string): Promise<ReactionToggleResult> => {
        const viewerId = stateRef.current.activeAccount?.userId ?? "";
        const target = stateRef.current.signals.find((s) => s.id === signalId);
        if (!viewerId || !target) return { ok: false, message: "That message is no longer available." };
        const existing = target.reactions?.find((g) => g.emoji === emoji);
        const mode: "add" | "remove" = existing && hasViewerReacted(existing, viewerId) ? "remove" : "add";
        const inverseMode: "add" | "remove" = mode === "add" ? "remove" : "add";
        (window.__captureReactions ??= []).push({ signalId, emoji, mode });
        const applyMode = (m: "add" | "remove") => {
          setState((current) => ({
            ...current,
            signals: current.signals.map((sig) => {
              if (sig.id !== signalId) return sig;
              const next = applyReactionToggle(sig.reactions, { emoji, viewerUserId: viewerId, mode: m });
              if (next.length > 0) return { ...sig, reactions: next };
              const { reactions: _removed, ...rest } = sig;
              return rest;
            }),
          }));
        };
        applyMode(mode);
        await later(null, 40);
        if (reactMode === "limit" && mode === "add") {
          applyMode(inverseMode);
          return {
            ok: false,
            message: "You already have 64 reactions on this message. Remove one to add another.",
          };
        }
        if (reactMode === "fail") {
          applyMode(inverseMode);
          return { ok: false, message: "Could not save that reaction." };
        }
        return { ok: true, changed: true };
      },
      setSection: (section: WorkspaceControllerState["section"]) => setState((current) => ({ ...current, section })),
      refreshFiles: async () => {
        window.__captureFileRefreshes = (window.__captureFileRefreshes ?? 0) + 1;
        await later(null, 60);
        if (filesMode === "refreshfail") throw new CloudTransportError(503, "http_503", "Files did not refresh.");
      },
      loadAttachmentBlob: async (input: { readonly fileId: string; readonly versionN?: number | null }) => {
        (window.__captureFileDownloads ??= []).push({ fileId: input.fileId, versionN: input.versionN ?? null });
        await later(null, 50);
        if (filesMode === "downloadfail") throw new CloudTransportError(404, "file_not_found", "no live version");
        const found = stateRef.current.files.find((f) => f.fileId === input.fileId);
        const blob =
          found?.contentType === "image/png"
            ? await makeCapturePngBlob()
            : new Blob([`capture bytes for ${found?.name ?? input.fileId}\n`], { type: found?.contentType ?? "application/octet-stream" });
        return { blob, contentWarning: FILE_CONTENT_WARNING };
      },
      uploadWorkspaceFile: async (
        file: File,
        options: { readonly channelId?: string | null; readonly onProgress?: (status: string) => void } = {},
      ): Promise<WorkspaceFileUploadResult> => {
        const validated = validateWorkspaceUploadFile(file);
        if (!validated.ok) return { status: "refused", message: validated.message };
        options.onProgress?.(`Uploading ${validated.name}…`);
        await later(null, 60);
        if (filesMode === "uploadfail") {
          return { status: "refused", message: "This workspace has reached its storage limit." };
        }
        (window.__captureFileUploads ??= []).push({
          name: validated.name,
          size: validated.sizeBytes,
          contentType: validated.contentType,
        });
        const targetChannel = options.channelId
          ? (stateRef.current.channels.find((c) => c.channelId.toLowerCase() === options.channelId!.toLowerCase()) ?? null)
          : null;
        const effectiveChannelId = targetChannel && !targetChannel.isGeneral ? targetChannel.channelId : null;
        const existing = stateRef.current.files.find(
          (f) => f.name.toLowerCase() === validated.name.toLowerCase() && (f.channelId ?? null) === effectiveChannelId,
        );
        const fileId = existing?.fileId ?? `f9999999-9999-4999-8999-${String(stateRef.current.files.length + 1).padStart(12, "0")}`;
        const versionN = (existing?.currentVersion ?? 0) + 1;
        const uploadedAt = new Date().toISOString();
        setState((current) => ({
          ...current,
          files: [
            {
              fileId,
              name: validated.name,
              contentType: validated.contentType,
              sizeBytes: validated.sizeBytes,
              sha256: null,
              currentVersion: versionN,
              uploadedByKind: "user",
              uploadedBy: current.activeAccount?.userId ?? "u-maya",
              uploadedAt,
              downloadUrl: null,
              contentWarning: FILE_CONTENT_WARNING,
              scope: effectiveChannelId ? "channel" : "workspace",
              channelId: effectiveChannelId,
              channelSlug: effectiveChannelId ? (targetChannel?.slug ?? null) : null,
            },
            ...current.files.filter((f) => f.fileId !== fileId),
          ],
        }));
        return { status: "uploaded", fileId, versionN, name: validated.name };
      },
      refreshBrainMemories: async () => stateRef.current.brainMemories,
      closeBrainPage: () => setState((current) => ({ ...current, activeBrainPage: null })),
      openBrainTopic: async (target: string | { readonly topic?: string; readonly fileId?: string | null; readonly channelId?: string | null }) => {
        const req = typeof target === "string" ? { topic: target } : target;
        const found = req.fileId
          ? stateRef.current.brainTopics.find((t) => t.fileId === req.fileId) ?? null
          : stateRef.current.brainTopics.find(
              (t) => t.topic === req.topic && (req.channelId ? t.channelId === req.channelId || t.scope === "workspace" : t.scope === "workspace"),
            ) ?? null;
        if (!found) return null;
        const detail = {
          ...(found.fileId ? { fileId: found.fileId } : {}),
          topic: found.topic,
          title: found.title,
          body: `# ${found.title}\n\n${found.excerpt ?? ""}`,
          ...(found.currentVersion !== undefined ? { currentVersion: found.currentVersion } : {}),
          updatedAt: found.updatedAt,
          ...(found.updatedByKind !== undefined ? { updatedByKind: found.updatedByKind } : {}),
          updatedBy: found.updatedBy,
          backlinks: [],
          scope: found.scope,
          channelId: found.channelId,
          channelSlug: found.channelSlug,
        };
        setState((current) => ({ ...current, activeBrainPage: detail }));
        return detail;
      },
      saveBrainTopic: async (input: { readonly topic: string; readonly title?: string; readonly body: string; readonly channelId?: string | null }) => {
        const targetChannel = input.channelId
          ? (stateRef.current.channels.find((c) => c.channelId === input.channelId) ?? null)
          : null;
        const effectiveChannelId = targetChannel && !targetChannel.isGeneral ? targetChannel.channelId : null;
        const fileId = `b9999999-9999-4999-8999-${String(stateRef.current.brainTopics.length + 1).padStart(12, "0")}`;
        const nowIso = new Date().toISOString();
        const detail = {
          fileId,
          topic: input.topic,
          title: input.title?.trim() || input.topic,
          body: input.body,
          currentVersion: 1,
          updatedAt: nowIso,
          updatedByKind: "user" as const,
          updatedBy: stateRef.current.activeAccount?.userId ?? "u-maya",
          backlinks: [],
          scope: effectiveChannelId ? ("channel" as const) : ("workspace" as const),
          channelId: effectiveChannelId,
          channelSlug: effectiveChannelId ? (targetChannel?.slug ?? null) : null,
        };
        setState((current) => ({
          ...current,
          brainTopics: [
            {
              fileId,
              topic: detail.topic,
              title: detail.title,
              currentVersion: 1,
              updatedAt: nowIso,
              updatedByKind: "user",
              updatedBy: detail.updatedBy,
              excerpt: "",
              scope: detail.scope,
              channelId: detail.channelId,
              channelSlug: detail.channelSlug,
            },
            ...current.brainTopics.filter((t) => !(t.topic === detail.topic && t.channelId === detail.channelId)),
          ],
          activeBrainPage: detail,
        }));
        return detail;
      },
      setChannelLead: async (channelId: string, lead: ChannelLead) => {
        setState((current) => ({ ...current, channels: current.channels.map((channel) => channel.channelId === channelId
          ? { ...channel, leadMode: lead.mode, leadAgentPrincipalId: lead.mode === "agent" ? lead.principalId : null }
          : channel) }));
        return { ok: true };
      },
      loadChannelAccess: async (channelId: string) => {
        const key = channelId.toLowerCase();
        setState((current) => ({
          ...current,
          channelMembersLoaded: { ...current.channelMembersLoaded, [key]: true },
        }));
        return stateRef.current.channelMembersByChannel[key] ?? [];
      },
      admitChannelMembers: async (channelId: string, targets: readonly { readonly kind: "user" | "agent"; readonly id: string }[]) => {
        const key = channelId.toLowerCase();
        const existing = stateRef.current.channelMembersByChannel[key] ?? [];
        const added = targets
          .filter((t) => !existing.some((e) => e.kind === t.kind && e.id === t.id))
          .map((t) => ({
            channelId: key,
            kind: t.kind,
            id: t.id,
            isManager: false,
            createdAt: new Date().toISOString(),
          }));
        const next = [...existing, ...added];
        setState((current) => ({
          ...current,
          channelMembersByChannel: { ...current.channelMembersByChannel, [key]: next },
          channelMembersLoaded: { ...current.channelMembersLoaded, [key]: true },
        }));
        return { ok: true as const, members: next };
      },
      removeChannelMember: async (channelId: string, target: { readonly kind: "user" | "agent"; readonly id: string }) => {
        const key = channelId.toLowerCase();
        const next = (stateRef.current.channelMembersByChannel[key] ?? []).filter(
          (e) => !(e.kind === target.kind && e.id === target.id),
        );
        setState((current) => ({
          ...current,
          channelMembersByChannel: { ...current.channelMembersByChannel, [key]: next },
          channelMembersLoaded: { ...current.channelMembersLoaded, [key]: true },
        }));
        return { ok: true as const, members: next };
      },
      tombstoneWorkspaceFile: async (fileId: string): Promise<WorkspaceFileRemoveResult> => {
        await later(null, 50);
        if (filesMode === "removefail") {
          return { status: "refused", message: "Managed by Lists & docs." };
        }
        (window.__captureFileRemovals ??= []).push(fileId);
        setState((current) => ({
          ...current,
          files: current.files.filter((f) => f.fileId !== fileId),
        }));
        return { status: "removed", fileId, restorableUntil: "2026-12-30T17:42:00Z" };
      },
      selectWorkspace: async (workspaceId: string) => {
        setState((current) => ({ ...current, activeWorkspaceId: workspaceId }));
      },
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
    window.__captureRefreshPeople = () => (overrides.refreshPeople as () => Promise<void>)();
    window.__captureRefreshOverview = () => (overrides.refreshOverview as () => Promise<void>)();
    // Someone else removes an agent: it is off the roster at the next read.
    window.__captureDropAgent = (principalId) => setState((current) => ({ ...current, roster: current.roster.filter((agent) => agent.principalId !== principalId) }));
    const accountOverrides: Record<string, unknown> = {
      getActiveAccount: () => stateRef.current.activeAccount,
      getAccounts: () => stateRef.current.accounts,
      switchAccount: async (loginId: string) => {
        const current = stateRef.current;
        const target = current.accounts.find((account) => account.loginId === loginId);
        if (target) applyAccountChange(current.accounts, target);
      },
      signOut: async (loginId: string) => {
        window.__captureSignOut?.(loginId);
      },
      signOutAll: async () => {
        window.__captureSignOutAll?.();
      },
    };
    const accounts = new Proxy(base.accounts, {
      get: (target, key, receiver) => (typeof key === "string" && key in accountOverrides ? accountOverrides[key] : Reflect.get(target, key, receiver)),
    });
    const controller = new Proxy(base.controller, {
      get: (target, key, receiver) => (typeof key === "string" && key in overrides ? overrides[key] : Reflect.get(target, key, receiver)),
    });
    return { ...base, accounts, controller } as WebShellRuntime;
  }, [initial]);
  const content = state.section === "files" ? <CompanyFiles />
    : state.section === "roster" ? <CompanyRoster overview={state.overview} />
    : state.section === "brain" ? <CompanyBrain />
    : state.section === "todos" ? <CompanyTodos onOpenFeed={(target) => void runtime.controller.selectFeed(target)}
        onOpenBrainTopic={() => undefined} />
    : state.section === "settings" ? <CompanySettingsPage section="workspace" />
    : <CompanyChat onOpenBrainTopic={() => undefined} />;
  return <CompanyWorkspace runtime={runtime} state={state}>{content}</CompanyWorkspace>;
}

function shell(overrides: Partial<WorkspaceControllerState> = {}): ReactNode {
  // `?wsname=`: the open workspace carries this name, as its owners might have set it.
  const named = new URLSearchParams(window.location.search).get("wsname");
  const state = { ...SEED_STATE, ...overrides };
  return <LiveShell initial={named ? { ...state, workspaces: state.workspaces.map((workspace) => (workspace.workspaceId === state.activeWorkspaceId ? { ...workspace, name: named } : workspace)) } : state} />;
}

/**
 * The signed-in person's own agents, wherever they are, as the account directory lists them.
 * Field Ops is another workspace of the same organization; Harbor Labs belongs to another one.
 */
const here = (revokedAt: string | null = null) => ({ id: "ws-northwind", name: "Northwind", orgId: "org-northwind", orgName: "Northwind", revokedAt, archivedAt: null });
const fieldOps = { id: "ws-field", name: "Field Ops", orgId: "org-northwind", orgName: "Northwind", revokedAt: null, archivedAt: null };
const harbor = { id: "ws-harbor", name: "Harbor Labs", orgId: "org-harbor", orgName: "Harbor Labs", revokedAt: null, archivedAt: null };
const SEED_DIRECTORY: AccountAgent[] = [
  // Already here: not offered.
  { id: "a-builder", name: "Builder", model: "claude", transport: "local", revokedAt: null, workspaces: [here()] },
  { id: "a-ops", name: "Ops", model: null, transport: "local", revokedAt: null, workspaces: [here()] },
  // In another workspace of this organization: offered.
  { id: "a-courier", name: "Courier", model: "codex", transport: "local", revokedAt: null, workspaces: [fieldOps] },
  { id: "a-archivist", name: "Archivist", model: null, transport: "hosted_mcp", revokedAt: null, workspaces: [fieldOps] },
  // Taken out of this workspace earlier: offered, so a removal can be put back.
  { id: "a-returner", name: "Returner", model: "claude", transport: "local", revokedAt: null, workspaces: [here("2026-11-20T09:00:00Z")] },
  // Only in another organization, and removed for good: neither is offered.
  { id: "a-drifter", name: "Drifter", model: null, transport: "local", revokedAt: null, workspaces: [harbor] },
  { id: "a-gone", name: "Gone", model: null, transport: "local", revokedAt: "2026-11-01T09:00:00Z", workspaces: [fieldOps] },
];

/** Local agents of the seeded fleet that were first connected in another workspace. */
const FIRST_CONNECTED_ELSEWHERE = new Set(["a-scout"]);

/** The overview of a workspace nobody has connected an agent to. */
const workspaceOverviewNone = { ...SEED_OVERVIEW, agents: {} };

const STATES: Record<string, () => ReactNode> = {
  auth: () => <AuthScreen error={null} onSignIn={() => {}} />,
  "auth-error": () => <AuthScreen error="Sign-in was cancelled before it finished. Try again." onSignIn={() => {}} />,
  workspace: () => shell(),
  "unread-channel": () => shell({
    activeFeed: { kind: "channel", channelId: "ch-billing" },
    channels: SEED_STATE.channels.map((channel) =>
      channel.channelId === "ch-billing"
        ? {
            ...channel,
            unreadCount: SEED_UNREAD_CURSOR.unreadCount,
            readThroughAt: SEED_UNREAD_CURSOR.readThroughAt,
            readThroughId: SEED_UNREAD_CURSOR.readThroughId,
          }
        : channel,
    ),
    signals: SEED_UNREAD_CHANNEL_SIGNALS,
    signalsNextCursor: null,
  }),
  thread: () => shell({ activeThreadRootId: "s2" }),
  "thread-long": () => shell({
    activeThreadRootId: "s2",
    signals: [
      ...SEED_STATE.signals.filter((s) => s.parentSignalId !== "s2"),
      ...SEED_LONG_THREAD_REPLIES,
    ],
  }),
  dm: () => shell({ activeFeed: { kind: "conversation", conversationId: "dm-dev" }, signals: SEED_DM_SIGNALS }),
  "agent-dm": () => shell({
    activeFeed: { kind: "conversation", conversationId: "dm-builder" },
    signals: [SEED_STATE.signals[1]!, SEED_STATE.signals[7]!],
  }),
  "empty-channel": () => shell({ activeFeed: { kind: "channel", channelId: "ch-design" }, signals: [] }),
  waiting: () => shell({ section: "todos" }),
  "waiting-empty": () => shell({
    section: "todos",
    waitingAsks: [],
    waitingAsksTotal: 0,
    waitingAskChoices: {},
    waitingTodos: [],
    waitingTodosTotal: 0,
  }),
  "waiting-detail": () => shell({
    section: "todos",
    activeTodoDetail: SEED_STATE.todos[1] ?? null,
    activeTodoComments: [
      { commentId: "c1", authorName: "Dev Raman", body: "Dry-run checksum matched 100% on staging.", createdAt: SEED_STATE.todos[1]!.stateAt },
    ],
  }),
  "waiting-questions-refused": () => shell({
    section: "todos",
    todos: [],
    failedReads: ["todos"],
    todosRefusal: "content_consent_required",
    waitingTodos: [],
    waitingTodosTotal: 0,
  }),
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
  // A workspace with one agent: removing it leaves the list empty.
  "agents-one": () => shell({ section: "roster", roster: SEED_FLEET.filter((agent) => agent.principalId === "a-reviewer") }),
  brain: () => shell({ section: "brain" }),
  files: () => shell({ section: "files" }),
  "files-empty": () => shell({ section: "files", files: [] }),
  "files-loading": () => shell({ section: "files", files: [], loading: true, listsLoaded: false }),
  "files-failed": () => shell({ section: "files", files: [], failedReads: ["files"] }),
  "files-hostile": () => shell({
    section: "files",
    files: [
      {
        fileId: "f0000000-0000-4000-8000-000000000099",
        name: '<em data-hostile="true">owned</em>.md',
        contentType: "text/markdown",
        sizeBytes: 42,
        sha256: null,
        currentVersion: 1,
        uploadedByKind: "user",
        uploadedBy: "u-dev",
        uploadedAt: SEED_FILES[0]!.uploadedAt,
        downloadUrl: null,
        contentWarning: FILE_CONTENT_WARNING,
        scope: "workspace",
        channelId: null,
        channelSlug: null,
      },
      ...SEED_FILES,
    ],
  }),
  // The server refused the to-do list and said why (with no open questions above it).
  "todos-refused": () => shell({ section: "todos", todos: [], failedReads: ["todos"], todosRefusal: "content_consent_required", waitingAsks: [], waitingAsksTotal: 0, waitingAskChoices: {}, waitingTodos: [], waitingTodosTotal: 0 }),
  // Refused for every other reason the read has: the owner is offered to turn Lists & docs on; a member is not.
  "todos-closed": () => shell({ section: "todos", todos: [], failedReads: ["todos"], todosRefusal: "workspace_access_refused", waitingAsks: [], waitingAsksTotal: 0, waitingAskChoices: {}, waitingTodos: [], waitingTodosTotal: 0 }),
  "todos-closed-archived": () => shell({ section: "todos", todos: [], failedReads: ["todos"], todosRefusal: "workspace_access_refused", waitingAsks: [], waitingAsksTotal: 0, waitingAskChoices: {}, waitingTodos: [], waitingTodosTotal: 0, workspaces: SEED_STATE.workspaces.map((workspace) => (workspace.workspaceId === SEED_STATE.activeWorkspaceId ? { ...workspace, archivedAt: "2026-11-30T09:00:00Z" } : workspace)) }),
  "todos-refused-member": () => shell({ section: "todos", todos: [], failedReads: ["todos"], todosRefusal: "content_consent_required", waitingAsks: [], waitingAsksTotal: 0, waitingAskChoices: {}, waitingTodos: [], waitingTodosTotal: 0, members: SEED_STATE.members.map((member) => (member.userId === "u-maya" ? { ...member, role: "member" as const } : member)) }),
  "todos-closed-member": () => shell({ section: "todos", todos: [], failedReads: ["todos"], todosRefusal: "workspace_access_refused", waitingAsks: [], waitingAsksTotal: 0, waitingAskChoices: {}, waitingTodos: [], waitingTodosTotal: 0, members: SEED_STATE.members.map((member) => (member.userId === "u-maya" ? { ...member, role: "member" as const } : member)) }),
  "todos-closed-role-unknown": () => shell({ section: "todos", todos: [], failedReads: ["todos", "members"], todosRefusal: "workspace_access_refused", waitingAsks: [], waitingAsksTotal: 0, waitingAskChoices: {}, waitingTodos: [], waitingTodosTotal: 0 }),
  "todos-failed": () => shell({ section: "todos", todos: [], failedReads: ["todos"], todosRefusal: null, waitingAsks: [], waitingAsksTotal: 0, waitingAskChoices: {}, waitingTodos: [], waitingTodosTotal: 0 }),
  invitations: () => shell({ section: "invitations" }),
  settings: () => shell({ section: "settings" }),
  reconnecting: () => shell({ connectionStatus: "reconnecting", error: "Connection lost. Messages will send when you are back online." }),
  kit: () => <KitSheet />,
};

const id = new URLSearchParams(window.location.search).get("state") ?? "workspace";
const render = id.startsWith("new-agent-")
  ? () => captureNewAgent(id.slice("new-agent-".length), inertRuntime(SEED_STATE))
  : STATES[id];
const root = document.getElementById("root")!;
document.documentElement.dataset.captureState = id;
// `?shell=desktop`: as in the desktop shell, whose bridge is on the window. It opens https
// addresses only, so the app shows an app link as text to copy.
if (new URLSearchParams(window.location.search).get("shell") === "desktop") Object.assign(window, { commonswarmDesktop: {} });

const captureTools = new URLSearchParams(window.location.search).get("tools");
if (captureTools) {
  let enabled = true;
  let wake = captureTools === "pending";
  const unused = () => { throw new Error("Unexpected host request"); };
  Object.assign(window, { commonswarmDesktop: {
    getLocalHostStatus: unused, onLocalHostStatusChanged: () => () => {}, detectLocalProviders: unused,
    setupLocalHost: unused, pairLocalHost: unused, launchNativeAgent: unused,
    listSeatTools: async () => ({ ok: true, data: { rows: [{ principalId: "a-builder", enabled, wake }] } }),
    setOwnerWake: async (change: { principalId: string; enabled: boolean }) => {
      if (change.principalId !== "a-builder") throw new Error("Unexpected agent");
      if (captureTools === "pending") return { ok: false, error: { code: "setup_failed", message: "Unavailable" } };
      wake = change.enabled;
      if (wake) enabled = true;
      return { ok: true, data: { enabled: wake } };
    },
    setSeatTools: async (change: { principalId: string; enabled: boolean }) => {
      if (change.principalId !== "a-builder") throw new Error("Unexpected agent");
      enabled = change.enabled;
      if (!enabled) wake = false;
      return captureTools === "pending" && !enabled
        ? { ok: false, error: { code: "revoke_pending", message: "Unavailable" } }
        : { ok: true, data: { enabled } };
    },
  } });
}

createRoot(root).render(
  <StrictMode>
    <KitProvider>
      {render ? render() : <p role="alert">Unknown capture state: {id}</p>}
      {window.location.protocol !== "app:" && <BrowserUpdateNotice />}
    </KitProvider>
  </StrictMode>,
);

// Captures wait for this: fonts loaded and two frames painted.
void document.fonts.ready.then(() =>
  requestAnimationFrame(() => requestAnimationFrame(() => document.documentElement.setAttribute("data-capture-ready", ""))),
);
