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
import { ChatSendRefusedError, mentionsForBody, workspaceMentionTargets, type WorkspaceControllerState } from "../../../../packages/runtime/src/index.ts";
import { KitSheet } from "./KitSheet.tsx";
import { SEED_DM_SIGNALS, SEED_OLDER_SIGNALS, SEED_STATE } from "./seed.ts";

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
  } as unknown as WebShellRuntime;
}

declare global {
  interface Window {
    /** Capture only: a message arrives from someone else. */
    __captureIncoming?: (body: string) => void;
    /** How many times the app has reported the open place read. */
    __captureReadReports?: number;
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

const STATES: Record<string, () => ReactNode> = {
  auth: () => <AuthScreen error={null} onSignIn={() => {}} />,
  "auth-error": () => <AuthScreen error="Sign-in was cancelled before it finished. Try again." onSignIn={() => {}} />,
  workspace: () => shell(),
  thread: () => shell({ activeThreadRootId: "s2" }),
  dm: () => shell({ activeFeed: { kind: "conversation", conversationId: "dm-dev" }, signals: SEED_DM_SIGNALS }),
  "empty-channel": () => shell({ activeFeed: { kind: "channel", channelId: "ch-design" }, signals: [] }),
  waiting: () => shell({ section: "todos" }),
  agents: () => shell({ section: "roster" }),
  brain: () => shell({ section: "brain" }),
  files: () => shell({ section: "files" }),
  "files-failed": () => shell({ section: "files", files: [], failedReads: ["files"] }),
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
