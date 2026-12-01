import { useEffect, useMemo, useState, useSyncExternalStore } from "react";
import type { ShellAuthProvider } from "../../../packages/contracts/src/index.ts";
import type { WorkspaceControllerState, WorkspaceListName } from "../../../packages/runtime/src/index.ts";
import { resolveWebOAuthCallbackUrl, type WebShellBootstrapResult, type WebShellRuntime } from "./bootstrap.ts";
import { ChatView } from "./chat/ChatView.tsx";
import { CommandPalette } from "./components/CommandPalette.tsx";
import { FilesView } from "./components/FilesView.tsx";
import { InvitationsView } from "./components/InvitationsView.tsx";
import { LocalExecutionPane, hasAnyLocalExecutionCapability } from "./components/LocalExecutionPane.tsx";
import { RosterView } from "./components/RosterView.tsx";
import { SettingsView } from "./components/SettingsView.tsx";
import { TodosView } from "./components/TodosView.tsx";
import { KitProvider } from "./kit/index.ts";
import type { ShellActions } from "./shell/actions.ts";
import { AppShell } from "./shell/AppShell.tsx";
import { AuthScreen, StageNotice, SystemNotice } from "./shell/AuthScreen.tsx";

/** How often the open channel or direct message is checked for new messages. */
const FEED_POLL_MS = 5000;

export interface AppProps {
  readonly bootstrap: WebShellBootstrapResult;
}

export function App({ bootstrap }: AppProps) {
  const runtime = bootstrap.status === "ready" ? bootstrap.runtime : null;
  const [authError, setAuthError] = useState<string | null>(runtime?.authCallbackError ?? null);

  const state = useSyncExternalStore(
    (onStoreChange) => (runtime ? runtime.controller.subscribe(onStoreChange) : () => {}),
    () => (runtime ? runtime.controller.getState() : null),
  );

  if (bootstrap.status === "blocked_frame") {
    return <SystemNotice message="Framing is blocked. Open CommonSwarm directly in a top-level browser tab." />;
  }
  if (!runtime || !state) {
    return <SystemNotice message="Missing PUBLIC_SUPABASE_URL or PUBLIC_SUPABASE_ANON_KEY." />;
  }

  function startOAuth(provider: ShellAuthProvider) {
    try {
      setAuthError(null);
      const callbackUrl = resolveWebOAuthCallbackUrl();
      const { authorizeUrl } = runtime!.accounts.beginOAuthSignIn({
        provider,
        purpose: state!.activeAccount ? "add-account" : "signed-out",
        callbackUrl,
      });
      window.location.assign(authorizeUrl);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <KitProvider>
      {state.activeAccount ? (
        <SignedInApp runtime={runtime} state={state} onReauthenticate={() => startOAuth("github")} />
      ) : (
        <AuthScreen error={authError} onSignIn={startOAuth} />
      )}
    </KitProvider>
  );
}

export interface SignedInAppProps {
  readonly runtime: WebShellRuntime;
  readonly state: WorkspaceControllerState;
  readonly onReauthenticate: () => void;
}

/** The signed-in shell. Exported so the capture harness can mount it on seeded state. */
export function SignedInApp({ runtime, state, onReauthenticate }: SignedInAppProps) {
  const [paletteOpen, setPaletteOpen] = useState(false);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // The web transport has no realtime channel yet, so the open place is read again on a timer
  // while the tab is visible, and the lists a little less often for unread counts.
  useEffect(() => {
    let ticks = 0;
    const timer = window.setInterval(() => {
      if (document.visibilityState !== "visible") return;
      ticks += 1;
      void runtime.controller.refreshActiveFeed();
      if (ticks % 6 === 0) {
        void runtime.controller.refreshConversations();
        // A list that failed at load (names included) is tried again here, so it heals by itself.
        void runtime.controller.retryFailedReads();
      }
    }, FEED_POLL_MS);
    return () => window.clearInterval(timer);
  }, [runtime]);

  const actions = useMemo<ShellActions>(
    () => ({
      selectWorkspace: (workspaceId) => void runtime.controller.selectWorkspace(workspaceId),
      selectSection: (section) => runtime.controller.setSection(section),
      selectFeed: (target) => void runtime.controller.selectFeed(target),
      switchAccount: (loginId) => void runtime.accounts.switchAccount(loginId),
      signOut: () => {
        const active = runtime.accounts.getActiveAccount();
        if (active) void runtime.accounts.signOut(active.loginId);
      },
      openPalette: () => setPaletteOpen(true),
      createChannel: async (name) => {
        await runtime.controller.createChannel({ name });
      },
    }),
    [runtime],
  );

  // A list that failed to load says so, with one way to try again. An empty list would say "none".
  const retryLoad = {
    label: "Try again",
    onSelect: () => void runtime.controller.retryFailedReads(),
  };
  const didNotLoad = (list: WorkspaceListName) => state.failedReads.includes(list);

  const localExecution = runtime.localExecution ?? null;
  const showLocalExecutionPane = Boolean(
    localExecution && state.activeWorkspaceId && hasAnyLocalExecutionCapability(localExecution.getCapabilities()),
  );

  return (
    <>
      <AppShell
        state={state}
        actions={actions}
        aside={
          showLocalExecutionPane && localExecution && state.activeWorkspaceId ? (
            <LocalExecutionPane
              workspaceId={state.activeWorkspaceId}
              activeThreadId={state.activeThreadRootId}
              localExecution={localExecution}
              pinContext={() => runtime.accounts.pinContext()}
            />
          ) : null
        }
      >
        {state.section === "channels" ? (
          <ChatView
            activeFeed={state.activeFeed}
            channels={state.channels}
            conversations={state.conversations}
            signals={state.signals}
            nextCursor={state.signalsNextCursor}
            activeThreadRootId={state.activeThreadRootId}
            brainTopics={state.brainTopics}
            members={state.members}
            agents={state.roster}
            viewerUserId={state.activeAccount?.userId ?? null}
            // Read means seen: the tab is showing and the reader is at the newest message.
            onReadNewest={() => {
              if (document.visibilityState === "visible") void runtime.controller.markActiveRead();
            }}
            onLoadMore={() => {
              if (state.activeFeed && state.signalsNextCursor) {
                void runtime.controller.selectFeed(state.activeFeed, state.signalsNextCursor);
              }
            }}
            onPostSignal={async (input) => {
              // False means nothing was sent. An accepted message resolves true even when it
              // cannot be shown yet, so it is never offered for sending twice.
              const sent = await runtime.controller.postSignal(input);
              if (!sent) throw new Error("Message was not sent.");
            }}
            onSelectThread={(id) => runtime.controller.setActiveThreadRoot(id)}
            onOpenBrainTopic={(topic) => void runtime.controller.openBrainTopic(topic)}
          />
        ) : null}

        {/* The Brain reads this app used are open to agents only; the server refuses them for a
            person. Until it reads the Brain the way people can, the section says it is not here. */}
        {state.section === "brain" ? <StageNotice title="Brain is not in this app yet" /> : null}

        {state.section === "roster" && didNotLoad("roster") ? <StageNotice title="Agents did not load" action={retryLoad} /> : null}
        {state.section === "roster" && !didNotLoad("roster") ? (
          <RosterView
            roster={state.roster}
            capabilities={state.capabilities}
            onRenameAgent={(id, name) => runtime.controller.renameAgent(id, name)}
            onRevokeAgent={(id) => runtime.controller.revokeAgent(id)}
          />
        ) : null}

        {state.section === "todos" && didNotLoad("todos") ? <StageNotice title="To-dos did not load" action={retryLoad} /> : null}
        {state.section === "todos" && !didNotLoad("todos") ? (
          <TodosView
            todos={state.todos}
            activeDetail={state.activeTodoDetail}
            activeComments={state.activeTodoComments}
            members={state.members}
            getInlineOfferTerms={(todo) => runtime.controller.getInlineOfferTerms(todo)}
            onReadDetail={async (todoId) => {
              await runtime.controller.readTodoDetail(todoId);
            }}
            onCreateTodo={async (input) => {
              await runtime.controller.createTodo({
                title: input.title,
                ...(input.notes ? { notes: input.notes } : {}),
                ...(input.kind ? { kind: input.kind } : {}),
                ...(input.assignUserId ? { assignTo: { kind: "user", id: input.assignUserId } } : {}),
                ...(input.placement ? { placement: input.placement } : {}),
              });
            }}
            onStartTodo={async (todo) => {
              await runtime.controller.startTodo(todo);
            }}
            onSetState={async (todo, nextState) => {
              await runtime.controller.setTodoState(todo, nextState);
            }}
            onDecideApproval={async (todo, decision, note) => {
              await runtime.controller.decideApproval(todo, decision, note);
            }}
            onAnswerOffer={async (todo, answer, fromDetail) => {
              await runtime.controller.answerOffer(todo, answer, { fromDetail });
            }}
          />
        ) : null}

        {state.section === "files" && didNotLoad("files") ? <StageNotice title="Files did not load" action={retryLoad} /> : null}
        {state.section === "files" && !didNotLoad("files") ? (
          <FilesView files={state.files} onRefresh={() => runtime.controller.refreshFiles()} />
        ) : null}

        {state.section === "invitations" ? (
          <InvitationsView
            invitations={state.invitations}
            activeWorkspaceId={state.activeWorkspaceId}
            authRecoveryRequired={state.authRecoveryRequired}
            onInviteMember={(email) => runtime.controller.inviteMember(email)}
            onReauthenticate={onReauthenticate}
          />
        ) : null}

        {state.section === "settings" ? (
          <SettingsView
            accounts={state.accounts}
            activeAccount={state.activeAccount}
            onSignOutAll={async () => {
              await runtime.accounts.signOutAll();
            }}
          />
        ) : null}
      </AppShell>

      <CommandPalette
        open={paletteOpen}
        channels={state.channels}
        conversations={state.conversations}
        brainTopics={state.brainTopics}
        todos={state.todos}
        onClose={() => setPaletteOpen(false)}
        onSelectSection={(sec) => runtime.controller.setSection(sec)}
        onSelectFeed={(target) => void runtime.controller.selectFeed(target)}
        onOpenBrainTopic={(topic) => void runtime.controller.openBrainTopic(topic)}
        onOpenTodo={(todoId) => void runtime.controller.readTodoDetail(todoId)}
      />
    </>
  );
}
