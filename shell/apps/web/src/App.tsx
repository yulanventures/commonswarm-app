import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import type { ShellAuthProvider } from "../../../packages/contracts/src/index.ts";
import { listsAccessOffer, listsRefusalTitle, sectionKeepsOverviewLive, type WorkspaceControllerState, type WorkspaceListName } from "../../../packages/runtime/src/index.ts";
import { resolveWebOAuthCallbackUrl, type WebShellBootstrapResult, type WebShellRuntime } from "./bootstrap.ts";
import { ChatView } from "./chat/ChatView.tsx";
import { CommandPalette } from "./components/CommandPalette.tsx";
import { FilesView } from "./components/FilesView.tsx";
import { InvitationsView } from "./invitations/InvitationsView.tsx";
import { LocalExecutionPane, hasAnyLocalExecutionCapability } from "./components/LocalExecutionPane.tsx";
import { AddAgentDialog } from "./agents/AddAgentDialog.tsx";
import { AgentsView } from "./agents/AgentsView.tsx";
import { SettingsView } from "./components/SettingsView.tsx";
import { ListsAccessDialog } from "./components/ListsAccessDialog.tsx";
import { TodosView } from "./components/TodosView.tsx";
import { Button, KitProvider } from "./kit/index.ts";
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
        // A question that is open is answered first. The palette does not open over another
        // dialog: from there it would be a way to leave a request that is still out.
        const questionOpen = [...document.querySelectorAll('[role="dialog"], [role="alertdialog"]')].some((dialog) => dialog.getClientRects().length > 0);
        setPaletteOpen((open) => (open ? false : !questionOpen));
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const sectionRef = useRef(state.section);
  sectionRef.current = state.section;

  // The signed-in account and the open workspace, as one key. Anything a person can leave open
  // on a page (a question, a half-typed name) belongs to one such pair and to no other.
  const contextKey = `${state.activeAccount?.loginId ?? ""}:${state.activeWorkspaceId ?? ""}`;
  // Each stay on a page, counted: it moves on with every change of account, workspace or
  // section. "Add an agent" remembers the stay it was opened in, so leaving and coming back,
  // even to the same account and workspace, does not bring it back by itself.
  const stay = useRef({ place: "", n: 0 });
  const place = `${contextKey}:${state.section}`;
  if (stay.current.place !== place) stay.current = { place, n: stay.current.n + 1 };
  const [addAgentAt, setAddAgentAt] = useState<number | null>(null);
  /** Lists & docs access, opened during this stay: what was offered and whether the person was the owner then. */
  const [listsAccessAt, setListsAccessAt] = useState<{ readonly n: number; readonly offer: "confirm" | "turn-on"; readonly owner: boolean } | null>(null);
  // The person's role here, from the members list. Not known until that list has been read.
  const viewerRole = state.failedReads.includes("members") ? undefined : state.members.find((member) => member.userId === state.activeAccount?.userId && member.revokedAt === null)?.role;
  const openWorkspace = state.workspaces.find((workspace) => workspace.workspaceId === state.activeWorkspaceId);
  const listsOffer = listsAccessOffer(state.todosRefusal, viewerRole === undefined ? null : viewerRole === "owner", Boolean(openWorkspace?.archivedAt));
  /**
   * After Lists & docs access is confirmed, focus goes to the page's title: the notice whose
   * button opened the dialog is gone. It is placed once both have happened, the list shown and the
   * dialog fully closed (until then the dialog keeps focus inside it).
   */
  const focusTodos = useRef({ wanted: false, dialogClosed: false });
  const todosShown = state.section === "todos" && !state.failedReads.includes("todos");
  const placeTodosFocus = useCallback(() => {
    const want = focusTodos.current;
    const title = document.querySelector<HTMLElement>("[data-stage-title]");
    if (!want.wanted || !want.dialogClosed || !title) return;
    focusTodos.current = { wanted: false, dialogClosed: false };
    title.focus();
  }, []);
  useEffect(() => {
    if (todosShown) placeTodosFocus();
  }, [todosShown, placeTodosFocus]);

  // The Agents page shows what agents are doing now, so it is read when it is opened and when
  // the tab comes back, without waiting for the timer below.
  useEffect(() => {
    if (!sectionKeepsOverviewLive(state.section)) return;
    const read = () => {
      if (document.visibilityState !== "visible") return;
      void runtime.controller.refreshPeople();
      void runtime.controller.refreshOverview();
    };
    read();
    document.addEventListener("visibilitychange", read);
    return () => document.removeEventListener("visibilitychange", read);
  }, [runtime, state.section]);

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
        // People and agents are read again, so someone who just joined can be mentioned; and a
        // list that failed at load is tried again here, so it heals by itself.
        // What the agents are doing is a heavier read, asked for only while its page is open.
        // The page is asked about now, at the moment of the request, and never again later.
        if (sectionKeepsOverviewLive(sectionRef.current)) void runtime.controller.refreshOverview();
        // The retry of lists that failed never asks for the overview: it runs after the people
        // have been read, by which time the person may have left the Agents page or hidden the
        // tab. A failed overview heals through its own read above.
        void runtime.controller.refreshPeople().then(() => runtime.controller.retryFailedReads({ except: ["overview"] }));
        // The invitations waiting, for the navigation's count. Not while their page is open:
        // reading the list again would close a review in progress.
        if (sectionRef.current !== "invitations") void runtime.invitations.load();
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

  // Invitations to the signed-in person. Their count is the navigation's badge.
  const invitationCount = useSyncExternalStore(runtime.invitations.subscribe, () => runtime.invitations.getView().invitations.length);
  const refreshWorkspaces = useCallback(() => void runtime.controller.refreshWorkspaces(), [runtime]);

  const localExecution = runtime.localExecution ?? null;
  const showLocalExecutionPane = Boolean(
    localExecution && state.activeWorkspaceId && hasAnyLocalExecutionCapability(localExecution.getCapabilities()),
  );

  return (
    <>
      <AppShell
        state={state}
        actions={actions}
        invitationCount={invitationCount}
        headerActions={
          // Offered once the workspace's lists have been read, with or without agents in it.
          state.section === "roster" && state.listsLoaded && state.activeWorkspaceId ? (
            <Button tone="secondary" size="sm" data-add-agent-open="" onClick={() => setAddAgentAt(stay.current.n)}>
              Add agent
            </Button>
          ) : undefined
        }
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

        {/* Who is here is the roster; what each is doing is the overview. A roster that did not
            load is said; an overview that did not load leaves the rows saying so one by one. */}
        {state.section === "roster" && state.listsLoaded && didNotLoad("roster") ? <StageNotice title="Agents did not load" action={retryLoad} /> : null}
        {/* Until the open workspace's lists have been read, its roster is empty because nobody
            has asked yet. "No agents here yet" would be a claim, so the page shows nothing. */}
        {state.section === "roster" && state.listsLoaded && !didNotLoad("roster") ? (
          <AgentsView
            // One page per signed-in account and workspace. A rename half typed or a removal
            // question left open does not carry over to another account or another workspace.
            key={contextKey}
            roster={state.roster}
            members={didNotLoad("members") ? null : state.members}
            overview={state.overview}
            viewerUserId={state.activeAccount?.userId ?? null}
            statusFailed={didNotLoad("overview")}
            onRetryStatus={retryLoad.onSelect}
            onRenameAgent={(id, name) => runtime.controller.renameAgent(id, name)}
            onReload={() => runtime.controller.refreshPeople()}
            workspaceName={state.workspaces.find((workspace) => workspace.workspaceId === state.activeWorkspaceId)?.name ?? null}
            onBeginRemoval={(id) => runtime.controller.beginAgentRemoval(id)}
          />
        ) : null}

        {state.section === "todos" && didNotLoad("todos") ? (
          // The server refusing is an answer, so the page says what it is. Anything else is an
          // outage, and the page offers to try again.
          state.todosRefusal ? (
            <StageNotice
              title={listsRefusalTitle(state.todosRefusal)}
              action={
                listsOffer
                  ? {
                      label: listsOffer === "turn-on" ? "Turn on Lists & docs" : "Confirm my access",
                      onSelect: () => setListsAccessAt({ n: stay.current.n, offer: listsOffer, owner: viewerRole === "owner" }),
                    }
                  : undefined
              }
            />
          ) : (
            <StageNotice title="To-dos did not load" action={retryLoad} />
          )
        ) : null}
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
            // What the page remembers (an open review, a join just made) belongs to one account.
            key={state.activeAccount?.loginId ?? "signed-out"}
            review={runtime.invitations}
            canInvite={state.activeWorkspaceId !== null}
            onInviteMember={(email) => runtime.controller.inviteMember(email)}
            onJoined={refreshWorkspaces}
            onOpenWorkspace={(workspaceId) => void runtime.controller.openWorkspace(workspaceId)}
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

      {/* Open only during the stay it was opened in. A change of account, workspace or section
          closes it for good, and closed it keeps nothing. */}
      {/* Open only during the stay it was opened in, like Add agent. */}
      <ListsAccessDialog
        open={listsAccessAt !== null && listsAccessAt.n === stay.current.n && state.section === "todos"}
        offer={listsAccessAt?.offer ?? "confirm"}
        owner={listsAccessAt?.owner ?? false}
        onClose={() => setListsAccessAt(null)}
        onBegin={() => runtime.controller.beginListsAccess()}
        onClosedConfirmed={() => {
          focusTodos.current = { ...focusTodos.current, dialogClosed: true };
          placeTodosFocus();
        }}
        onConfirmed={() => {
          focusTodos.current = { wanted: true, dialogClosed: false };
          // The to-do list is read again. What agents are doing is read only on the Agents page.
          return runtime.controller.retryFailedReads({ except: ["overview"] });
        }}
      />

      <AddAgentDialog
        open={addAgentAt === stay.current.n && state.section === "roster"}
        onClose={() => setAddAgentAt(null)}
        onBegin={() => runtime.controller.beginAgentAdd()}
        // The new agent is listed, and then said what it is doing: without that second read
        // its row would say "Status unavailable" until the timer came round.
        onAdded={() =>
          runtime.controller.refreshPeople().then(() => {
            if (sectionKeepsOverviewLive(sectionRef.current)) void runtime.controller.refreshOverview();
          })
        }
        onBeginConnect={() => runtime.controller.beginAgentConnect()}
        workspaceName={state.workspaces.find((workspace) => workspace.workspaceId === state.activeWorkspaceId)?.name ?? null}
        email={state.activeAccount?.email ?? null}
        agentNames={state.roster.map((agent) => agent.name)}
        // The desktop shell opens https addresses only; an app link is shown there as text to copy.
        opensAppLinks={!("commonswarmDesktop" in window)}
      />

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
