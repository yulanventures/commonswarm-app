import { useEffect, useState, useSyncExternalStore } from "react";
import type { ShellAuthProvider } from "../../../packages/contracts/src/index.ts";
import { resolveWebOAuthCallbackUrl, type WebShellBootstrapResult } from "./bootstrap.ts";
import { AuthGate } from "./components/AuthGate.tsx";
import { BrainView } from "./components/BrainView.tsx";
import { ChatView } from "./components/ChatView.tsx";
import { CommandPalette } from "./components/CommandPalette.tsx";
import { FilesView } from "./components/FilesView.tsx";
import { InvitationsView } from "./components/InvitationsView.tsx";
import {
  LocalExecutionPane,
  hasAnyLocalExecutionCapability,
} from "./components/LocalExecutionPane.tsx";
import { NavRail } from "./components/NavRail.tsx";
import { RosterView } from "./components/RosterView.tsx";
import { SettingsView } from "./components/SettingsView.tsx";
import { TodosView } from "./components/TodosView.tsx";

export interface AppProps {
  readonly bootstrap: WebShellBootstrapResult;
}

export function App({ bootstrap }: AppProps) {
  const runtime = bootstrap.status === "ready" ? bootstrap.runtime : null;
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [theme, setTheme] = useState<"system" | "light" | "dark">("system");
  const [authError, setAuthError] = useState<string | null>(runtime?.authCallbackError ?? null);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "system") root.removeAttribute("data-theme");
    else root.setAttribute("data-theme", theme);
  }, [theme]);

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

  const state = useSyncExternalStore(
    (onStoreChange) => (runtime ? runtime.controller.subscribe(onStoreChange) : () => {}),
    () => (runtime ? runtime.controller.getState() : null),
  );

  if (bootstrap.status === "blocked_frame") {
    return (
      <main className="cs-auth-gate">
        <section className="cs-auth-card" role="alert">
          <strong className="cs-topbar-title">CommonSwarm</strong>
          <div className="cs-banner cs-banner-error">
            <span>Framing is blocked. Open CommonSwarm directly in a top-level browser tab.</span>
          </div>
        </section>
      </main>
    );
  }

  if (!runtime || !state) {
    return (
      <main className="cs-auth-gate">
        <section className="cs-auth-card">
          <strong className="cs-topbar-title">CommonSwarm</strong>
          <div className="cs-banner cs-banner-warn">
            <span>Missing PUBLIC_SUPABASE_URL or PUBLIC_SUPABASE_ANON_KEY.</span>
          </div>
        </section>
      </main>
    );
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

  if (!state.activeAccount) {
    return <AuthGate error={authError} onSignIn={startOAuth} />;
  }

  const pendingTodosCount = state.todos.filter((t) => t.state === "open" && (t.kind === "approval" || t.offer !== null)).length;
  const pendingInvitesCount = state.invitations.filter((i) => i.status === "pending").length;
  const localExecution = runtime.localExecution ?? null;
  const showLocalExecutionPane = Boolean(
    localExecution &&
      state.activeWorkspaceId &&
      hasAnyLocalExecutionCapability(localExecution.getCapabilities()),
  );

  return (
    <div className={showLocalExecutionPane ? "cs-shell cs-shell-local" : "cs-shell"}>
      <NavRail
        accounts={state.accounts}
        activeAccount={state.activeAccount}
        workspaces={state.workspaces}
        activeWorkspaceId={state.activeWorkspaceId}
        section={state.section}
        channels={state.channels}
        conversations={state.conversations}
        activeFeed={state.activeFeed}
        pendingTodosCount={pendingTodosCount}
        pendingInvitesCount={pendingInvitesCount}
        onSelectWorkspace={(wsId) => void runtime.controller.selectWorkspace(wsId)}
        onSelectSection={(sec) => runtime.controller.setSection(sec)}
        onSelectFeed={(target) => void runtime.controller.selectFeed(target)}
        onSwitchAccount={(loginId) => void runtime.accounts.switchAccount(loginId)}
        onSignOutActive={() => {
          if (state.activeAccount) void runtime.accounts.signOut(state.activeAccount.loginId);
        }}
        onOpenPalette={() => setPaletteOpen(true)}
      />

      <main className="cs-stage">
        {state.error ? (
          <div className="cs-banner cs-banner-error" role="alert">
            <span>{state.error}</span>
          </div>
        ) : null}

        {state.section === "channels" ? (
          <ChatView
            activeFeed={state.activeFeed}
            channels={state.channels}
            conversations={state.conversations}
            signals={state.signals}
            nextCursor={state.signalsNextCursor}
            activeThreadRootId={state.activeThreadRootId}
            brainTopics={state.brainTopics}
            onLoadMore={() => {
              if (state.activeFeed && state.signalsNextCursor) {
                void runtime.controller.selectFeed(state.activeFeed, state.signalsNextCursor);
              }
            }}
            onPostSignal={async (input) => {
              await runtime.controller.postSignal(input);
            }}
            onCreateChannel={async (name) => {
              await runtime.controller.createChannel({ name });
            }}
            onSelectThread={(id) => runtime.controller.setActiveThreadRoot(id)}
            onOpenBrainTopic={(topic) => void runtime.controller.openBrainTopic(topic)}
          />
        ) : null}

        {state.section === "brain" ? (
          <BrainView
            topics={state.brainTopics}
            activePage={state.activeBrainPage}
            onOpenTopic={async (topic) => {
              await runtime.controller.openBrainTopic(topic);
            }}
            onSaveTopic={async (input) => {
              await runtime.controller.saveBrainTopic(input);
            }}
          />
        ) : null}

        {state.section === "roster" ? (
          <RosterView
            roster={state.roster}
            h0Credentials={state.h0Credentials}
            h0LinkJoinEnabled={runtime.h0LinkJoinEnabled}
            capabilities={state.capabilities}
            onRenameAgent={(id, name) => runtime.controller.renameAgent(id, name)}
            onRevokeAgent={(id) => runtime.controller.revokeAgent(id)}
            onMintH0Join={async (label) => {
              await runtime.controller.mintH0LinkJoin(label);
            }}
            onRevokeH0Join={(id) => runtime.controller.revokeH0LinkJoin(id)}
          />
        ) : null}

        {state.section === "todos" ? (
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

        {state.section === "files" ? (
          <FilesView
            files={state.files}
            onRefresh={() => runtime.controller.refreshFiles()}
          />
        ) : null}

        {state.section === "invitations" ? (
          <InvitationsView
            invitations={state.invitations}
            activeWorkspaceId={state.activeWorkspaceId}
            authRecoveryRequired={state.authRecoveryRequired}
            onAccept={(inv) => runtime.controller.acceptInvitation(inv)}
            onRevoke={(inv) => runtime.controller.revokeInvitation(inv)}
            onInviteMember={(email, role) => runtime.controller.inviteMember(email, role)}
            onReauthenticate={() => startOAuth("github")}
          />
        ) : null}

        {state.section === "settings" ? (
          <SettingsView
            accounts={state.accounts}
            activeAccount={state.activeAccount}
            theme={theme}
            onThemeChange={setTheme}
            onSignOutAll={async () => {
              await runtime.accounts.signOutAll();
            }}
          />
        ) : null}
      </main>

      {showLocalExecutionPane && localExecution && state.activeWorkspaceId ? (
        <LocalExecutionPane
          workspaceId={state.activeWorkspaceId}
          activeThreadId={state.activeThreadRootId}
          localExecution={localExecution}
          pinContext={() => runtime.accounts.pinContext()}
        />
      ) : null}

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
    </div>
  );
}
