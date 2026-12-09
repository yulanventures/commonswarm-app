import { useCallback, useEffect, useRef, useState } from "react";
import { listsAccessOffer, listsRefusalTitle } from "../../../../packages/runtime/src/index.ts";
import { WaitingView, type WaitingViewProps } from "../waiting/WaitingView.tsx";
import { ListsAccessDialog } from "../components/ListsAccessDialog.tsx";
import { StageNotice } from "../shell/AuthScreen.tsx";
import { useCompanyWorkspace } from "./workspace.tsx";

type WaitingActions = Pick<
  WaitingViewProps,
  | "agentStatusFor"
  | "agentStatusActionFor"
  | "ownerWaitingItems"
  | "onRespondOwnerApproval"
  | "onRespondOwnerUserInput"
  | "onRespondOwnerSecret"
  | "onOpenOwnerAgentDm"
  | "onOpenHostThread"
  | "onOpenPairing"
  | "onOpenFeed"
  | "onOpenBrainTopic"
>;

export function CompanyTodos(props: WaitingActions) {
  const { runtime, state } = useCompanyWorkspace();
  const didNotLoad = (list: "todos" | "roster") => state.failedReads.includes(list);
  const workspaceBaseBrainTopics = state.brainTopics.filter(
    (topic) => topic.scope === "workspace" && topic.channelId === null,
  );
  const viewerRole = state.failedReads.includes("members")
    ? undefined
    : state.members.find(
        (member) => member.userId === state.activeAccount?.userId && member.revokedAt === null,
      )?.role;
  const openWorkspace = state.workspaces.find(
    (workspace) => workspace.workspaceId === state.activeWorkspaceId,
  );
  const listsOffer = listsAccessOffer(
    state.todosRefusal,
    viewerRole === undefined ? null : viewerRole === "owner",
    Boolean(openWorkspace?.archivedAt),
  );
  const [listsAccessAt, setListsAccessAt] = useState<{ offer: "confirm" | "turn-on"; owner: boolean } | null>(
    null,
  );
  const accessAction = listsOffer
    ? {
        label: listsOffer === "turn-on" ? "Turn on Lists & docs" : "Confirm my access",
        onSelect: () => setListsAccessAt({ offer: listsOffer, owner: viewerRole === "owner" }),
      }
    : undefined;
  const focusTodos = useRef({ wanted: false, dialogClosed: false });
  const todosShown = !state.failedReads.includes("todos");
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

  const failed =
    didNotLoad("todos") &&
    !props.ownerWaitingItems?.length &&
    !state.waitingAsks.length &&
    !state.waitingAsksFailed;
  return (
    <>
      {failed ? (
        state.todosRefusal ? (
          <StageNotice title={listsRefusalTitle(state.todosRefusal)} action={accessAction} />
        ) : (
          <StageNotice
            title="To-dos did not load"
            action={{ label: "Try again", onSelect: () => void runtime.controller.retryFailedReads() }}
          />
        )
      ) : (
        <WaitingView
          waitingAsks={state.waitingAsks}
          waitingAsksTotal={state.waitingAsksTotal}
          waitingAsksLoaded={state.waitingAsksLoaded}
          waitingAsksFailed={state.waitingAsksFailed}
          waitingAskChoices={state.waitingAskChoices}
          waitingTodos={state.waitingTodos}
          waitingTodosTotal={state.waitingTodosTotal}
          waitingTodosLoaded={state.waitingTodosLoaded}
          waitingTodosFailed={state.waitingTodosFailed}
          todos={state.todos}
          todosLoaded={state.listsLoaded}
          todosFailed={didNotLoad("todos")}
          listsNoticeTitle={
            didNotLoad("todos") && state.todosRefusal ? listsRefusalTitle(state.todosRefusal) : null
          }
          listsNoticeAction={didNotLoad("todos") ? accessAction : undefined}
          activeDetail={state.activeTodoDetail}
          activeComments={state.activeTodoComments}
          members={state.members}
          agents={didNotLoad("roster") ? [] : state.roster}
          channels={state.channels}
          conversations={state.conversations}
          brainTopics={workspaceBaseBrainTopics}
          viewerUserId={state.activeAccount?.userId ?? null}
          viewerRole={viewerRole ?? null}
          {...props}
          onRetryWaiting={() => runtime.controller.refreshWaiting()}
          onRetryTodos={() => runtime.controller.retryFailedReads({ except: ["overview"] })}
          onAnswerChoice={(signalId, multi, submission) =>
            runtime.controller.answerChoice(signalId, multi, submission)
          }
          onAnswerPlainAsk={(signalId, bodyText) => runtime.controller.answerPlainAsk(signalId, bodyText)}
          onReadForAssignment={(todoId) => runtime.controller.readTodoDetail(todoId, false)}
          onReadDetail={async (todoId) => {
            await runtime.controller.readTodoDetail(todoId);
          }}
          onCloseDetail={() => runtime.controller.closeTodoDetail()}
          onCreateTodo={(input) =>
            runtime.controller.createTodo({
              title: input.title,
              ...(input.notes ? { notes: input.notes } : {}),
              ...(input.kind ? { kind: input.kind } : {}),
              ...(input.assignTo ? { assignTo: input.assignTo } : {}),
              ...(input.placement ? { placement: input.placement } : {}),
            })
          }
          onAssignTodo={(todo, input) => runtime.controller.assignTodo(todo, input)}
          onStartTodo={(todo) => runtime.controller.startTodo(todo)}
          onSetState={(todo, nextState) => runtime.controller.setTodoState(todo, nextState)}
          onDecideApproval={(todo, decision, note) => runtime.controller.decideApproval(todo, decision, note)}
          onDecideApprovalEntry={(entry, decision, note) =>
            runtime.controller.decideApprovalEntry(entry, decision, note)
          }
          onAnswerOffer={(todo, answer, fromDetail) =>
            runtime.controller.answerOffer(todo, answer, { fromDetail })
          }
          onAnswerOfferEntry={(entry, answer, fromDetail) =>
            runtime.controller.answerOfferEntry(entry, answer, { fromDetail })
          }
          onMarkWaitingTodoDone={(entry) => runtime.controller.markWaitingTodoDone(entry)}
        />
      )}
      <ListsAccessDialog
        open={listsAccessAt !== null}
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
    </>
  );
}
