import { useSeatTools } from "./useSeatTools.ts";
import { AgentsView, type AgentsViewProps } from "../agents/AgentsView.tsx";
import { agentRosterDetail } from "../agents/agent-channels.ts";
import { StageNotice } from "../shell/AuthScreen.tsx";
import { useCompanyShellActions, useOptionalOwnerHostDirectory } from "./host-directory-context.tsx";
import { useCompanyContextScopeKey, useCompanyWorkspace } from "./workspace.tsx";

type DirectoryActions = Omit<
  AgentsViewProps,
  | "roster"
  | "seatTools"
  | "members"
  | "viewerUserId"
  | "statusFailed"
  | "onRetryStatus"
  | "onRenameAgent"
  | "onReload"
  | "workspaceName"
  | "onBeginRemoval"
> &
  Partial<Pick<AgentsViewProps, "onBeginRemoval">>;

export function CompanyRoster({ overview, ...actions }: DirectoryActions) {
  const { runtime, state } = useCompanyWorkspace();
  const scope = useCompanyContextScopeKey();
  const seatTools = useSeatTools(scope);
  const directory = useOptionalOwnerHostDirectory();
  const current = scope && directory?.snapshot.scopeKey === scope ? directory : undefined;
  const shellActions = useCompanyShellActions();
  const retry = () => void runtime.controller.retryFailedReads();
  if (!state.listsLoaded) return null;
  if (state.failedReads.includes("roster"))
    return <StageNotice title="Agents did not load" action={{ label: "Try again", onSelect: retry }} />;
  return (
    <AgentsView
      key={scope}
      seatTools={seatTools}
      roster={state.roster}
      detailFor={(agent) => agentRosterDetail(state, agent, current?.snapshot, current?.remotePresenceByHost)}
      members={state.failedReads.includes("members") ? null : state.members}
      overview={overview}
      viewerUserId={state.activeAccount?.userId ?? null}
      statusFailed={state.failedReads.includes("overview")}
      onRetryStatus={retry}
      onRenameAgent={(id, name) =>
        shellActions?.renameAgent ? shellActions.renameAgent(id, name) : runtime.controller.renameAgent(id, name)
      }
      onReload={() => runtime.controller.refreshPeople()}
      workspaceName={
        state.workspaces.find((workspace) => workspace.workspaceId === state.activeWorkspaceId)?.name ?? null
      }
      onBeginRemoval={(id) =>
        shellActions?.beginAgentRemoval ? shellActions.beginAgentRemoval(id) : runtime.controller.beginAgentRemoval(id)
      }
      onAgentRemoved={
        shellActions?.archiveRemovedAgentThread
          ? ({ agent }) => shellActions.archiveRemovedAgentThread?.(agent.principalId)
          : undefined
      }
      {...(shellActions?.openNewAgent ? { onAddAgent: shellActions.openNewAgent } : {})}
      {...(shellActions ? {
        agentStatusFor: shellActions.agentStatusFor,
        agentStatusActionFor: shellActions.openThreadFor,
        channelOnly: shellActions.channelOnly,
      } : {})}
      {...actions}
    />
  );
}
