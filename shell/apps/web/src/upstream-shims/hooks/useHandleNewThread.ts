import { scopedProjectKey, scopeProjectRef } from "@stock/client-runtime/environment";
import type { ProjectGroupingSettings } from "@stock/client-runtime/state/project-grouping";
import type { EnvironmentProject } from "@stock/client-runtime/state/shell";
import type { ScopedProjectRef, ThreadGroup, ThreadId } from "@stock/contracts";
import { type AnyRouter, useRouter } from "@tanstack/react-router";
import * as Schema from "effect/Schema";
import type { DraftId, DraftThreadEnvMode, DraftThreadState } from "~/composerDraftStore";
import { useThreadRouteTarget } from "~/hooks/useThreadRouteTarget";
import { useProjects, useQuietThreadShell } from "~/state/entities";
import { triggerCommonSwarmNewAgent } from "../lib/stock-sidebar-bridge";

export const LAST_USED_PROJECT_STORAGE_KEY = "commonswarm:last-used-project:v1";
export const lastUsedProjectKeySchema = Schema.NullOr(Schema.String);

export function readLastUsedProjectKey(): string | null {
  return null;
}

export function createNewThreadHandler(_router: AnyRouter) {
  return async (
    _projectRef: ScopedProjectRef,
    _options?: {
      branch?: string | null;
      worktreePath?: string | null;
      envMode?: DraftThreadEnvMode;
      startFromOrigin?: boolean;
      replace?: boolean;
      prompt?: string;
      group?: ThreadGroup;
    },
  ): Promise<{ draftId: DraftId; threadId: ThreadId } | null> => {
    triggerCommonSwarmNewAgent();
    return null;
  };
}

export type NewThreadHandler = ReturnType<typeof createNewThreadHandler>;

export function useNewThreadHandler(): NewThreadHandler {
  return createNewThreadHandler(useRouter());
}

export function resolveDefaultProjectRef(
  projects: ReadonlyArray<EnvironmentProject>,
  _projectOrder: readonly string[],
  lastUsedProjectKey: string | null,
  fallbackReady = true,
  _groupingSettings?: ProjectGroupingSettings,
): ScopedProjectRef | null {
  const lastUsed = projects.find(
    (project) =>
      project.archivedAt == null &&
      scopedProjectKey(scopeProjectRef(project.environmentId, project.id)) === lastUsedProjectKey,
  );
  if (lastUsed) return scopeProjectRef(lastUsed.environmentId, lastUsed.id);
  if (!fallbackReady) return null;
  const firstProject = projects.find((project) => project.archivedAt == null);
  return firstProject ? scopeProjectRef(firstProject.environmentId, firstProject.id) : null;
}

export function useHandleNewThread() {
  const routeTarget = useThreadRouteTarget();
  const routeThreadRef = routeTarget?.kind === "server" ? routeTarget.threadRef : null;
  const routeDraftId = routeTarget?.kind === "draft" ? routeTarget.draftId : null;
  const activeThread = useQuietThreadShell(routeThreadRef);
  const activeDraftThread = null as DraftThreadState | null;
  const projects = useProjects();
  const handleNewThread = useNewThreadHandler();
  const defaultProjectRef = resolveDefaultProjectRef(projects, [], null, true);

  return {
    activeDraftThread,
    activeThread,
    defaultProjectRef,
    defaultProjectFallbackReady: true as boolean,
    handleNewThread,
    routeDraftId,
    routeThreadRef,
  };
}
