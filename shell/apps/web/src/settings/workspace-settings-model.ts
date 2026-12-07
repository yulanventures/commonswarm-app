import type {
  PinnedAccountContext,
  WorkspaceSummary,
} from "../../../../packages/contracts/src/index.ts";
import { StaleContextError } from "../../../../packages/runtime/src/index.ts";

export interface WorkspaceSettingsContext {
  readonly loginId: string;
  readonly workspaceId: string;
  readonly viewGeneration: number;
}

export interface WorkspaceSettingsControls {
  readonly loginId: string;
  readonly viewGeneration: number;
  readonly workspace: WorkspaceSummary;
  readonly canRename: boolean;
  readonly onRename: (name: string, context: WorkspaceSettingsContext) => Promise<void>;
}

export function formatWorkspaceSettingsContextKey(context: WorkspaceSettingsContext): string {
  return `${context.loginId}:${context.workspaceId}:${context.viewGeneration}`;
}

export async function renameActiveSettingsWorkspace(input: {
  readonly expected: WorkspaceSettingsContext;
  readonly name: string;
  readonly pinContext: () => PinnedAccountContext | null;
  readonly getActiveWorkspaceId: () => string | null;
  readonly renameWorkspace: (
    workspaceId: string,
    name: string,
    options: { readonly expectedLoginId: string },
  ) => Promise<unknown>;
}): Promise<void> {
  const { expected, name, pinContext, getActiveWorkspaceId, renameWorkspace } = input;
  const pinned = pinContext();
  if (
    !pinned ||
    pinned.loginId !== expected.loginId ||
    pinned.workspaceId !== expected.workspaceId ||
    pinned.viewGeneration !== expected.viewGeneration ||
    getActiveWorkspaceId() !== expected.workspaceId ||
    !pinned.isCurrent(expected.workspaceId)
  ) {
    throw new StaleContextError("Workspace context changed before renaming workspace.");
  }
  await renameWorkspace(expected.workspaceId, name, {
    expectedLoginId: expected.loginId,
  });
  if (
    !pinned.isCurrent(expected.workspaceId) ||
    getActiveWorkspaceId() !== expected.workspaceId
  ) {
    throw new StaleContextError("Workspace context changed while renaming workspace.");
  }
}
