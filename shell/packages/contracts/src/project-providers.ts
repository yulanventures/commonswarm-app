import type { PinnedAccountContext } from "./auth.ts";

import type { ProjectProvider, ProjectProviderSnapshot } from "../../../../src/host/engine-adapter/project-provider-types.js";
export type { ProjectProvider, ProjectProviderSnapshot };

import type { LocalProviderUsage } from "../../../../src/host/engine-adapter/provider-usage-types.js";
export interface ProviderUsageBridge {
  readProviderUsage(input: ProjectProviderTarget): Promise<
    { ok: true; data: LocalProviderUsage[] } | { ok: false; error: { code: string; message: string } }
  >;
}

export interface ProjectProviderTarget {
  readonly context: Pick<PinnedAccountContext, "loginId" | "workspaceId" | "viewGeneration">;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly projectId: string;
}
export type ProjectProviderEvent =
  | { readonly sessionId: string; readonly snapshot: ProjectProviderSnapshot }
  | { readonly sessionId: string; readonly closed: true };

export interface ProjectProviderBridge {
  openProjectProviders(input: ProjectProviderTarget & { sessionId: string }): Promise<ProjectProviderResult>;
  closeProjectProviders(input: { sessionId: string }): Promise<ProjectProviderResult>;
  setProjectProvider(input: ProjectProviderTarget & { sessionId: string; provider: string; enabled: boolean | null }): Promise<ProjectProviderResult>;
  onProjectProviders(listener: (event: ProjectProviderEvent) => void): () => void;
}

export type ProjectProviderResult =
  | { readonly ok: true; readonly data: null }
  | { readonly ok: false; readonly error: { readonly code: string; readonly message: string } };
