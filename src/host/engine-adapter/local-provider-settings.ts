// Only the local Desktop owner process uses this operation. The broker RPC
// allowlist and the broker's token exclude settings writes.
import { readLocalEngineProjects } from "./local-project.js";
import type { EngineTransport } from "./client.js";

interface ProjectSettings {
  providerInstances?: Record<string, { enabled?: boolean }>;
}

export async function enableLocalProjectProvider(
  transport: EngineTransport,
  projectId: string,
  provider: string,
  assertCurrent: (workspaceRoot: string) => void,
): Promise<void> {
  const selected = (await readLocalEngineProjects(transport)).find(project => project.id === projectId);
  if (!selected) throw new Error("Select a project on the current host.");
  assertCurrent(selected.workspaceRoot);
  const settings = await transport.call<{
    projectSettingsOverrides: Record<string, ProjectSettings>;
    providerInstances: Record<string, { enabled?: boolean; config?: { enabled?: boolean } }>;
  }>("server.getSettings", {});
  const project = settings.projectSettingsOverrides[projectId] ?? {};
  const instance = settings.providerInstances[provider];
  const override = project.providerInstances?.[provider]?.enabled;
  const enabledByDefault = provider === "codex" || provider === "claudeAgent";
  const enabled = instance?.enabled !== false && instance?.config?.enabled !== false &&
    (instance?.enabled === true || instance?.config?.enabled === true || enabledByDefault);
  assertCurrent(selected.workspaceRoot);
  if (override === false) throw new Error("This provider is disabled for this project. Enable it in provider settings.");
  if (override ?? enabled) return;
  await transport.call("server.updateSettings", {
    patch: {
      projectSettingsOverrides: {
        [projectId]: {
          ...project,
          providerInstances: {
            ...project.providerInstances,
            [provider]: { enabled: true },
          },
        },
      },
    },
  });
}
