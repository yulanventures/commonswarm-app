import * as Schema from "effect/Schema";
import type {
  ProjectProviderBridge, ProjectProviderSnapshot, ProjectProviderTarget,
} from "../../../../../packages/contracts/src/project-providers.ts";
import { ServerConfig } from "../../../../../packages/upstream-orchestration/src/generated/contracts/server.ts";

const decodeConfig = Schema.decodeUnknownSync(ServerConfig);

/** Native route state for exactly one authorized project on one device generation. */
export function projectServerConfig(target: Pick<ProjectProviderTarget, "deviceId" | "projectId">, label: string, snapshot: ProjectProviderSnapshot, editable = true): ServerConfig {
  const instances = Object.fromEntries(snapshot.providers.map(row => [
    row.instanceId, { driver: row.driver, enabled: row.deviceEnabled, config: {} },
  ]));
  const overrides = Object.fromEntries(snapshot.providers.flatMap(row => row.projectEnabled === null ? [] :
    [[row.instanceId, { enabled: row.projectEnabled }]]));
  return decodeConfig({
    environment: {
      environmentId: target.deviceId, label, platform: snapshot.platform, serverVersion: snapshot.serverVersion,
      orchestrationProtocolVersion: 2, capabilities: { projectProviderInstanceOverrides: editable },
    },
    auth: { policy: "desktop-managed-local", bootstrapMethods: [], sessionMethods: [], sessionCookieName: "unused" },
    cwd: snapshot.workspaceRoot, keybindingsConfigPath: "unavailable", keybindings: [], issues: [], availableEditors: [],
    observability: { logsDirectoryPath: "unavailable", localTracingEnabled: false, otlpTracesEnabled: false, otlpMetricsEnabled: false },
    providers: snapshot.providers.map(row => ({
      instanceId: row.instanceId, driver: row.driver, installed: row.installed, enabled: row.deviceEnabled,
      version: null, status: row.status, auth: { status: row.authStatus }, checkedAt: row.checkedAt,
      models: (row.models ?? []).map(model => ({ ...model, capabilities: null })), slashCommands: [], skills: [],
    })),
    settings: { providerInstances: instances, projectSettingsOverrides: { [target.projectId]: { providerInstances: overrides } } },
  });
}

export function openProjectSettingsSession(
  bridge: ProjectProviderBridge, target: ProjectProviderTarget, label: string, sessionId: string,
  onConfig: (config: ServerConfig, snapshot: ProjectProviderSnapshot) => void, onError: (message: string) => void,
): () => void {
  let active = true;
  const unsubscribe = bridge.onProjectProviders(event => {
    if (!active || event.sessionId !== sessionId) return;
    if ("closed" in event) {
      onError("Provider settings disconnected.");
      return;
    }
    try {
      onConfig(projectServerConfig(target, label, event.snapshot), event.snapshot);
    } catch {
      onError("The host returned an incompatible provider configuration.");
    }
  });
  void bridge.openProjectProviders({ ...target, sessionId }).then(result => {
    if (active && !result.ok) onError(result.error.message);
  }).catch(() => {
    if (active) onError("Could not connect to provider settings.");
  });
  return () => {
    active = false;
    unsubscribe();
    void bridge.closeProjectProviders({ sessionId }).catch(() => {});
  };
}
