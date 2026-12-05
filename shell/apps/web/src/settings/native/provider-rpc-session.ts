import * as Schema from "effect/Schema";
import type { ServerConfig } from "../../../../../packages/upstream-orchestration/src/generated/contracts/server.ts";
import { ServerSettings } from "../../../../../packages/upstream-orchestration/src/generated/contracts/settings.ts";
import { configRpcSessionFactory } from "../../native/config-rpc-session.ts";
import type { ProjectProviderBridge, ProjectProviderTarget, ProjectProviderSnapshot } from "../../../../../packages/contracts/src/project-providers.ts";
import { openProjectSettingsSession } from "./project-settings-session.ts";

const encodeSettings = Schema.encodeSync(Schema.toCodecJson(ServerSettings));
type Obj = Record<string, unknown>;
function record(value: unknown): Obj {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid settings patch.");
  return value as Obj;
}
function only(value: unknown, key: string): unknown {
  const obj = record(value);
  if (Object.keys(obj).length !== 1 || !Object.hasOwn(obj, key)) throw new Error("Only this project's provider override can be changed.");
  return obj[key];
}

function changedOverride(input: unknown, projectId: string, current: ServerConfig) {
  const project = only(only(only(input, "patch"), "projectSettingsOverrides"), projectId);
  const requested = project === null ? {} : record(only(project, "providerInstances"));
  const known = new Set<string>(current.providers.map(provider => provider.instanceId));
  for (const [id, value] of Object.entries(requested)) {
    if (!known.has(id) || typeof only(value, "enabled") !== "boolean") throw new Error("Select an available provider.");
  }
  const stored = Object.entries(current.settings.projectSettingsOverrides).find(([id]) => id === projectId)?.[1]?.providerInstances;
  const changes = current.providers.flatMap(({ instanceId }) => {
    const enabled = Object.hasOwn(requested, instanceId) ? record(requested[instanceId]).enabled as boolean : null;
    return enabled === (stored?.[instanceId]?.enabled ?? null) ? [] : [{ provider: instanceId, enabled }];
  });
  if (changes.length > 1) throw new Error("Change one provider at a time.");
  return changes[0];
}

export function projectRpcSessionFactory(
  bridge: ProjectProviderBridge, target: ProjectProviderTarget,
  probeHost: () => Promise<{ readonly serverTime?: string }>,
  onProjectMetadata?: (snapshot: ProjectProviderSnapshot) => void,
) {
  return configRpcSessionFactory({ deviceId: target.deviceId, workspaceId: target.context.workspaceId, probe: probeHost,
    open: (label, id, onConfig, onClose) => openProjectSettingsSession(bridge, target, label, id, (config, snapshot) => {
      onProjectMetadata?.(snapshot);
      onConfig(config);
    }, onClose),
    async request(method, payload, config, sessionId) {
      if (method !== "server.updateSettings") throw new Error("This operation is unavailable in project provider settings.");
      const change = changedOverride(payload, target.projectId, config());
      if (change) {
        const result = await bridge.setProjectProvider({ ...target, sessionId, ...change });
        if (!result.ok) throw new Error(result.error.message);
      }
      return { value: () => encodeSettings(config().settings),
        ...(change ? { confirmed: () => (Object.entries(config().settings.projectSettingsOverrides)
          .find(([id]) => id === target.projectId)?.[1]?.providerInstances?.[change.provider as keyof ServerSettings["providerInstances"]]?.enabled ?? null) === change.enabled } : {}) };
    },
  });
}
