// Project-scoped data that may cross the Desktop owner boundary. Construct each
// field explicitly. The wire config also contains secret references and endpoints.
import { projectProviderUsage } from "./provider-usage.js";
import type { EngineTransport, EngineUnsubscribeHandle } from "./client.js";
import { readLocalEngineProjects } from "./local-project.js";

import type { ProjectProvider, ProjectProviderSnapshot } from "./project-provider-types.js";

type Settings = {
  providerInstances: Record<string, {
    config?: { binaryPath?: string };
    environment?: readonly { sensitive?: boolean; secret?: unknown; valueRedacted?: boolean }[];
  }>;
  projectSettingsOverrides: Record<string, {
    providerInstances?: Record<string, { enabled?: boolean }>;
  }>;
};

interface Config {
  environment: { platform: ProjectProviderSnapshot["platform"]; serverVersion: string };
  providers: readonly {
    instanceId: string;
    driver: string;
    installed: boolean;
    models?: ProjectProvider["models"];
    status: ProjectProvider["status"];
    checkedAt: string;
    auth: { status: ProjectProvider["authStatus"] };
    enabled: boolean;
  }[];
  settings: Settings;
}

type Authorize = (root: string) => readonly string[];

async function engineProjectRoot(transport: EngineTransport, projectId: string) {
  const project = (await readLocalEngineProjects(transport)).find(row => row.id === projectId);
  if (!project) throw new Error("Select a project on the current host.");
  return project.workspaceRoot;
}

function projectProviders(config: Config, projectId: string, allowed: readonly string[], includeModels = false): ProjectProvider[] {
  const overrides = Object.hasOwn(config.settings.projectSettingsOverrides, projectId)
    ? config.settings.projectSettingsOverrides[projectId]?.providerInstances : undefined;
  return config.providers.filter(p => allowed.includes(p.instanceId) && allowed.includes(p.driver)).map(p => {
    const instance = Object.hasOwn(config.settings.providerInstances, p.instanceId)
      ? config.settings.providerInstances[p.instanceId] : undefined;
    const environment = instance?.environment ?? [];
    return {
      instanceId: p.instanceId, driver: p.driver, installed: p.installed, status: p.status, deviceEnabled: p.enabled,
      authStatus: p.auth.status, checkedAt: p.checkedAt,
      ...(includeModels && p.models?.length ? { models: p.models.map(({ slug, name, isCustom, isDefault }) =>
        ({ slug, name, isCustom, ...(isDefault ? { isDefault: true } : {}) })) } : {}),
      machine: {
        customExecutable: typeof instance?.config?.binaryPath === "string" && instance.config.binaryPath.trim().length > 0,
        environmentVariables: environment.length,
        protectedVariables: environment.filter(variable => variable.sensitive || variable.secret || variable.valueRedacted).length,
      },
      projectEnabled: overrides && Object.hasOwn(overrides, p.instanceId) ? overrides[p.instanceId]?.enabled ?? null : null,
    };
  });
}

function projectSnapshot(config: Config, projectId: string, workspaceRoot: string, allowed: readonly string[], includeModels = false): ProjectProviderSnapshot {
  const { os, arch } = config.environment.platform;
  return { providers: projectProviders(config, projectId, allowed, includeModels), workspaceRoot,
    platform: { os, arch }, serverVersion: config.environment.serverVersion };
}

export async function readProjectProviderSnapshot(transport: EngineTransport, projectId: string, authorize: Authorize, includeModels = false) {
  authorize(await engineProjectRoot(transport, projectId));
  const config = await transport.call<Config>("server.getConfig", {});
  const workspaceRoot = await engineProjectRoot(transport, projectId);
  return projectSnapshot(config, projectId, workspaceRoot, authorize(workspaceRoot), includeModels);
}

export async function readLocalProviderUsage(transport: EngineTransport, projectId: string, authorize: (root: string) => readonly string[]) {
  const root = await engineProjectRoot(transport, projectId);
  authorize(root);
  const config = await transport.call<{ providers: unknown; settings: { enableProviderUpdateChecks: boolean } }>("server.getConfig", {});
  if (root !== await engineProjectRoot(transport, projectId)) throw new Error("The host project changed.");
  return { workspaceRoot: root, providers: projectProviderUsage(config.providers, authorize(root), config.settings.enableProviderUpdateChecks !== false) };
}

export async function readProjectProviders(transport: EngineTransport, projectId: string, authorize: Authorize) {
  return (await readProjectProviderSnapshot(transport, projectId, authorize)).providers;
}

export async function subscribeProjectProviders(
  transport: EngineTransport, projectId: string, authorize: Authorize,
  onSnapshot: (snapshot: ProjectProviderSnapshot) => void, onClose: (error: Error) => void,
): Promise<EngineUnsubscribeHandle> {
  if (!transport.subscribe) throw new Error("Host config stream is unavailable.");
  authorize(await engineProjectRoot(transport, projectId));
  let config: Config | undefined;
  let closed = false;
  let cancel: EngineUnsubscribeHandle | undefined;
  function fail(error: Error) {
    if (closed) return;
    closed = true;
    config = undefined;
    void cancel?.();
    onClose(error);
  }
  let pending = false;
  let publishing = false;
  async function publish() {
    pending = true;
    if (publishing) return;
    publishing = true;
    try {
      while (pending && !closed) {
        pending = false;
        const workspaceRoot = await engineProjectRoot(transport, projectId);
        const allowed = authorize(workspaceRoot);
        if (config && !closed) {
          onSnapshot(projectSnapshot(config, projectId, workspaceRoot, allowed));
        }
      }
    } catch {
      fail(new Error("Host provider settings are unavailable."));
    } finally {
      publishing = false;
    }
  }
  cancel = await transport.subscribe("subscribeServerConfig", {
    omitKeybindings: true, providerCatalogsOnDemand: true, workspaceSnapshotsOnDemand: true,
  }, {
    onItem(raw) {
      if (closed) return;
      try {
        const event = raw as { version: number; type: string; config: Config; payload: Config };
        if (event.version !== 1) throw new Error("Unsupported host config stream.");
        if (event.type === "snapshot") config = { environment: event.config.environment, providers: event.config.providers, settings: event.config.settings };
        else if (event.type === "settingsUpdated" && config) config.settings = event.payload.settings;
        else if (event.type === "providerStatuses" && config) config.providers = event.payload.providers;
        else return;
        void publish();
      } catch (error) {
        fail(error instanceof Error ? error : new Error("Host provider settings are unavailable."));
      }
    },
    onEnd: () => fail(new Error("Host config stream closed.")),
    onError: fail,
  });
  if (closed) await cancel();
  return async () => {
    closed = true;
    config = undefined;
    await cancel?.();
  };
}

export async function setProjectProviderOverride(
  transport: EngineTransport, projectId: string, provider: string, enabled: boolean | null, authorize: Authorize, beforeWrite?: () => Promise<void>,
) {
  authorize(await engineProjectRoot(transport, projectId));
  const config = await transport.call<Config>("server.getConfig", {});
  const root = await engineProjectRoot(transport, projectId);
  const selected = projectProviders(config, projectId, authorize(root)).find(p => p.instanceId === provider);
  if (!selected) throw new Error("This provider is unavailable for this project.");
  if (selected.projectEnabled === enabled) return;
  // Same merge semantics as the pinned ProviderSettingsPanel.logic. An empty
  // providerInstances map clears the last override while preserving project settings.
  const project = config.settings.projectSettingsOverrides[projectId] ?? {};
  const instances = { ...project.providerInstances };
  const entry = { ...instances[provider] };
  if (enabled === null) delete entry.enabled;
  else entry.enabled = enabled;
  if (Object.keys(entry).length) instances[provider] = entry;
  else delete instances[provider];
  const { providerInstances: _, ...rest } = project;
  const patch = Object.keys(rest).length || Object.keys(instances).length ? { ...rest, providerInstances: instances } : null;
  await beforeWrite?.();
  authorize(root);
  await transport.call("server.updateSettings", { patch: { projectSettingsOverrides: { [projectId]: patch } } });
  authorize(await engineProjectRoot(transport, projectId));
}
