import { SharedTooltipProvider, TooltipProvider } from "../../kit/index.ts";
import { useEffect, useRef, useState } from "react";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Stream from "effect/Stream";
import type { ProjectProviderBridge, ProjectProviderTarget, ProjectProviderSnapshot } from "../../../../../packages/contracts/src/project-providers.ts";
import { EnvironmentId, ProjectId } from "../../../../../packages/upstream-orchestration/src/generated/contracts/baseSchemas.ts";
import { ProviderInstanceId } from "../../../../../packages/upstream-orchestration/src/generated/contracts/providerInstance.ts";
import type { ServerConfig } from "../../../../../packages/upstream-orchestration/src/generated/contracts/server.ts";
import { PrimaryConnectionTarget } from "../../../../../packages/upstream-orchestration/src/generated/client-runtime/connection/model.ts";
import type { RpcSession } from "../../../../../packages/upstream-orchestration/src/shipping-shims/client-runtime/rpc/session.ts";
import { buildProviderInstanceOverridePatch } from "./provider-overrides.ts";
import { ProviderSettingsPanel } from "./ProviderSettingsPanel.tsx";
import { projectRpcSessionFactory } from "./provider-rpc-session.ts";

interface Props {
  bridge: ProjectProviderBridge;
  target: ProjectProviderTarget;
  deviceLabel: string;
  probeHost(): Promise<{ readonly serverTime?: string }>;
}

export function ProjectProviderSettings({ bridge, target, deviceLabel, probeHost }: Props) {
  const [metadata, setMetadata] = useState<ProjectProviderSnapshot | null>(null);
  const [config, setConfig] = useState<ServerConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);
  const session = useRef<RpcSession | null>(null);
  useEffect(() => {
    let active = true;
    setBusy(false);
    setError(null);
    const factory = projectRpcSessionFactory(bridge, target, probeHost, snapshot => { if (active) setMetadata(snapshot); });
    const environmentId = EnvironmentId.make(target.deviceId);
    // The native descriptor identifies the renderer's host bridge. No network client
    // opens these URLs. Connection authority comes from the pinned Desktop session.
    const endpoint = "app://commonswarm";
    const run = Effect.scoped(Effect.gen(function* () {
      const connected = yield* factory.connect({
        environmentId, label: deviceLabel, httpBaseUrl: endpoint, socketUrl: endpoint, httpAuthorization: null,
        target: new PrimaryConnectionTarget({ environmentId, label: deviceLabel, httpBaseUrl: endpoint, wsBaseUrl: endpoint }),
      });
      yield* connected.ready;
      if (active) session.current = connected;
      yield* connected.subscribeServerConfig().pipe(Stream.runForEach(event => Effect.sync(() => {
        if (active && event.type === "snapshot") {
          setConfig(event.config);
          setError(null);
        }
      })));
    })).pipe(Effect.catch(() => Effect.sync(() => {
      if (active) {
        session.current = null;
        setConfig(null);
        setError("Provider settings disconnected.");
      }
    })));
    const fiber = Effect.runFork(run);
    return () => {
      active = false;
      session.current = null;
      Effect.runFork(Fiber.interrupt(fiber));
    };
  }, [bridge, target, deviceLabel, probeHost, attempt]);

  async function write(provider: string, enabled: boolean | null) {
    const connected = session.current;
    if (pending.current || !config || !connected) return;
    pending.current = true;
    setBusy(true);
    setError(null);
    try {
      const projectSettingsOverrides = buildProviderInstanceOverridePatch(config.settings,
        [ProjectId.make(target.projectId)], ProviderInstanceId.make(provider), enabled ?? undefined);
      await Effect.runPromise(connected.client["server.updateSettings"]({ patch: { projectSettingsOverrides } }));
    } catch {
      if (session.current === connected) setError("The host could not confirm this change.");
    } finally {
      pending.current = false;
      if (session.current === connected) setBusy(false);
    }
  }
  return (
    <TooltipProvider>
      <SharedTooltipProvider>
        {error && <p role="alert" data-slot="settings-error">
          {error} {!config && <button type="button" className="underline" onClick={() => setAttempt(value => value + 1)}>Reconnect</button>}
        </p>}
        {!config && !error && <p role="status">Connecting to {deviceLabel}…</p>}
        {config && metadata && <ProviderSettingsPanel metadata={metadata} config={config} projectId={target.projectId} busy={busy}
          write={(id, enabled) => void write(id, enabled)} />}
      </SharedTooltipProvider>
    </TooltipProvider>
  );
}
