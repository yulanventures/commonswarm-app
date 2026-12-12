import { useEffect, useState } from "react";
import type { McpConnectorView } from "../../../../packages/upstream-orchestration/src/index.ts";
import { detectDesktopOnboardingBridge, type DesktopOnboardingIpcResult } from "../agents/desktop-onboarding.ts";
import { ConnectorsSection } from "../settings/ConnectorsSection.tsx";
import { useCompanyWorkspace } from "./workspace.tsx";

export const CONNECTORS_POLL_MS = 30_000;

export function CompanyConnectors({ connector }: { connector: string | undefined }) {
  const { runtime, state } = useCompanyWorkspace();
  const bridge = detectDesktopOnboardingBridge();
  const [hostConnectors, setHostConnectors] = useState<readonly McpConnectorView[]>();
  const workspace = state.workspaces.find(({ workspaceId }) => workspaceId === state.activeWorkspaceId);
  const claim = async () => {
    const pinned = runtime.accounts.pinContext();
    const workspaceId = pinned?.workspaceId;
    if (!pinned || !workspaceId) throw new Error("Select a workspace.");
    await runtime.desktopAuth?.waitForPendingSync();
    if (!pinned.isCurrent(workspaceId)) throw new Error("Workspace changed.");
    return { pinned, context: { loginId: pinned.loginId, workspaceId, viewGeneration: pinned.viewGeneration } };
  };
  const unwrap = <T,>(result: DesktopOnboardingIpcResult<T> | undefined): T => {
    if (!result?.ok) throw new Error("Connector settings are unavailable.");
    return result.data;
  };
  const connect = async (perform: (context: Awaited<ReturnType<typeof claim>>["context"]) => Promise<unknown>) => {
    const { pinned, context } = await claim();
    await perform(context);
    if (!pinned.isCurrent(context.workspaceId)) return;
    const data = unwrap(await bridge?.mcpListConnectors?.({ context }));
    if (pinned.isCurrent(context.workspaceId)) setHostConnectors(data.connectors);
  };
  useEffect(() => {
    if (!bridge?.mcpListConnectors) return;
    let active = true;
    let revision = 0;
    const read = async () => {
      const current = ++revision;
      const { pinned, context } = await claim();
      const reply = await bridge.mcpListConnectors?.({ context });
      if (active && current === revision && pinned.isCurrent(context.workspaceId)) {
        setHostConnectors(reply?.ok ? reply.data.connectors : undefined);
      }
    };
    const refresh = () => void read().catch(() => { if (active) setHostConnectors(undefined); });
    // Sign-in finishes in the system browser, so coming back to the window re-reads at once.
    // The steady poll only runs while the page is visible.
    const refreshIfVisible = () => { if (document.visibilityState === "visible") refresh(); };
    refresh();
    const timer = window.setInterval(refreshIfVisible, CONNECTORS_POLL_MS);
    window.addEventListener("focus", refreshIfVisible);
    document.addEventListener("visibilitychange", refreshIfVisible);
    return () => {
      active = false;
      window.clearInterval(timer);
      window.removeEventListener("focus", refreshIfVisible);
      document.removeEventListener("visibilitychange", refreshIfVisible);
    };
  }, [bridge, runtime]);

  if (!hostConnectors) return <p className="p-6" role="status">Connector settings are unavailable.</p>;
  if (!bridge) return null;
  return (
    <div className="min-h-0 flex-1 overflow-auto p-6">
      <ConnectorsSection
        connectors={hostConnectors}
        isLocalDesktopOwner={workspace?.role === "owner" || workspace?.role === "admin"}
        focus={connector ? { connector, nonce: 0 } : null}
        onAddPreset={(preset) => connect(async context => unwrap(await bridge.mcpUpsertRemote?.({
          context, name: preset.name, label: preset.label, endpointUrl: preset.endpointUrl,
          issuer: preset.issuer, resource: preset.resource, scopes: preset.defaultScopes, presetId: preset.presetId,
        })))}
        onAddCustom={(draft) => connect(async context => {
          const name = draft.name.trim();
          const label = (draft.label ?? name).trim();
          if (draft.transport === "https") {
            const endpointUrl = draft.endpointUrl?.trim() ?? "";
            return unwrap(await bridge.mcpUpsertRemote?.({
              context, name, label, endpointUrl, issuer: draft.issuer?.trim() || endpointUrl,
              resource: draft.resource?.trim() || endpointUrl,
              scopes: (draft.scopesText ?? "").split(/\s+/).filter(Boolean),
            }));
          }
          return unwrap(await bridge.mcpUpsertStdio?.({
            context, name, label, executablePath: draft.executablePath?.trim() ?? "", cwd: draft.cwd?.trim() ?? "",
            argv: (draft.argvText ?? "").split("\n").map(line => line.trim()).filter(Boolean),
            env: Object.fromEntries((draft.envEntries ?? []).flatMap(({ name, value }) => name.trim() ? [[name.trim(), value]] : [])),
          }));
        })}
        onToggleConnector={(connectorId, enabled) => connect(async context =>
          unwrap(await bridge.mcpSetEnabled?.({ context, connectorId, enabled })))}
        onStartSignIn={(connectorId) => connect(async context => unwrap(await bridge.mcpStartSignIn?.({ context, connectorId })))}
        onRevokeSignIn={(connectorId) => connect(async context => unwrap(await bridge.mcpRevokeSignIn?.({ context, connectorId })))}
        onRemoveConnector={(connectorId) => connect(async context => unwrap(await bridge.mcpRemoveConnector?.({ context, connectorId })))}
        onSetToolGrant={(connectorId, toolName, mode) => connect(async context =>
          unwrap(await bridge.mcpSetToolGrant?.({ context, connectorId, toolName, mode })))}
      />
    </div>
  );
}
