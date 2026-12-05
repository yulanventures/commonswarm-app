import { useState } from "react";
import type { DesktopLocalHostStatusSnapshot } from "../agents/desktop-onboarding.ts";
import { AgentsView } from "../agents/AgentsView.tsx";
import { LaunchHostThreadDialog } from "../agent-dm/LaunchHostThreadDialog.tsx";
import type { HostDeviceDescriptor, HostDeviceShellStore, HostDeviceShellStoreState } from "../../../../packages/session-client/src/index.ts";
import { AppShell } from "../shell/AppShell.tsx";
import type { ShellActions } from "../shell/actions.ts";
import { SEED_STATE } from "./seed.ts";

export function LocalProjectsCapture({ actions }: { actions: ShellActions }) {
  const [showLaunch, setShowLaunch] = useState(false);
  const fixture = (window as Window & { localProjectsCapture?: {
    status: DesktopLocalHostStatusSnapshot; device: HostDeviceDescriptor; state: HostDeviceShellStoreState;
    store: HostDeviceShellStore; launch: boolean; projectId: string;
  } }).localProjectsCapture;
  if (!fixture) return <p>Start the paired project capture fixture.</p>;
  const { status, device, store, state } = fixture;
  const workspace = SEED_STATE.workspaces.find(w => w.workspaceId === SEED_STATE.activeWorkspaceId)!;
  return (
    <AppShell state={{ ...SEED_STATE, section: "roster" }} actions={actions} invitationCount={0}>
      <AgentsView roster={[]} members={[]} overview={null} statusFailed={false} onRetryStatus={() => {}}
        viewerUserId={device.ownerUserId} localHost={status} hostDevices={[device]} onConnectLocalHost={() => {}}
        workspaceName={workspace.name} onRenameAgent={async () => {}} onReload={async () => {}}
        onBeginRemoval={() => { throw new Error("No agents in this fixture."); }}
        localProjects={fixture.launch ? { deviceId: device.deviceId, pick: async () => {}, close: async () => {} } : undefined}
        acquireHostShell={() => store} releaseHostShell={() => {}} onLaunchAgentOnHost={() => setShowLaunch(true)} />
      {fixture.launch && showLaunch && <LaunchHostThreadDialog open onOpenChange={() => {}} onLaunched={() => {}}
        hostShellStore={store} hostShellState={state} device={device} defaultProjectId={fixture.projectId}
        workspaceName={workspace.name} channels={SEED_STATE.channels} onPickProject={async () => null}
        defaultBindAsAgent onLaunchAndBindAgent={async () => {}} />}
    </AppShell>
  );
}
