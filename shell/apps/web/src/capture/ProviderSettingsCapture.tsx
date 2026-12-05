import { AppUpdatesProvider, ProviderUsageTarget } from "../shell/AppUpdatesContext.tsx";
import type { ShellActions } from "../shell/actions.ts";
import { AppShell } from "../shell/AppShell.tsx";
import type { ProjectProviderSectionProps } from "../settings/ProjectProviderSection.tsx";
import { SettingsView } from "../settings/SettingsView.tsx";
import { SEED_STATE } from "./seed.ts";

export function ProviderSettingsCapture({ actions }: { actions: ShellActions }) {
  const props = (window as Window & { providerCaptureSettings?: ProjectProviderSectionProps }).providerCaptureSettings;
  if (!props) return <p>Start the local engine capture fixture.</p>;
  return (
    <AppUpdatesProvider>
      <ProviderUsageTarget.Provider value={props.projects[0] ? {
        context: props.context, deviceId: props.deviceId, deviceGeneration: props.deviceGeneration,
        projectId: props.projects[0].projectId,
      } : null}>
        <AppShell state={{ ...SEED_STATE, section: "settings" }} actions={actions} invitationCount={0}>
          <SettingsView accounts={[]} activeAccount={null} onSignOutAll={async () => {}} providerSettings={props} />
        </AppShell>
      </ProviderUsageTarget.Provider>
    </AppUpdatesProvider>
  );
}
