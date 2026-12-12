import { useGT } from "gt-react";

import { updateClientSettings, useClientSettings } from "~/hooks/useSettings";
import { ScopedSwitch } from "~/components/settings/ScopedSwitch";
import { useSettingsScope } from "~/components/settings/SettingsScopeContext";
import { SettingsPageContainer, SettingsRow, SettingsSection } from "~/components/settings/settingsLayout";
import { useSearchableSetting } from "~/components/settings/settingsSearch";
import { useScopedSettings, useUpdateScopedSettings } from "~/components/settings/useScopedSettings";
import { Switch } from "~/components/ui/switch";

/**
 * Labs for CommonSwarm Desktop: the two client switches, and linked environments when the
 * engine offers links to this owner. Guest links, the MCP gateway beta and the stock workflows
 * beta stay out.
 */
export function LabsSettingsPanel(_props: Record<string, unknown>) {
  const gt = useGT();
  const searchableSetting = useSearchableSetting();
  const boringSidebar = useClientSettings((settings) => settings.boringSidebarEnabled);
  const popouts = useClientSettings((settings) => settings.threadPopoutWindowsEnabled);
  const settings = useScopedSettings();
  const updateSettings = useUpdateScopedSettings();
  const { connectedEnvironments } = useSettingsScope();
  const offersLinks = connectedEnvironments.some(
    (environment) => environment.serverConfig?.environment.capabilities.peerLinks === true,
  );
  return (
    <SettingsPageContainer>
      <SettingsSection title={gt`Labs`}>
        <SettingsRow
          {...searchableSetting("boring-sidebar")}
          devicePreference
          control={
            <Switch
              checked={boringSidebar}
              aria-label={gt`Boring sidebar`}
              onCheckedChange={(checked) => void updateClientSettings({ boringSidebarEnabled: Boolean(checked) })}
            />
          }
        />
        <SettingsRow
          {...searchableSetting("thread-popout-windows")}
          devicePreference
          control={
            <Switch
              checked={popouts}
              aria-label={gt`Thread pop-out windows`}
              onCheckedChange={(checked) => void updateClientSettings({ threadPopoutWindowsEnabled: Boolean(checked) })}
            />
          }
        />
        {offersLinks ? (
          <SettingsRow
            {...searchableSetting("linked-environments-beta")}
            serverScoped
            settingKeys={["linkedEnvironmentsEnabled"]}
            control={
              <ScopedSwitch
                settingKeys={["linkedEnvironmentsEnabled"]}
                checked={settings.linkedEnvironmentsEnabled}
                aria-label={gt`Linked environments`}
                onCheckedChange={(checked) => updateSettings({ linkedEnvironmentsEnabled: Boolean(checked) })}
              />
            }
          />
        ) : null}
      </SettingsSection>
    </SettingsPageContainer>
  );
}
