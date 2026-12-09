import { companySettings } from "../../../company-routes/-settings";
import { SETTINGS_DEVICE_ONLY_PATHS as stockDeviceOnlyPaths } from "~upstream/components/settings/SettingsScopeSentence";

export { SettingsScopeSentence } from "~upstream/components/settings/SettingsScopeSentence";

export const SETTINGS_DEVICE_ONLY_PATHS: ReadonlySet<string> = new Set([
  ...stockDeviceOnlyPaths,
  ...companySettings.map(({ to }) => to),
]);
