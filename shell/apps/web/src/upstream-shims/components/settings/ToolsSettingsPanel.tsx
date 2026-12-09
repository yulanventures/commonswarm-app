import { useSyncExternalStore } from "react";
import { useLocation } from "@tanstack/react-router";
import { CompanyConnectors, useCompanyScopeKey, useDesktopCompanyLayout } from "#company";
import { ToolsSettingsPanel as StockToolsSettingsPanel } from "~upstream/components/settings/ToolsSettingsPanel";
import { useSettingsScope } from "~/components/settings/SettingsScopeContext";
import { readStockEnvironment, subscribeStockEnvironment } from "../../lib/stock-ipc";

function CompanyTools() {
  const environmentId = useSyncExternalStore(subscribeStockEnvironment, readStockEnvironment);
  const scope = useCompanyScopeKey(environmentId);
  const { search } = useSettingsScope();
  const hash = useLocation({ select: (location) => location.hash });
  if (!environmentId || (search.machine && search.machine !== environmentId)) {
    return <p className="p-6">Select a local thread to manage its connectors.</p>;
  }
  return <CompanyConnectors key={scope} connector={hash || undefined} />;
}

export function ToolsSettingsPanel() {
  return useDesktopCompanyLayout() ? <CompanyTools /> : <StockToolsSettingsPanel />;
}
