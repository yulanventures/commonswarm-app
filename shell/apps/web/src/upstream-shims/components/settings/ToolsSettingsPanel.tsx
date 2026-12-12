import { useSyncExternalStore } from "react";
import { useLocation } from "@tanstack/react-router";
import { CompanyConnectors, useCompanyScopeKey, useDesktopCompanyLayout } from "#company";
import { ToolsSettingsPanel as StockToolsSettingsPanel } from "~upstream/components/settings/ToolsSettingsPanel";
import { useSettingsScope } from "~/components/settings/SettingsScopeContext";
import { useHasMcpGatewayEnvironment } from "~/components/settings/useAvailableSettingsSearchItems";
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

/** Environment-wide MCP servers: only the local owner's host session carries the gateway settings. */
function StockTools() {
  return useHasMcpGatewayEnvironment() ? <StockToolsSettingsPanel /> : null;
}

export function ToolsSettingsPanel() {
  if (!useDesktopCompanyLayout()) return <StockToolsSettingsPanel />;
  return (
    <>
      <CompanyTools />
      <StockTools />
    </>
  );
}
