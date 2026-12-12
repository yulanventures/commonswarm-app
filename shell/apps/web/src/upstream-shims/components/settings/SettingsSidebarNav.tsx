import { Link, useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { useMessages } from "gt-react";
import { useDesktopCompanyLayout } from "#company";
import { SettingsSidebarNav as StockSettingsSidebarNav } from "~upstream/components/settings/SettingsSidebarNav";
import { revealSettingsSearchTarget, searchSettings } from "~/components/settings/settingsSearch";
import { Input } from "~/components/ui/input";
import { companySettings } from "../../../company-routes/-settings";
import { useAvailableSettingsSearchItems } from "~/components/settings/useAvailableSettingsSearchItems";
import { isStockOmittedSetting } from "../../lib/stock-omitted-settings";
import { isClosedStockVoiceSetting } from "../../lib/stock-voice-settings";

const stockSections = [
  { to: "/settings/appearance", title: "Appearance" },
  { to: "/settings/keybindings", title: "Keybindings" },
  { to: "/settings/voice", title: "Voice" },
  { to: "/settings/providers", title: "Providers" },
  { to: "/settings/tools", title: "Tools" },
  { to: "/settings/source-control", title: "Source control & issues" },
  { to: "/settings/threads", title: "Threads" },
  { to: "/settings/archived", title: "Archived" },
  { to: "/settings/scheduled-tasks", title: "Scheduled tasks" },
  { to: "/settings/devices", title: "Devices" },
  { to: "/settings/maintenance", title: "Maintenance" },
  { to: "/settings/diagnostics", title: "Diagnostics" },
  { to: "/settings/labs", title: "Labs" },
  { to: "/settings/about", title: "About" },
] as const;

const stockPaths = new Set<string>(stockSections.map(({ to }) => to));

function CompanySettingsSidebar({ pathname }: { pathname: string }) {
  const [query, setQuery] = useState("");
  const text = query.trim().toLowerCase();
  const stock = useAvailableSettingsSearchItems().filter((item) =>
    stockPaths.has(item.to) && !isStockOmittedSetting(item.id) && !isClosedStockVoiceSetting(item));
  const resolve = useMessages();
  const navigate = useNavigate();
  const sections = [...companySettings, ...stockSections];
  const matches = text ? sections.filter((section) => [
    section.title, ...("searchTerms" in section ? section.searchTerms : []),
  ].join(" ").toLowerCase().includes(text)) : sections;
  return (
    <nav aria-label="Settings sections" className="flex w-44 shrink-0 flex-col gap-1 overflow-auto border-e p-2 sm:w-56">
      <Input aria-label="Search settings" placeholder="Search settings" value={query} onChange={(event) => setQuery(event.target.value)} />
      {matches.map(({ to, title }) => (
        <Link key={to} to={to} search={true} aria-current={pathname === to ? "page" : undefined}
          className={`rounded px-2 py-1.5 text-sm hover:bg-muted ${pathname === to ? "bg-muted font-medium" : ""}`}
          onClick={() => setQuery("")}>
          {title}
        </Link>
      ))}
      {text && searchSettings(query, stock, resolve).slice(0, 20).map((item) => (
        <button type="button" key={item.id} className="rounded px-2 py-1.5 text-start text-sm hover:bg-muted"
          onClick={() => {
            revealSettingsSearchTarget(item.targetId ?? item.id);
            void navigate({ to: item.to, search: true, hash: item.targetId ?? item.id });
            setQuery("");
          }}>
          {resolve(item.title)}
        </button>
      ))}
    </nav>
  );
}

export function SettingsSidebarNav(props: { pathname: string }) {
  return useDesktopCompanyLayout() ? <CompanySettingsSidebar {...props} /> : <StockSettingsSidebarNav {...props} />;
}
