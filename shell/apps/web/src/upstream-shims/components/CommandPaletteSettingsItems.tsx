import { useNavigate } from "@tanstack/react-router";
import { SettingsIcon } from "lucide-react";
import { useCommandPaletteSettingsItems as useStockSettingsItems } from "~upstream/components/CommandPaletteSettingsItems";
import { ITEM_ICON_CLASS, type CommandPaletteActionItem } from "~/components/CommandPalette.logic";
import { companySettings } from "../../company-routes/-settings";

export function useCommandPaletteSettingsItems(searching: boolean): ReadonlyArray<CommandPaletteActionItem> {
  const rows = useStockSettingsItems(searching);
  const navigate = useNavigate();
  if (!searching || window.location.protocol !== "app:" || window.location.host !== "commonswarm") return rows;
  return [
    ...companySettings.map(({ to, title, searchTerms }): CommandPaletteActionItem => ({
      kind: "action", value: `setting:${to}`, title, searchTerms,
      icon: <SettingsIcon className={ITEM_ICON_CLASS} />,
      run: async () => { await navigate({ to }); },
    })),
    ...rows,
  ];
}
