import { useNavigate } from "@tanstack/react-router";
import {
  BookOpenIcon, BotIcon, CheckSquareIcon, FileIcon, HashIcon, LockIcon, MessageSquareIcon,
  SettingsIcon, UserIcon, UsersIcon,
} from "lucide-react";
import { useCompanyPaletteGroups } from "#company";
import { companySettings } from "../../company-routes/-settings";
import { useCommandPaletteSettingsItems as useStockSettingsItems } from "~upstream/components/CommandPaletteSettingsItems";
import {
  ITEM_ICON_CLASS,
  withCompanyGroups,
  type CommandPaletteActionItem,
} from "./CommandPalette.logic";

const icons = {
  BookOpen: BookOpenIcon, Bot: BotIcon, CheckSquare: CheckSquareIcon, File: FileIcon,
  Hash: HashIcon, Lock: LockIcon, MessageSquare: MessageSquareIcon, Settings: SettingsIcon,
  User: UserIcon, Users: UsersIcon,
};

export function useCommandPaletteSettingsItems(searching: boolean): ReadonlyArray<CommandPaletteActionItem> {
  const stockRows = useStockSettingsItems(searching);
  const navigate = useNavigate();
  const groups = useCompanyPaletteGroups(async (to) => { await navigate({ to }); });
  const app = typeof window !== "undefined" && window.location.protocol === "app:" && window.location.host === "commonswarm";
  const settings = searching && app
    ? [
        ...companySettings.map(({ to, title, searchTerms }): CommandPaletteActionItem => ({
          kind: "action", value: `setting:${to}`, title, searchTerms,
          icon: <SettingsIcon className={ITEM_ICON_CLASS} />,
          run: async () => { await navigate({ to }); },
        })),
        ...stockRows,
      ]
    : stockRows;
  return withCompanyGroups(settings, groups.map((group) => ({
    value: group.value,
    label: group.label,
    items: group.items.map(({ icon, ...item }): CommandPaletteActionItem => {
      const Icon = icons[icon];
      return { ...item, kind: "action", icon: <Icon className={ITEM_ICON_CLASS} /> };
    }),
  })));
}
