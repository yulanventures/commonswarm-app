import { useNavigate } from "@tanstack/react-router";
import {
  BookOpenIcon, BotIcon, CheckSquareIcon, FileIcon, HashIcon, LockIcon, MessageSquareIcon,
  SettingsIcon, UserIcon, UsersIcon,
} from "lucide-react";
import { useCompanyPaletteGroups } from "#company";
import { companySettings } from "../../company-routes/-settings";
import { isStockOmittedSetting } from "../lib/stock-omitted-settings";
import { useCommandPaletteSettingsItems as useStockSettingsItems } from "~upstream/components/CommandPaletteSettingsItems";
import { useAvailableSettingsSearchItems } from "~/components/settings/useAvailableSettingsSearchItems";
import { isClosedStockVoiceSetting } from "../lib/stock-voice-settings";
import {
  ITEM_ICON_CLASS,
  withCompanyGroups,
  type CommandPaletteActionItem,
} from "./CommandPalette.logic";

function isOmittedStockSetting(item: CommandPaletteActionItem): boolean {
  return item.value.startsWith("setting:") && isStockOmittedSetting(item.value.slice("setting:".length));
}

const icons = {
  BookOpen: BookOpenIcon, Bot: BotIcon, CheckSquare: CheckSquareIcon, File: FileIcon,
  Hash: HashIcon, Lock: LockIcon, MessageSquare: MessageSquareIcon, Settings: SettingsIcon,
  User: UserIcon, Users: UsersIcon,
};

export function useCommandPaletteSettingsItems(searching: boolean): ReadonlyArray<CommandPaletteActionItem> {
  // Voice rows other than read aloud point at controls the CommonSwarm Voice page does not have.
  const closedVoice = new Set(useAvailableSettingsSearchItems().filter(isClosedStockVoiceSetting).map(({ id }) => id));
  const stockRows = useStockSettingsItems(searching)
    .filter((item) => !isOmittedStockSetting(item))
    .filter((item) => !(item.value.startsWith("setting:") && closedVoice.has(item.value.slice("setting:".length))));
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
