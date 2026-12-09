import {
  filterCommandPaletteGroups as filterStockGroups,
  type CommandPaletteActionItem,
  type CommandPaletteGroup,
} from "~upstream/components/CommandPalette.logic";

export * from "~upstream/components/CommandPalette.logic";

// The stock settings-items hook is the palette's existing extension point. Keep company groups
// attached to that render's result so concurrent palette renders cannot mix workspace scopes.
const companyGroups = new WeakMap<readonly CommandPaletteActionItem[], readonly CommandPaletteGroup[]>();

export function withCompanyGroups(
  settings: readonly CommandPaletteActionItem[],
  groups: readonly CommandPaletteGroup[],
): readonly CommandPaletteActionItem[] {
  if (!groups.length) return settings;
  const result = [...settings];
  companyGroups.set(result, groups);
  return result;
}

export function filterCommandPaletteGroups(
  input: Parameters<typeof filterStockGroups>[0],
  resolve?: Parameters<typeof filterStockGroups>[1],
): ReturnType<typeof filterStockGroups> {
  const groups = companyGroups.get(input.settingsSearchItems);
  if (!groups || input.query.startsWith(">")) return filterStockGroups(input, resolve);
  // Submenus keep their own results. Search falls back to the root when that submenu has none.
  const { allOptions, ...scope } = input;
  if (input.isInSubmenu) {
    const scoped = filterStockGroups(scope, resolve);
    if (scoped.length || !allOptions || !input.query.trim()) return scoped;
  }

  const activeGroups = input.isInSubmenu && allOptions ? allOptions.rootGroups : input.activeGroups;
  const searching = input.query.trim().length > 0;
  const visible = searching ? groups : groups.filter((group) => !group.value.endsWith(":search"));
  return filterStockGroups({ ...input, activeGroups: [...visible, ...activeGroups], isInSubmenu: false }, resolve);
}
