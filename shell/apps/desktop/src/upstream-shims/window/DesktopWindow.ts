export { createHardenedWebPreferences, installNavigationGuards } from "../../window-security.ts";
export { resolveSpellCheckerLanguages } from "../../../upstream/src/window/SpellCheckerLanguages.ts";

// Matches the stock workspace top bar and the native macOS button radius.
export function resolveTrafficLightPosition(zoom = 1) {
  return { x: 16, y: Math.round(26 * zoom - 7) };
}

export function desktopWindowOptions(platform: NodeJS.Platform) {
  return {
    minWidth: 760,
    minHeight: 540,
    backgroundColor: "#000000",
    ...(platform === "darwin" ? {
      titleBarStyle: "hiddenInset" as const,
      trafficLightPosition: resolveTrafficLightPosition(),
    } : {}),
  };
}
