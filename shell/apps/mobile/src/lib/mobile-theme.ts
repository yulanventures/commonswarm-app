import { MOBILE_AVATAR_PALETTE, MOBILE_THEME_TOKENS, type MobileThemePalette } from "../constants.ts";

export type MobileThemePreference = "system" | "dark" | "light";
export type ResolvedColorScheme = "dark" | "light";

export const MOBILE_TYPOGRAPHY = Object.freeze({
  micro: { fontSize: 11, lineHeight: 14 },
  caption: { fontSize: 12, lineHeight: 16 },
  label: { fontSize: 13, lineHeight: 17 },
  footnote: { fontSize: 14, lineHeight: 19 },
  body: { fontSize: 15, lineHeight: 22 },
  headline: { fontSize: 17, lineHeight: 22 },
  title: { fontSize: 20, lineHeight: 26 },
  largeTitle: { fontSize: 26, lineHeight: 32 },
});

export const MOBILE_TEXT_CLASSES = Object.freeze({
  micro: "text-3xs",
  caption: "text-2xs",
  label: "text-xs",
  footnote: "text-sm",
  body: "text-base",
  headline: "text-lg",
  title: "text-xl",
  largeTitle: "text-2xl",
});

export const MOBILE_SHAPE = Object.freeze({
  group: { ios: 16, android: 18 },
  card: 14,
  control: 10,
  composer: 18,
  pill: 999,
});

export function resolveColorScheme(
  preference: MobileThemePreference,
  systemScheme: string | null | undefined,
): ResolvedColorScheme {
  if (preference === "dark") return "dark";
  if (preference === "light") return "light";
  return systemScheme === "light" ? "light" : "dark";
}

export function resolveMobilePalette(scheme: ResolvedColorScheme): MobileThemePalette {
  return scheme === "light" ? MOBILE_THEME_TOKENS.light : MOBILE_THEME_TOKENS.dark;
}

export function resolveAvatarColors(
  seed: string,
  scheme: ResolvedColorScheme,
): { readonly bg: string; readonly ink: string } {
  let hash = 0;
  for (let i = 0; i < seed.length; i += 1) {
    hash = (hash * 31 + seed.charCodeAt(i)) | 0;
  }
  const index = Math.abs(hash) % MOBILE_AVATAR_PALETTE.length;
  const entry = MOBILE_AVATAR_PALETTE[index]!;
  return scheme === "light"
    ? { bg: entry.lightBg, ink: entry.lightInk }
    : { bg: entry.bg, ink: entry.ink };
}
