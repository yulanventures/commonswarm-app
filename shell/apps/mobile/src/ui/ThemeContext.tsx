import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { useColorScheme } from "react-native";
import { DarkTheme, DefaultTheme, type Theme } from "@react-navigation/native";
import { Uniwind } from "uniwind";
import type { MobileThemePalette } from "../constants.ts";
import {
  resolveColorScheme,
  resolveMobilePalette,
  type MobileThemePreference,
  type ResolvedColorScheme,
} from "../lib/mobile-theme.ts";

export interface MobileThemeContextValue {
  readonly preference: MobileThemePreference;
  readonly scheme: ResolvedColorScheme;
  readonly palette: MobileThemePalette;
  readonly navigationTheme: Theme;
  readonly setPreference: (next: MobileThemePreference) => void;
}

const MobileThemeContext = createContext<MobileThemeContextValue | null>(null);

export interface MobileThemeProviderProps {
  readonly initialPreference?: MobileThemePreference;
  readonly onPreferenceChange?: (next: MobileThemePreference) => void;
  readonly children: React.ReactNode;
}

export function MobileThemeProvider({
  initialPreference = "system",
  onPreferenceChange,
  children,
}: MobileThemeProviderProps): React.ReactElement {
  const systemScheme = useColorScheme();
  const [preference, setPreferenceState] = useState<MobileThemePreference>(initialPreference);

  const scheme = resolveColorScheme(preference, systemScheme);
  const palette = resolveMobilePalette(scheme);

  useEffect(() => {
    try {
      Uniwind.setTheme(scheme);
    } catch {
      // Ignore if Uniwind runtime is not initialized in a headless test.
    }
  }, [scheme]);

  const setPreference = useCallback(
    (next: MobileThemePreference) => {
      setPreferenceState(next);
      onPreferenceChange?.(next);
    },
    [onPreferenceChange],
  );

  const navigationTheme = useMemo<Theme>(() => {
    const base = scheme === "dark" ? DarkTheme : DefaultTheme;
    return {
      ...base,
      colors: {
        ...base.colors,
        primary: palette.accent,
        background: palette.canvas,
        card: palette.raised,
        text: palette.ink,
        border: palette.hairline,
        notification: palette.needsYou,
      },
    };
  }, [scheme, palette]);

  const value = useMemo<MobileThemeContextValue>(
    () => ({
      preference,
      scheme,
      palette,
      navigationTheme,
      setPreference,
    }),
    [preference, scheme, palette, navigationTheme, setPreference],
  );

  return <MobileThemeContext.Provider value={value}>{children}</MobileThemeContext.Provider>;
}

export function useMobileTheme(): MobileThemeContextValue {
  const ctx = useContext(MobileThemeContext);
  if (!ctx) {
    throw new Error("useMobileTheme must be used inside MobileThemeProvider");
  }
  return ctx;
}
