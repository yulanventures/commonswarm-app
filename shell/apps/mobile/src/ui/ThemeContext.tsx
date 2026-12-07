import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { Platform, useColorScheme } from "react-native";
import { DarkTheme, DefaultTheme, type Theme } from "@react-navigation/native";
import { Uniwind } from "uniwind";
import type { MobileThemePalette } from "../constants.ts";
import {
  DEFAULT_MOBILE_APPEARANCE_SETTINGS,
  DEFAULT_MOBILE_THREAD_ROW_PREFERENCES,
  normalizeMobileAppearanceSettings,
  normalizeMobileThreadRowPreferences,
  resolveMobileTypographyState,
  resolveScaledMobileTextStyle,
  type MobileAppearanceSettings,
  type MobileMonoFontId,
  type MobilePlatformKind,
  type MobileScaledTextRole,
  type MobileTextFontId,
  type MobileThreadRowDensity,
  type MobileThreadRowPreferences,
  type ResolvedMobileTypographyState,
} from "../lib/mobile-25-preferences.ts";
import {
  resolveColorScheme,
  resolveMobilePalette,
  type MobileThemePreference,
  type ResolvedColorScheme,
} from "../lib/mobile-theme.ts";

function resolveCurrentPlatform(): MobilePlatformKind {
  if (Platform.OS === "ios") return "ios";
  if (Platform.OS === "android") return "android";
  return "web";
}

export interface MobileThemeContextValue {
  readonly preference: MobileThemePreference;
  readonly scheme: ResolvedColorScheme;
  readonly palette: MobileThemePalette;
  readonly navigationTheme: Theme;
  readonly setPreference: (next: MobileThemePreference) => void;
  readonly appearanceSettings: MobileAppearanceSettings;
  readonly typography: ResolvedMobileTypographyState;
  readonly textFontFamily: string;
  readonly monoFontFamily: string;
  readonly setTextFont: (next: MobileTextFontId) => void;
  readonly setMonoFont: (next: MobileMonoFontId) => void;
  readonly setBaseFontSize: (next: number) => void;
  readonly setCodeFontSize: (next: number | null) => void;
  readonly setCodeWordBreak: (next: boolean) => void;
  readonly resetAppearance: () => void;
  readonly scaleTextRole: (role: MobileScaledTextRole) => {
    readonly fontSize: number;
    readonly lineHeight: number;
  };
  readonly threadRowPrefs: MobileThreadRowPreferences;
  readonly setThreadRowDensity: (density: MobileThreadRowDensity) => void;
  readonly updateThreadRowPrefs: (
    patch: Partial<
      Pick<
        MobileThreadRowPreferences,
        "density" | "showStatus" | "showBranch" | "showTimestamp" | "showShelves" | "rowLayout"
      >
    >,
  ) => void;
  readonly resetThreadRowPrefs: () => void;
}

const MobileThemeContext = createContext<MobileThemeContextValue | null>(null);

export interface MobileThemeProviderProps {
  readonly initialPreference?: MobileThemePreference;
  readonly onPreferenceChange?: (next: MobileThemePreference) => void;
  readonly initialAppearance?: Partial<MobileAppearanceSettings>;
  readonly onAppearanceChange?: (next: MobileAppearanceSettings) => void;
  readonly initialThreadRowPrefs?: Partial<MobileThreadRowPreferences>;
  readonly onThreadRowPrefsChange?: (next: MobileThreadRowPreferences) => void;
  readonly children: React.ReactNode;
}

export function MobileThemeProvider({
  initialPreference = "system",
  onPreferenceChange,
  initialAppearance,
  onAppearanceChange,
  initialThreadRowPrefs,
  onThreadRowPrefsChange,
  children,
}: MobileThemeProviderProps): React.ReactElement {
  const systemScheme = useColorScheme();
  const platform = resolveCurrentPlatform();
  const [preference, setPreferenceState] = useState<MobileThemePreference>(initialPreference);
  const [appearanceSettings, setAppearanceSettingsState] = useState<MobileAppearanceSettings>(() =>
    normalizeMobileAppearanceSettings(initialAppearance),
  );
  const [threadRowPrefs, setThreadRowPrefsState] = useState<MobileThreadRowPreferences>(() =>
    normalizeMobileThreadRowPreferences(initialThreadRowPrefs),
  );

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

  const commitAppearance = useCallback(
    (updater: (prev: MobileAppearanceSettings) => MobileAppearanceSettings) => {
      setAppearanceSettingsState((prev) => {
        const next = normalizeMobileAppearanceSettings(updater(prev));
        onAppearanceChange?.(next);
        return next;
      });
    },
    [onAppearanceChange],
  );

  const setTextFont = useCallback(
    (next: MobileTextFontId) => {
      commitAppearance((prev) => ({ ...prev, textFont: next }));
    },
    [commitAppearance],
  );

  const setMonoFont = useCallback(
    (next: MobileMonoFontId) => {
      commitAppearance((prev) => ({ ...prev, monoFont: next }));
    },
    [commitAppearance],
  );

  const setBaseFontSize = useCallback(
    (next: number) => {
      commitAppearance((prev) => ({ ...prev, baseFontSize: next }));
    },
    [commitAppearance],
  );

  const setCodeFontSize = useCallback(
    (next: number | null) => {
      commitAppearance((prev) => ({ ...prev, codeFontSize: next }));
    },
    [commitAppearance],
  );

  const setCodeWordBreak = useCallback(
    (next: boolean) => {
      commitAppearance((prev) => ({ ...prev, codeWordBreak: next }));
    },
    [commitAppearance],
  );

  const resetAppearance = useCallback(() => {
    commitAppearance(() => DEFAULT_MOBILE_APPEARANCE_SETTINGS);
  }, [commitAppearance]);

  const updateThreadRowPrefs = useCallback(
    (
      patch: Partial<
        Pick<
          MobileThreadRowPreferences,
          "density" | "showStatus" | "showBranch" | "showTimestamp" | "showShelves" | "rowLayout"
        >
      >,
    ) => {
      setThreadRowPrefsState((prev) => {
        const next = normalizeMobileThreadRowPreferences({ ...prev, ...patch });
        onThreadRowPrefsChange?.(next);
        return next;
      });
    },
    [onThreadRowPrefsChange],
  );

  const setThreadRowDensity = useCallback(
    (density: MobileThreadRowDensity) => {
      updateThreadRowPrefs({ density });
    },
    [updateThreadRowPrefs],
  );

  const resetThreadRowPrefs = useCallback(() => {
    setThreadRowPrefsState(() => {
      onThreadRowPrefsChange?.(DEFAULT_MOBILE_THREAD_ROW_PREFERENCES);
      return DEFAULT_MOBILE_THREAD_ROW_PREFERENCES;
    });
  }, [onThreadRowPrefsChange]);

  const typography = useMemo<ResolvedMobileTypographyState>(
    () => resolveMobileTypographyState(appearanceSettings, platform),
    [appearanceSettings, platform],
  );

  const scaleTextRole = useCallback(
    (role: MobileScaledTextRole) =>
      resolveScaledMobileTextStyle(role, typography.appearance.baseFontSize),
    [typography.appearance.baseFontSize],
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
      appearanceSettings,
      typography,
      textFontFamily: typography.fonts.textFontFamily,
      monoFontFamily: typography.fonts.monoFontFamily,
      setTextFont,
      setMonoFont,
      setBaseFontSize,
      setCodeFontSize,
      setCodeWordBreak,
      resetAppearance,
      scaleTextRole,
      threadRowPrefs,
      setThreadRowDensity,
      updateThreadRowPrefs,
      resetThreadRowPrefs,
    }),
    [
      preference,
      scheme,
      palette,
      navigationTheme,
      setPreference,
      appearanceSettings,
      typography,
      setTextFont,
      setMonoFont,
      setBaseFontSize,
      setCodeFontSize,
      setCodeWordBreak,
      resetAppearance,
      scaleTextRole,
      threadRowPrefs,
      setThreadRowDensity,
      updateThreadRowPrefs,
      resetThreadRowPrefs,
    ],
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

export function useOptionalMobileTheme(): MobileThemeContextValue | null {
  return useContext(MobileThemeContext);
}
