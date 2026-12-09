export const DEFAULT_LOCALE = "en";
export const SUPPORTED_LOCALES: readonly string[] = [DEFAULT_LOCALE];

export function resolveWebLocaleSelection(..._preferences: unknown[]) {
  return { catalogLocale: DEFAULT_LOCALE, formattingLocale: DEFAULT_LOCALE };
}
