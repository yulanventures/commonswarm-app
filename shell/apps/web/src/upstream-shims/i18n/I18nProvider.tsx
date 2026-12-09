import type { ReactNode } from "react";

/**
 * CommonSwarm stand-in for upstream `i18n/I18nProvider.tsx`.
 * Supplies English formatting locale to verbatim mirrored UI components.
 */
export function useFormattingLocale(): string {
  return "en";
}

export function I18nProvider({ children }: { children: ReactNode }) { return <>{children}</>; }
