import type { ReactNode } from "react";

export function I18nProvider({ children }: { readonly children?: ReactNode }) {
  return <>{children}</>;
}

export function useLanguagePreference() {
  return {
    language: "system" as const,
    locale: "en" as const,
    setLanguage: (_next: string) => {},
  };
}
