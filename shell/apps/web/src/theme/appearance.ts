import { useSyncExternalStore } from "react";

export type AppTheme = "dark" | "light";

export const APP_THEME_STORAGE_KEY = "commonswarm:shell:v1:theme";
export const DEFAULT_APP_THEME: AppTheme = "dark";

const listeners = new Set<() => void>();
let currentTheme: AppTheme = DEFAULT_APP_THEME;

export function normalizeAppTheme(value: unknown): AppTheme {
  return value === "light" ? "light" : "dark";
}

export function readStoredAppTheme(storage?: Pick<Storage, "getItem"> | null): AppTheme {
  const target = storage === undefined ? safeLocalStorage() : storage;
  if (!target) return DEFAULT_APP_THEME;
  try {
    return normalizeAppTheme(target.getItem(APP_THEME_STORAGE_KEY));
  } catch {
    return DEFAULT_APP_THEME;
  }
}

function safeLocalStorage(): Storage | null {
  try {
    return typeof window !== "undefined" && window.localStorage ? window.localStorage : null;
  } catch {
    return null;
  }
}

export function applyAppTheme(
  theme: AppTheme,
  root?: Pick<HTMLElement, "setAttribute" | "classList"> | null,
): AppTheme {
  const normalized = normalizeAppTheme(theme);
  const el = root === undefined ? (typeof document !== "undefined" ? document.documentElement : null) : root;
  if (el) {
    el.setAttribute("data-surface", "app");
    el.setAttribute("data-theme", normalized);
    if (normalized === "dark") {
      el.classList.add("dark");
    } else {
      el.classList.remove("dark");
    }
  }
  return normalized;
}

export function initAppTheme(): AppTheme {
  const theme = readStoredAppTheme();
  currentTheme = applyAppTheme(theme);
  return currentTheme;
}

export function getAppTheme(): AppTheme {
  return currentTheme;
}

export function setAppTheme(
  theme: AppTheme,
  options?: {
    readonly storage?: Pick<Storage, "setItem"> | null;
    readonly root?: Pick<HTMLElement, "setAttribute" | "classList"> | null;
  },
): AppTheme {
  const normalized = applyAppTheme(theme, options?.root);
  const target = options?.storage === undefined ? safeLocalStorage() : options.storage;
  if (target) {
    try {
      target.setItem(APP_THEME_STORAGE_KEY, normalized);
    } catch {
      // Best-effort persistence (private browsing or quota failure).
    }
  }
  if (currentTheme !== normalized) {
    currentTheme = normalized;
    for (const listener of listeners) {
      try {
        listener();
      } catch {
        // Isolate subscriber errors.
      }
    }
  }
  return normalized;
}

export function subscribeAppTheme(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function useAppTheme(): readonly [AppTheme, (theme: AppTheme) => void] {
  const theme = useSyncExternalStore(subscribeAppTheme, getAppTheme, () => DEFAULT_APP_THEME);
  return [theme, (next) => setAppTheme(next)] as const;
}
