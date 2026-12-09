/**
 * CommonSwarm stand-in for upstream `hooks/useTheme.ts`.
 * Bridges verbatim mirrored diff components to CommonSwarm's `appearance.ts` theme store.
 */
import { getAppTheme, subscribeAppTheme, useAppTheme, type AppTheme } from "../../theme/appearance.ts";

export function getRenderedAppearance(): AppTheme {
  return getAppTheme();
}

export function subscribeRenderedAppearance(listener: () => void): () => void {
  return subscribeAppTheme(listener);
}

export function useTheme() {
  const [resolvedTheme, setTheme] = useAppTheme();
  return {
    theme: resolvedTheme,
    resolvedTheme,
    setTheme,
  };
}
