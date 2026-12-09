/**
 * CommonSwarm stand-in for upstream `themePalette.ts`.
 * CommonSwarm derives surface colors from `style.md` tokens and uses built-in Pierre themes.
 */
import type { ThemeSyntax } from "../../../../packages/upstream-orchestration/src/generated/shared/themePalettes.ts";

export function getAppliedThemeSyntax(_theme: "light" | "dark"): ThemeSyntax | null {
  return null;
}

export function notifyThemeSyntaxListeners(): void {}

export function subscribeToThemeSyntax(_listener: () => void): () => void {
  return () => {};
}
