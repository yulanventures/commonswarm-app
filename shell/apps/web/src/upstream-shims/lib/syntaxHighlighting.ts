/**
 * CommonSwarm stand-in for upstream `lib/syntaxHighlighting.ts`.
 * Uses pure-JS `"shiki-js"` inside the Pierre worker pool so strict `script-src 'self'` CSP
 * (without `'wasm-unsafe-eval'`) never blocks syntax highlighting.
 */
import {
  getResolvedOrResolveTheme,
  getSharedHighlighter,
  registerCustomTheme,
  type DiffsHighlighter,
  type HighlighterTypes,
  type SupportedLanguages,
} from "@pierre/diffs";
import { DIFF_THEME_NAMES } from "~/lib/diffRendering";
import { readableOnLightCode } from "~/lib/readableSyntaxTheme";

export const PREFERRED_HIGHLIGHTER: HighlighterTypes = "shiki-js";

// Register a TextMate companion palette for DIFF_THEME_NAMES.light so the pure-JS shiki-js
// worker pool can render light-mode diffs without falling back or throwing on a Zed-only theme.
registerCustomTheme(
  DIFF_THEME_NAMES.light,
  async () => {
    const base = await getResolvedOrResolveTheme("pierre-light", PREFERRED_HIGHLIGHTER);
    if (!base.textmate) throw new Error("pierre-light has no TextMate palette");
    const tokenColors = base.textmate.tokenColors?.map((rule) =>
      rule.settings?.foreground
        ? {
            ...rule,
            settings: {
              ...rule.settings,
              foreground: readableOnLightCode(rule.settings.foreground),
            },
          }
        : rule,
    );
    return {
      ...base.textmate,
      name: DIFF_THEME_NAMES.light,
      ...(tokenColors ? { tokenColors } : {}),
    };
  },
  "textmate",
);

const highlighterPromiseCache = new Map<string, Promise<DiffsHighlighter>>();

export function getSyntaxHighlighterPromise(language: string): Promise<DiffsHighlighter> {
  const cached = highlighterPromiseCache.get(language);
  if (cached) return cached;

  const promise = getSharedHighlighter({
    themes: Object.values(DIFF_THEME_NAMES),
    langs: [language as SupportedLanguages],
    preferredHighlighter: PREFERRED_HIGHLIGHTER,
  }).catch((error) => {
    if (language === "text") {
      highlighterPromiseCache.delete(language);
      throw error;
    }
    return getSyntaxHighlighterPromise("text");
  });
  highlighterPromiseCache.set(language, promise);
  return promise;
}
