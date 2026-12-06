/**
 * CommonSwarm stand-in for upstream `lib/syntaxHighlighting.ts`.
 * Uses pure-JS `"shiki-js"` inside the Pierre worker pool so strict `script-src 'self'` CSP
 * (without `'wasm-unsafe-eval'`) never blocks syntax highlighting.
 */
import {
  getSharedHighlighter,
  type DiffsHighlighter,
  type HighlighterTypes,
  type SupportedLanguages,
} from "@pierre/diffs";
import { DIFF_THEME_NAMES } from "~/lib/diffRendering";

export const PREFERRED_HIGHLIGHTER: HighlighterTypes = "shiki-js";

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
