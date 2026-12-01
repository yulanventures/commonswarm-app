/**
 * Grapheme-safe text formatting, blank-input detection, and prototype-safe property lookup helpers.
 *
 * Adapted from audited MIT-licensed upstream UX/safety fixes
 * (grapheme-cluster monograms & middle truncation, whitespace-only submission guards,
 * and Object.prototype collision safety).
 */

type GraphemeSegmenter = {
  segment(input: string): Iterable<{ readonly segment: string }>;
};

let cachedSegmenter: GraphemeSegmenter | null | undefined;

function getGraphemeSegmenter(): GraphemeSegmenter | null {
  if (cachedSegmenter !== undefined) return cachedSegmenter;
  try {
    const SegmenterCtor = (
      Intl as unknown as {
        Segmenter?: new (
          locale?: string,
          options?: { granularity: "grapheme" },
        ) => GraphemeSegmenter;
      }
    ).Segmenter;
    cachedSegmenter = SegmenterCtor ? new SegmenterCtor(undefined, { granularity: "grapheme" }) : null;
  } catch {
    cachedSegmenter = null;
  }
  return cachedSegmenter;
}

/**
 * Splits a string into user-perceived grapheme clusters so flag emoji, ZWJ sequences,
 * and Indic/Khmer/combining-mark conjuncts are never sliced mid-cluster.
 */
export function splitGraphemes(text: string): string[] {
  if (!text) return [];
  const segmenter = getGraphemeSegmenter();
  if (!segmenter) return Array.from(text);
  const out: string[] = [];
  for (const { segment } of segmenter.segment(text)) {
    out.push(segment);
  }
  return out;
}

const BLANK_OR_INVISIBLE_RE = /^[\s\u00A0\u1680\u2000-\u200D\u2028\u2029\u202F\u205F\u2060\u3000\uFEFF]*$/;

/**
 * Returns true when `text` contains only whitespace or zero-width invisible characters.
 */
export function isBlankWhitespace(text: string): boolean {
  return BLANK_OR_INVISIBLE_RE.test(text);
}

/**
 * Formats a compact 1–2 grapheme monogram for workspace / avatar labels without splitting
 * multi-codepoint emoji or non-Latin conjunct clusters.
 */
export function formatGraphemeMonogram(label: string, maxGraphemes = 2): string {
  const limit = Math.max(1, Math.floor(maxGraphemes));
  const cleaned = label.trim();
  if (!cleaned) return "?";
  const words = cleaned.split(/[\s/_-]+/u).filter((w) => w.length > 0);
  if (words.length >= 2 && limit >= 2) {
    const first = splitGraphemes(words[0]!)[0] ?? "";
    const second = splitGraphemes(words[1]!)[0] ?? "";
    const combined = `${first}${second}`;
    return combined ? combined.toUpperCase() : "?";
  }
  const graphemes = splitGraphemes(words[0] ?? cleaned);
  if (graphemes.length === 0) return "?";
  return graphemes.slice(0, limit).join("").toUpperCase();
}

/**
 * Middle-truncates a string (such as a long filename) on grapheme cluster boundaries,
 * preserving both leading context and trailing extension/characters.
 */
export function truncateMiddleGraphemes(text: string, maxGraphemes = 44): string {
  const limit = Math.max(3, Math.floor(maxGraphemes));
  const graphemes = splitGraphemes(text);
  if (graphemes.length <= limit) return text;
  const available = limit - 1;
  const tailCount = Math.max(1, Math.floor(available * 0.4));
  const headCount = Math.max(1, available - tailCount);
  return `${graphemes.slice(0, headCount).join("")}…${graphemes.slice(graphemes.length - tailCount).join("")}`;
}

/**
 * Prototype-safe own-property predicate that ignores `constructor`, `__proto__`, `toString`, etc.
 */
export function hasOwnKey<T extends object>(obj: T, key: PropertyKey): key is keyof T {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/**
 * Prototype-safe lookup for string-keyed maps/records.
 */
export function getOwnValue<V>(record: Readonly<Record<string, V>>, key: string): V | undefined {
  return hasOwnKey(record, key) ? record[key] : undefined;
}
