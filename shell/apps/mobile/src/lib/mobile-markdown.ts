/**
 * Pure, React-Native-free safe Markdown parser and external URL sanitizer for
 * CommonSwarm Mobile (`react-native-enriched-markdown.tsx`, Channels, Brain).
 *
 * Security invariants:
 * - Zero `node:*`, zero `Buffer`, zero HTML/WebView evaluation.
 * - `sanitizeMarkdownExternalUrl` permits strictly `https://` URLs with no embedded
 *   credentials (`username`/`password`), rejecting `javascript:`, `data:`, `file:`,
 *   `http:`, `vbscript:`, and malformed links fail-closed.
 */

export type SafeMarkdownBlock =
  | { readonly kind: "code_block"; readonly language: string; readonly code: string }
  | { readonly kind: "heading"; readonly level: 1 | 2 | 3; readonly text: string }
  | { readonly kind: "list_item"; readonly marker: string; readonly text: string }
  | { readonly kind: "paragraph"; readonly text: string };

export type SafeMarkdownInlineToken =
  | { readonly kind: "text"; readonly text: string }
  | { readonly kind: "code"; readonly text: string }
  | { readonly kind: "bold"; readonly text: string }
  | { readonly kind: "link"; readonly label: string; readonly url: string };

const MAX_MARKDOWN_CHARS = 64_000;

export function sanitizeMarkdownExternalUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || !parsed.hostname) {
    return null;
  }
  return parsed.toString();
}

export function parseSafeMarkdownBlocks(raw: string): readonly SafeMarkdownBlock[] {
  const clipped = raw.length > MAX_MARKDOWN_CHARS ? raw.slice(0, MAX_MARKDOWN_CHARS) : raw;
  const lines = clipped.replace(/\r\n/g, "\n").split("\n");
  const blocks: SafeMarkdownBlock[] = [];
  let idx = 0;

  while (idx < lines.length) {
    const line = lines[idx]!;
    const fenceMatch = /^```([a-zA-Z0-9_+-]*)\s*$/.exec(line.trim());
    if (fenceMatch) {
      const language = fenceMatch[1] ?? "";
      const codeLines: string[] = [];
      idx += 1;
      while (idx < lines.length && !/^```\s*$/.test(lines[idx]!.trim())) {
        codeLines.push(lines[idx]!);
        idx += 1;
      }
      if (idx < lines.length) idx += 1;
      blocks.push({ kind: "code_block", language, code: codeLines.join("\n") });
      continue;
    }

    if (line.trim().length === 0) {
      idx += 1;
      continue;
    }

    const headingMatch = /^(#{1,3})\s+(.+)$/.exec(line.trim());
    if (headingMatch) {
      const level = Math.min(3, headingMatch[1]!.length) as 1 | 2 | 3;
      blocks.push({ kind: "heading", level, text: headingMatch[2]!.trim() });
      idx += 1;
      continue;
    }

    const bulletMatch = /^\s*[-*]\s+(.+)$/.exec(line);
    if (bulletMatch) {
      blocks.push({ kind: "list_item", marker: "\u2022", text: bulletMatch[1]!.trim() });
      idx += 1;
      continue;
    }

    const orderedMatch = /^\s*(\d+\.)\s+(.+)$/.exec(line);
    if (orderedMatch) {
      blocks.push({ kind: "list_item", marker: orderedMatch[1]!, text: orderedMatch[2]!.trim() });
      idx += 1;
      continue;
    }

    const paraLines: string[] = [line];
    idx += 1;
    while (idx < lines.length) {
      const next = lines[idx]!;
      if (
        next.trim().length === 0 ||
        /^```/.test(next.trim()) ||
        /^#{1,3}\s+/.test(next.trim()) ||
        /^\s*[-*]\s+/.test(next) ||
        /^\s*\d+\.\s+/.test(next)
      ) {
        break;
      }
      paraLines.push(next);
      idx += 1;
    }
    blocks.push({ kind: "paragraph", text: paraLines.join("\n") });
  }

  return blocks;
}

const MAX_INLINE_TOKENS = 4_000;

/**
 * Builds a table where `table[i]` is the index of the first `char` at or after `i`
 * (or `text.length` when none). One right-to-left pass, so O(n).
 */
function nextIndexTable(text: string, matches: (code: number) => boolean): Int32Array {
  const table = new Int32Array(text.length + 1);
  table[text.length] = text.length;
  for (let i = text.length - 1; i >= 0; i -= 1) {
    table[i] = matches(text.charCodeAt(i)) ? i : table[i + 1]!;
  }
  return table;
}

const CODE_BACKTICK = 0x60;
const CODE_STAR = 0x2a;
const CODE_OPEN_BRACKET = 0x5b;
const CODE_CLOSE_BRACKET = 0x5d;
const CODE_OPEN_PAREN = 0x28;
const CODE_CLOSE_PAREN = 0x29;
const CODE_NEWLINE = 0x0a;

function isWhitespaceCode(code: number): boolean {
  return (
    code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d || code === 0x0b || code === 0x0c
  );
}

/**
 * Linear-time inline tokenizer for `code`, `**bold**`, and `[label](url)`.
 *
 * Each candidate opener is resolved with O(1) lookups into precomputed next-occurrence
 * tables, so adversarial input (for example thousands of unclosed `[` or backticks) never
 * rescans the remainder of the string. Matched tokens advance the cursor past their body,
 * and output is capped at `MAX_INLINE_TOKENS` with the rest rendered as plain text.
 */
export function parseSafeMarkdownInline(rawText: string): readonly SafeMarkdownInlineToken[] {
  const text = rawText.length > MAX_MARKDOWN_CHARS ? rawText.slice(0, MAX_MARKDOWN_CHARS) : rawText;
  const len = text.length;
  const tokens: SafeMarkdownInlineToken[] = [];
  if (len === 0) return tokens;

  const nextBacktick = nextIndexTable(text, (c) => c === CODE_BACKTICK);
  const nextStar = nextIndexTable(text, (c) => c === CODE_STAR);
  const nextCloseBracket = nextIndexTable(text, (c) => c === CODE_CLOSE_BRACKET);
  const nextCloseParen = nextIndexTable(text, (c) => c === CODE_CLOSE_PAREN);
  const nextNewline = nextIndexTable(text, (c) => c === CODE_NEWLINE);
  const nextWhitespace = nextIndexTable(text, isWhitespaceCode);

  let textStart = 0;
  let i = 0;
  const flushText = (end: number) => {
    if (end > textStart) tokens.push({ kind: "text", text: text.slice(textStart, end) });
  };

  while (i < len) {
    if (tokens.length >= MAX_INLINE_TOKENS) break;
    const code = text.charCodeAt(i);

    if (code === CODE_BACKTICK && i + 1 < len) {
      const close = nextBacktick[i + 1]!;
      if (close < len && close > i + 1 && close < nextNewline[i + 1]!) {
        flushText(i);
        tokens.push({ kind: "code", text: text.slice(i + 1, close) });
        i = close + 1;
        textStart = i;
        continue;
      }
    } else if (code === CODE_STAR && i + 2 < len && text.charCodeAt(i + 1) === CODE_STAR) {
      const close = nextStar[i + 2]!;
      if (
        close + 1 < len &&
        close > i + 2 &&
        close < nextNewline[i + 2]! &&
        text.charCodeAt(close + 1) === CODE_STAR
      ) {
        flushText(i);
        tokens.push({ kind: "bold", text: text.slice(i + 2, close) });
        i = close + 2;
        textStart = i;
        continue;
      }
    } else if (code === CODE_OPEN_BRACKET && i + 1 < len) {
      const labelEnd = nextCloseBracket[i + 1]!;
      if (
        labelEnd < len &&
        labelEnd > i + 1 &&
        labelEnd < nextNewline[i + 1]! &&
        labelEnd + 2 < len &&
        text.charCodeAt(labelEnd + 1) === CODE_OPEN_PAREN
      ) {
        const urlStart = labelEnd + 2;
        const urlEnd = nextCloseParen[urlStart]!;
        if (urlEnd < len && urlEnd > urlStart && urlEnd <= nextWhitespace[urlStart]!) {
          flushText(i);
          const label = text.slice(i + 1, labelEnd);
          const safeUrl = sanitizeMarkdownExternalUrl(text.slice(urlStart, urlEnd));
          // Unsafe or non-https link degrades strictly to its plain text label.
          tokens.push(safeUrl ? { kind: "link", label, url: safeUrl } : { kind: "text", text: label });
          i = urlEnd + 1;
          textStart = i;
          continue;
        }
      }
    }
    i += 1;
  }

  // Remaining input (including anything past the token cap) renders as plain text.
  flushText(len);
  return tokens;
}
