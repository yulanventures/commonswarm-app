import type { Root } from "hast";
import remarkGfm from "remark-gfm";
import remarkParse from "remark-parse";
import remarkRehype from "remark-rehype";
import { unified } from "unified";

export interface MarkdownExtensions {
  /**
   * A sent user message: a single `~` stays text, and a written list number that breaks the
   * sequence stays, so the bubble shows what the composer showed.
   */
  readonly userMessage?: boolean;
  /** Spaces typed at the start of a line show, as the composer showed them (keepLeadingWhitespace). */
  readonly leadingWhitespace?: boolean;
  /** A saved file's Markdown, which must not load URLs or act: links, images and HTML are text. */
  readonly inert?: boolean;
  /** The whole message flattened to one line of text and math, or `fallback` when empty. */
  readonly preview?: { readonly fallback: string; readonly maxLength: number };
  /** A change request's body: root-relative media resolve on its host, and references link. */
  readonly changeRequest?: {
    readonly repositoryUrl: string;
    readonly autolinks: ((text: string) => ReadonlyArray<unknown>) | null;
  };
  /** Expand GitHub `:alias:` emoji shortcodes in prose outside code. */
  readonly githubEmoji?: boolean;
  /**
   * Chunked Markdown footnote rendering mode:
   * - `"omit"` hides the per-chunk `<section data-footnotes>`.
   * - `"omit-seeded"` also strips the synthetic leading `<p>` used to seed prior footnote numbers.
   * - `"only"` keeps only the `<section data-footnotes>` element.
   */
  readonly footnotes?: "omit" | "omit-seeded" | "only";
}

export interface WordsHastOptions {
  /** `$…$`, `$$…$$` and `math` code blocks render as SVG. */
  readonly math: boolean;
  /** Soft line breaks render as `<br>`, as remark-breaks does. */
  readonly breaks: boolean;
  /** Raw HTML shows as the text it was written as. */
  readonly escapeHtml: boolean;
  /** Insight blocks render as insight callouts. */
  readonly insights: boolean;
  readonly extensions: MarkdownExtensions;
}


const processor = unified().use(remarkParse).use(remarkGfm).use(remarkRehype);
export function markdownTree(markdown: string, _options?: Record<string, boolean>): Root {
  return processor.runSync(processor.parse(markdown));
}
export function wordsHast(markdown: string, options: WordsHastOptions): Root {
  if (options.extensions.inert) return { type: "root", children: [{ type: "text", value: markdown }] };
  const preview = options.extensions.preview;
  if (preview) return { type: "root", children: [{ type: "text", value: markdown.slice(0, preview.maxLength) || preview.fallback }] };
  return markdownTree(markdown);
}
export interface CodexDirectiveSource {
  readonly name: string;
  readonly attributes: Record<string, string>;
  readonly start: number;
  readonly end: number;
  readonly label: string;
  readonly inLink: boolean;
}
export function codexDirectiveSources(_markdown: string): CodexDirectiveSource[] { return []; }
export function markdownMathRanges(_text: string): Array<{ start: number; end: number }> { return []; }
export function escapeAsterisksOutsideMath(text: string): string { return text.replaceAll("*", "\\*"); }
export function markdownHtmlComments(_markdown: string): Array<{ start: number; end: number }> { return []; }
export function markdownFootnoteLabels(_markdown: string): string[] { return []; }
export function markdownFootnoteCitations(_markdown: string, _labels: readonly string[]): string[] { return []; }
export function markdownReferenceDefinitions(_markdown: string): string[] { return []; }
