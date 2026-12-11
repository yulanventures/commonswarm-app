import type { Root } from "hast";
import type { Nodes as MdNode, Root as MdRoot } from "mdast";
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
  /** Shared messages use the channel allowlist and authored, visibility-scoped decorations. */
  readonly channel?: { readonly sanitize: (tree: Root) => Root };
  /** Spaces typed at the start of a line show, as the composer showed them (keepLeadingWhitespace). */
  readonly leadingWhitespace?: boolean;
  /** A saved file's Markdown, which must not load URLs or act: links, images and HTML are text. */
  readonly inert?: boolean;
  /** The whole message flattened to one line of text and math, or `fallback` when empty. */
  readonly preview?: {
    readonly fallback: string;
    readonly maxLength: number;
    readonly html?: "text";
  };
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


const parser = unified().use(remarkParse).use(remarkGfm);
const processor = parser().use(remarkRehype);
const channelProcessor = parser().use(remarkRehype, { allowDangerousHtml: false });

/** Shift+Return in the channel composer writes a line break. Code nodes keep their own text. */
function addLineBreaks(node: MdNode): void {
  if (!("children" in node)) return;
  const children = (node.children as MdNode[]).flatMap((child): MdNode[] => {
    if (child.type !== "text" || !/\r?\n/.test(child.value)) {
      addLineBreaks(child);
      return [child];
    }
    return child.value.split(/\r?\n/).flatMap((value, index): MdNode[] => [
      ...(index > 0 ? [{ type: "break" } as const] : []),
      ...(value ? [{ type: "text", value } as const] : []),
    ]);
  });
  (node as { children: MdNode[] }).children = children;
}

export const CHANNEL_MARKDOWN_MAX_BYTES = 24_000;
const MAX_DEPTH = 32;
const MAX_NODES = 2_400;

interface TreeNode {
  readonly type: string;
  readonly children?: readonly TreeNode[];
}

function isBoundedMarkdownTree(root: TreeNode): boolean {
  const stack = [{ node: root, depth: 0 }];
  let remaining = MAX_NODES;
  while (stack.length > 0) {
    const { node, depth } = stack.pop()!;
    if (depth > MAX_DEPTH || --remaining < 0) return false;
    for (const child of node.children ?? []) stack.push({ node: child, depth: depth + 1 });
  }
  return true;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { ignoreBOM: true });

export function boundChannelMarkdown(text: string): string {
  const bytes = encoder.encode(text.slice(0, CHANNEL_MARKDOWN_MAX_BYTES));
  if (text.length <= CHANNEL_MARKDOWN_MAX_BYTES && bytes.length <= CHANNEL_MARKDOWN_MAX_BYTES) return text;
  const prefix = decoder.decode(bytes.subarray(0, CHANNEL_MARKDOWN_MAX_BYTES), { stream: true });
  // Discard an incomplete trailing code point and reset the decoder.
  decoder.decode();
  return prefix + "…";
}

// Reject heavy syntax before passing it to the synchronous parser or block splitter.
export function isChannelMarkdownParseable(text: string): boolean {
  return (text.match(/[<>\[\]*_`~+-]/g)?.length ?? 0) <= 2_000 &&
    !/^[ \t]*(?:(?:>[ \t]*|(?:[-+*]|\d{1,9}[.)])[ \t]+)){33}/m.test(text);
}

export function parseChannelMarkdown(markdown: string, sanitize: (tree: Root) => Root): Root {
  const text = boundChannelMarkdown(markdown);
  const plain = (): Root => ({ type: "root", children: [{ type: "text", value: text }] });
  if (!isChannelMarkdownParseable(text)) return plain();
  const deadline = performance.now() + 100;
  try {
    const ast: MdRoot = channelProcessor.parse(text);
    if (performance.now() > deadline || !isBoundedMarkdownTree(ast)) return plain();
    addLineBreaks(ast);
    const tree = channelProcessor.runSync(ast);
    if (performance.now() > deadline || !isBoundedMarkdownTree(tree)) return plain();
    const safe = sanitize(tree);
    return performance.now() <= deadline && isBoundedMarkdownTree(safe) ? safe : plain();
  } catch {
    return plain();
  }
}

export function markdownTree(markdown: string, _options?: Record<string, boolean>): Root {
  return processor.runSync(processor.parse(markdown));
}
export function wordsHast(markdown: string, options: WordsHastOptions): Root {
  const channel = options.extensions.channel;
  if (channel) return parseChannelMarkdown(markdown, channel.sanitize);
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
