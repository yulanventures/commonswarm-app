/**
 * Message text to a safe hast tree.
 *
 *   markdown text -> mdast (remark-parse + GFM) -> hast (remark-rehype, raw HTML dropped)
 *   -> sanitize (hast-util-sanitize, GitHub-style schema) -> only absolute links kept
 *   -> mentions the message is known to carry, and Brain links, marked
 *
 * Message bodies are untrusted. Nothing here produces HTML strings and nothing downstream sets
 * innerHTML: the tree is rendered to React elements. Upstream parses with a WebAssembly parser,
 * which the shell's `script-src 'self'` does not allow, so the parse stage uses the public
 * unified packages. Rendering classes follow upstream's `.chat-markdown` stylesheet.
 */
import type { Element, ElementContent, Root, Text } from "hast";
import type { Nodes as MdNodes, PhrasingContent, Root as MdRoot } from "mdast";
import { defaultSchema, sanitize, type Schema } from "hast-util-sanitize";
import remarkGfm from "remark-gfm";
import remarkParse from "remark-parse";
import remarkRehype from "remark-rehype";
import { unified } from "unified";
import { brainLinkSegments } from "../../../../packages/contracts/src/index.ts";
import { mentionSpans, type MentionEntity, type MentionTarget } from "../../../../../src/protocol/mention-address.ts";

/** Schema: the GitHub default, minus images' remote loading (rendered as links), plus code language classes. */
const SCHEMA: Schema = {
  ...defaultSchema,
  // No id/name clobber prefixing needed: ids are stripped outright.
  clobberPrefix: "",
  attributes: {
    ...defaultSchema.attributes,
    "*": (defaultSchema.attributes?.["*"] ?? []).filter((attr) => attr !== "id" && attr !== "name"),
    code: [["className", /^language-[\w+#.-]{1,32}$/]],
  },
  protocols: { href: ["http", "https", "mailto"], src: ["http", "https"], cite: ["http", "https"] },
};

/**
 * In a chat message a line break is a line break. CommonMark folds a single newline into a
 * space; this turns each one into a hard break, as the composer's Shift+Return intends.
 */
function remarkLineBreaks() {
  const visit = (node: MdNodes): void => {
    if (!("children" in node)) return;
    const next: MdNodes[] = [];
    for (const child of node.children as MdNodes[]) {
      if (child.type === "text" && /\r?\n/.test(child.value)) {
        child.value.split(/\r?\n/).forEach((line, index) => {
          if (index > 0) next.push({ type: "break" });
          if (line) next.push({ type: "text", value: line });
        });
      } else {
        visit(child);
        next.push(child);
      }
    }
    (node as { children: MdNodes[] }).children = next as PhrasingContent[];
  };
  return (tree: MdRoot) => visit(tree);
}

const processor = unified().use(remarkParse).use(remarkGfm).use(remarkLineBreaks).use(remarkRehype);

/**
 * The sanitizer's protocol list still lets relative, fragment and `//host` targets through.
 * In a message those would point into this app (its own sign-in callback path included), so a
 * link survives only as an absolute http(s) or mailto address; anything else keeps its text and
 * loses the link. An image must be absolute http(s) or it becomes its alt text.
 */
const ABSOLUTE_LINK = /^(?:https?:\/\/[^\s/?#]|mailto:[^\s])/i;
const ABSOLUTE_IMAGE = /^https?:\/\/[^\s/?#]/i;

function keepAbsoluteLinks(node: Root | Element): void {
  const next: ElementContent[] = [];
  for (const child of node.children as ElementContent[]) {
    if (child.type !== "element") {
      next.push(child);
      continue;
    }
    keepAbsoluteLinks(child);
    if (child.tagName === "a" && !ABSOLUTE_LINK.test(String(child.properties.href ?? ""))) {
      next.push(...child.children);
    } else if (child.tagName === "img" && !ABSOLUTE_IMAGE.test(String(child.properties.src ?? ""))) {
      const alt = String(child.properties.alt ?? "");
      if (alt) next.push({ type: "text", value: alt });
    } else {
      next.push(child);
    }
  }
  (node as { children: ElementContent[] }).children = next;
}

export interface MarkdownContext {
  readonly brainTopics: readonly string[];
  /** Everyone who can be named in this place, and which of them are the reader's. Absent in a direct message. */
  readonly people?: MessageMentions;
}

/**
 * The people and agents one message is known to mention: its stored rows, as tag targets. The
 * body is only searched for these names, so a word that names somebody the message does not
 * mention stays plain text.
 */
export interface MessageMentions {
  readonly targets: readonly MentionTarget[];
  /** A mention of the reader or of one of the reader's own agents. */
  readonly isViewer: (entity: MentionEntity) => boolean;
}

const NO_SPLIT = new Set(["code", "pre", "a"]);

const el = (tagName: string, properties: Element["properties"], text: string): Element => ({
  type: "element",
  tagName,
  properties,
  children: [{ type: "text", value: text }],
});

function splitTopics(value: string, topics: readonly string[]): ElementContent[] {
  const out: ElementContent[] = [];
  for (const seg of brainLinkSegments(value, topics, {})) {
    if (seg.topic) out.push(el("cs-brain-link", { dataTopic: seg.topic }, seg.text));
    else if (seg.text) out.push({ type: "text", value: seg.text });
  }
  return out;
}

/** Mentions first, since a name is one unit; what lies between them is read for Brain links. */
function splitText(value: string, topics: readonly string[], mentions: MessageMentions | null): ElementContent[] {
  const spans = mentions && value.includes("@") ? mentionSpans(value, mentions.targets) : [];
  if (spans.length === 0) return splitTopics(value, topics);
  const out: ElementContent[] = [];
  let at = 0;
  for (const span of spans) {
    if (span.start > at) out.push(...splitTopics(value.slice(at, span.start), topics));
    out.push(
      el(
        "cs-mention",
        { dataKind: span.entity.kind, ...(mentions!.isViewer(span.entity) ? { dataViewer: "" } : {}) },
        value.slice(span.start, span.end),
      ),
    );
    at = span.end;
  }
  if (at < value.length) out.push(...splitTopics(value.slice(at), topics));
  return out;
}

function annotate(node: Root | Element, topics: readonly string[], mentions: MessageMentions | null): void {
  const next: ElementContent[] = [];
  let changed = false;
  for (const child of node.children as ElementContent[]) {
    if (child.type === "text") {
      const parts = splitText(child.value, topics, mentions);
      if (parts.length !== 1 || parts[0]!.type !== "text") changed = true;
      next.push(...parts);
      continue;
    }
    if (child.type === "element") {
      if (child.tagName === "code" && node.type === "element" && node.tagName !== "pre") {
        // An inline code span that is exactly a topic name links to it.
        const inner = child.children.length === 1 && child.children[0]!.type === "text" ? (child.children[0] as Text).value : null;
        const seg = inner ? brainLinkSegments(inner, topics, { codeSpan: inner }).find((s) => s.topic) : null;
        if (seg?.topic) {
          next.push(el("cs-brain-link", { dataTopic: seg.topic, dataCode: "" }, inner!));
          changed = true;
          continue;
        }
      } else if (!NO_SPLIT.has(child.tagName)) {
        annotate(child, topics, mentions);
      }
    }
    next.push(child);
  }
  // `[[topic]]`: the brackets are link syntax, so they go when the topic became a chip.
  for (let i = 1; i < next.length - 1; i += 1) {
    const link = next[i]!;
    const before = next[i - 1]!;
    const after = next[i + 1]!;
    if (link.type !== "element" || link.tagName !== "cs-brain-link") continue;
    if (before.type === "text" && after.type === "text" && before.value.endsWith("[[") && after.value.startsWith("]]")) {
      next[i - 1] = { type: "text", value: before.value.slice(0, -2) };
      next[i + 1] = { type: "text", value: after.value.slice(2) };
      changed = true;
    }
  }
  if (changed) (node as { children: ElementContent[] }).children = next;
}

/** Parse one message (or one block of it) into a sanitized, annotated hast tree. */
export function markdownToSafeHast(text: string, context: MarkdownContext, mentions: MessageMentions | null = null): Root {
  const tree = processor.runSync(processor.parse(text)) as Root;
  const safe = sanitize(tree, SCHEMA) as Root;
  keepAbsoluteLinks(safe);
  // After sanitizing: the elements made here are not in the schema, and are built from text only.
  annotate(safe, context.brainTopics, mentions && mentions.targets.length > 0 ? mentions : null);
  return safe;
}
