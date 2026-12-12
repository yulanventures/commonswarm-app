import type { Element, ElementContent, Root, Text } from "hast";
import { parseChannelMarkdown } from "./wordsHast.ts";
import { sanitize, type Schema } from "hast-util-sanitize";
import { brainLinkSegments } from "../../../../../packages/contracts/src/index.ts";
import { mentionProse } from "../../../../../packages/runtime/src/mention-prose.ts";
import { mentionSpans, type MentionEntity, type MentionTarget } from "../../../../../../src/protocol/mention-address.ts";

export interface MarkdownContext {
  readonly brainTopics: readonly string[];
  readonly workspaceId?: string | null;
  readonly channelId?: string | null;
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

const SCHEMA: Schema = {
  tagNames: [
    "a", "b", "blockquote", "br", "code", "del", "details", "em",
    "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img", "input", "li",
    "ol", "p", "pre", "s", "strong", "summary", "table", "tbody", "td", "th", "thead", "tr", "ul",
    "section", "sup",
  ],
  attributes: {
    a: ["href", "title"],
    img: ["src", "alt"],
    code: [["className", /^language-[\w+#.-]{1,32}$/]],
    ol: ["start"],
    li: [["className", "task-list-item"]],
    ul: [["className", "contains-task-list"]],
    input: ["checked", ["type", "checkbox"], ["disabled", true]],
    td: [["align", "left", "center", "right"]],
    th: [["align", "left", "center", "right"]],
  },
  required: { input: { type: "checkbox", disabled: true } },
  protocols: { href: ["http", "https", "mailto"], src: ["http", "https"] },
};

function normalizeLeadingScheme(value: string): string {
  return value.replace(/^[A-Za-z][A-Za-z0-9+.-]*(?=:)/, (scheme) => scheme.toLowerCase());
}

function normalizeLinkSchemes(node: Root | Element): void {
  for (const child of node.children as ElementContent[]) {
    if (child.type !== "element") continue;
    if (child.tagName === "a" && typeof child.properties.href === "string") {
      child.properties.href = normalizeLeadingScheme(child.properties.href);
    } else if (child.tagName === "img" && typeof child.properties.src === "string") {
      child.properties.src = normalizeLeadingScheme(child.properties.src);
    }
    normalizeLinkSchemes(child);
  }
}

function hasInvisibleOrControlChars(value: string): boolean {
  if (/[\s\p{Cc}\p{Cf}\\]/u.test(value)) return true;
  const decoded = value.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      return seq;
    }
  });
  return /[\p{Cc}\p{Cf}]/u.test(decoded);
}

function externalDestination(value: unknown, allowMail: boolean): string | undefined {
  if (typeof value !== "string" || hasInvisibleOrControlChars(value)) return;
  const normalized = normalizeLeadingScheme(value);
  if (!/^https?:\/\/[^/?#]/i.test(normalized) && !(allowMail && /^mailto:[^/?#]/i.test(normalized))) return;
  let url: URL;
  try {
    url = new URL(normalized);
  } catch {
    return;
  }
  if ((url.protocol === "http:" || url.protocol === "https:") &&
      url.hostname && !url.username && !url.password) return normalized;
  if (allowMail && url.protocol === "mailto:" && url.pathname) return normalized;
}

function keepAbsoluteLinks(node: Root | Element, insideLink = false): void {
  node.children = (node.children as ElementContent[]).flatMap((child): ElementContent[] => {
    if (child.type !== "element") return [child];
    if (child.tagName === "a") {
      const href = !insideLink && externalDestination(child.properties.href, true);
      keepAbsoluteLinks(child, insideLink || Boolean(href));
      return href ? [child] : child.children;
    }
    if (child.tagName === "img") {
      const alt = String(child.properties.alt ?? "");
      const href = !insideLink && externalDestination(child.properties.src, false);
      return href ? [el("cs-image-link", { dataHref: href }, alt.trim() ? alt : "Image")] :
        alt ? [{ type: "text", value: alt }] : [];
    }
    keepAbsoluteLinks(child, insideLink);
    return [child];
  });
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
  const appendProse = (prose: string) => {
    for (const segment of brainLinkSegments(prose, topics, {})) {
      if (segment.topic) out.push(el("cs-brain-link", { dataTopic: segment.topic }, segment.text));
      else if (segment.text) out.push({ type: "text", value: segment.text });
    }
  };
  let offset = 0;
  for (const match of value.matchAll(/\[\[([^\[\]\n]{1,64})\]\]/g)) {
    const name = match[1]!;
    const target = brainLinkSegments(name, topics, { codeSpan: name }).find((segment) => segment.topic);
    if (!target?.topic) continue;
    appendProse(value.slice(offset, match.index));
    out.push(el("cs-brain-link", { dataTopic: target.topic }, name));
    offset = match.index + match[0].length;
  }
  appendProse(value.slice(offset));
  return out;
}

/** Mentions first, since a name is one unit; what lies between them is read for Brain links. */
function splitText(value: string, topics: readonly string[], mentions: MessageMentions | null): ElementContent[] {
  const spans = mentions && value.includes("@") ? mentionSpans(mentionProse(value), mentions.targets) : [];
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
      } else if (!NO_SPLIT.has(child.tagName) && child.tagName !== "cs-image-link") {
        annotate(child, topics, mentions);
      }
    }
    next.push(child);
  }
  if (changed) (node as { children: ElementContent[] }).children = next;
}

export function sanitizeChannelContent(
  tree: Root,
  context: MarkdownContext,
  mentions: MessageMentions | null,
): Root {
  normalizeLinkSchemes(tree);
  const safe = sanitize(tree, SCHEMA) as Root;
  keepAbsoluteLinks(safe);
  annotate(safe, context.brainTopics, mentions?.targets.length ? mentions : null);
  return safe;
}

export function markdownToSafeHast(
  markdown: string,
  context: MarkdownContext,
  mentions: MessageMentions | null = null,
): Root {
  return parseChannelMarkdown(markdown, (tree) => sanitizeChannelContent(tree, context, mentions));
}
