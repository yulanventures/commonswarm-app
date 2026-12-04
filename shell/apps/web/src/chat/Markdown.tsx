import type { Element, ElementContent, Root } from "hast";
import { toJsxRuntime, type Components } from "hast-util-to-jsx-runtime";
import { CheckIcon, CopyIcon } from "lucide-react";
import { memo, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Fragment, jsx, jsxs } from "react/jsx-runtime";
import { Button, cn, splitMarkdownBlocks } from "../kit/index.ts";
import { copyTextToClipboard } from "../shell/clipboard.ts";
import { EXTERNAL_LINK_REL, EXTERNAL_LINK_TARGET, handleExternalLinkClick } from "../shell/external-link.ts";
import { markdownToSafeHast, type MarkdownContext, type MessageMentions } from "./markdown-pipeline.ts";

/** Parsed blocks are immutable, so identical text under the same context is parsed once. */
const parsed = new Map<string, Root>();
const PARSED_LIMIT = 800;

function parseBlock(block: string, context: MarkdownContext, contextKey: string, mentions: MessageMentions | null): Root {
  const key = `${contextKey}\u0000${block}`;
  const hit = parsed.get(key);
  if (hit) return hit;
  const tree = markdownToSafeHast(block, context, mentions);
  if (parsed.size >= PARSED_LIMIT) parsed.delete(parsed.keys().next().value!);
  parsed.set(key, tree);
  return tree;
}

const textOf = (node: ElementContent): string =>
  node.type === "text" ? node.value : node.type === "element" ? node.children.map(textOf).join("") : "";

function CopyCode({ code }: { readonly code: string }) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timerRef.current), []);
  return (
    <Button
      tone="quiet"
      size="xs"
      iconOnly
      aria-label={copied ? "Copied" : "Copy code"}
      onClick={() => {
        void copyTextToClipboard(code).then((ok) => {
          if (!ok) return;
          setCopied(true);
          window.clearTimeout(timerRef.current);
          timerRef.current = window.setTimeout(() => setCopied(false), 1600);
        });
      }}
    >
      {copied ? <CheckIcon /> : <CopyIcon />}
    </Button>
  );
}

function CodeBlock({ node, children }: { readonly node?: Element; readonly children?: ReactNode }) {
  const code = node?.children.find((child): child is Element => child.type === "element" && child.tagName === "code");
  const className = Array.isArray(code?.properties.className) ? code.properties.className.map(String) : [];
  const language = className.find((name) => name.startsWith("language-"))?.slice("language-".length) ?? "text";
  return (
    <div className="chat-markdown-codeblock" data-slot="code-block">
      <div className="chat-markdown-codeblock-header">
        <span>{language}</span>
        <CopyCode code={node ? textOf(node).replace(/\n$/, "") : ""} />
      </div>
      <pre>{children}</pre>
    </div>
  );
}

function buildComponents(onOpenTopic: (topic: string) => void): Partial<Components> {
  const components = {
    a: ({ href, children }: { href?: string; children?: ReactNode }) => (
      <a
        href={href}
        target={EXTERNAL_LINK_TARGET}
        rel={EXTERNAL_LINK_REL}
        onClick={(event) => handleExternalLinkClick(event, href)}
      >
        {children}
      </a>
    ),
    // The CSP allows no remote images, so an image is shown as the link it is.
    img: ({ src, alt }: { src?: string; alt?: string }) => (
      <a
        href={src}
        target={EXTERNAL_LINK_TARGET}
        rel={EXTERNAL_LINK_REL}
        data-slot="image-link"
        onClick={(event) => handleExternalLinkClick(event, src)}
      >
        {alt && alt.trim() ? alt : "Image"}
      </a>
    ),
    pre: CodeBlock,
    table: ({ children }: { children?: ReactNode }) => (
      <div className="chat-markdown-table-container">
        <table>{children}</table>
      </div>
    ),
    input: ({ checked }: { checked?: boolean }) => <input type="checkbox" checked={Boolean(checked)} disabled readOnly />,
    // A mention is the same words with a mark on them. It is text, not a control.
    "cs-mention": ({ node, children }: { node?: Element; children?: ReactNode }) => (
      <span
        data-slot="mention"
        data-kind={String(node?.properties.dataKind ?? "person")}
        data-viewer={node?.properties.dataViewer === "" ? "" : undefined}
      >
        {children}
      </span>
    ),
    "cs-brain-link": ({ node, children }: { node?: Element; children?: ReactNode }) => (
      <button
        type="button"
        data-slot="brain-link"
        data-code={node?.properties.dataCode === "" ? "" : undefined}
        onClick={() => onOpenTopic(String(node?.properties.dataTopic ?? ""))}
      >
        {children}
      </button>
    ),
  };
  return components as unknown as Partial<Components>;
}

const Block = memo(function Block({ tree, components }: { readonly tree: Root; readonly components: Partial<Components> }) {
  return toJsxRuntime(tree, { Fragment, jsx, jsxs, components, passNode: true, ignoreInvalidStyle: true });
});

export interface MarkdownProps {
  readonly text: string;
  readonly context: MarkdownContext;
  /** Who this message is known to mention. Without it, no word in the body is marked as a mention. */
  readonly mentions?: MessageMentions | null;
  readonly onOpenTopic: (topic: string) => void;
  readonly className?: string;
}

/**
 * A message body. The text is split into blocks (upstream's splitter) so a long message, or one
 * that grows, re-renders only the blocks that changed.
 */
export const Markdown = memo(function Markdown({ text, context, mentions = null, onOpenTopic, className }: MarkdownProps) {
  const components = useMemo(() => buildComponents(onOpenTopic), [onOpenTopic]);
  // A parsed block is reused only for the same topics and the same mentions drawn the same way.
  const contextKey = useMemo(
    () =>
      [
        context.brainTopics.join("\u0001"),
        (mentions?.targets ?? [])
          .map((target) => `${target.entity.kind}:${target.entity.id}:${target.label ?? target.name}:${mentions!.isViewer(target.entity) ? 1 : 0}`)
          .join("\u0001"),
      ].join("\u0002"),
    [context, mentions],
  );
  const blocks = useMemo(() => splitMarkdownBlocks(text) ?? [text], [text]);
  return (
    <div className={cn("chat-markdown", className)} data-slot="message-body">
      {blocks.map((block, index) => (
        // Blocks only ever append or change at the end, so position is a stable identity.
        // oxlint-disable-next-line react/no-array-index-key
        <Block key={index} tree={parseBlock(block, context, contextKey, mentions)} components={components} />
      ))}
    </div>
  );
});
