import type { Element } from "hast";
import type { Components } from "hast-util-to-jsx-runtime";
import { Fragment, memo, useMemo, type ReactNode } from "react";
import { createMarkdownRenderer, MarkdownCodeBlock, useRenderedAppearance } from "../upstream-shims/channel-stock.js";
import {
  cn,
  extractFenceLanguage,
  MarkdownDetails,
  MarkdownTable,
  nodeToPlainText,
  splitMarkdownBlocks,
} from "../kit/index.ts";
import { EXTERNAL_LINK_REL, EXTERNAL_LINK_TARGET, handleExternalLinkClick } from "../shell/external-link.ts";
import { sanitizeChannelContent, type MarkdownContext, type MessageMentions } from "../upstream-shims/markdown/channel-content.ts";
import { boundChannelMarkdown, isChannelMarkdownParseable } from "../upstream-shims/markdown/wordsHast.ts";

export type { MarkdownContext, MessageMentions } from "../upstream-shims/markdown/channel-content.ts";

function CodeBlock({ node, children }: { readonly node?: Element; readonly children?: ReactNode }) {
  const code = node?.children.find((child): child is Element => child.type === "element" && child.tagName === "code");
  const className = Array.isArray(code?.properties.className) ? code.properties.className.map(String).join(" ") : undefined;
  const language = extractFenceLanguage(className) || "text";
  const theme = useRenderedAppearance();
  return (
    <MarkdownCodeBlock
      code={nodeToPlainText(children)}
      language={language}
      fenceTitle={null}
      theme={theme}
      isStreaming={false}
    >
      <pre>{children}</pre>
    </MarkdownCodeBlock>
  );
}

function ExternalLink({ href, image, children }: { href?: string | undefined; image?: boolean; children?: ReactNode }) {
  return (
    <a
      href={href}
      target={EXTERNAL_LINK_TARGET}
      rel={EXTERNAL_LINK_REL}
      data-slot={image ? "image-link" : undefined}
      onClick={(event) => handleExternalLinkClick(event, href)}
    >
      {children}
    </a>
  );
}

function buildComponents(onOpenTopic: (topic: string) => void): Partial<Components> {
  const components = {
    a: ExternalLink,
    "cs-image-link": ({ node, children }: { node?: Element; children?: ReactNode }) => (
      <ExternalLink href={String(node?.properties.dataHref ?? "")} image>{children}</ExternalLink>
    ),
    pre: CodeBlock,
    table: MarkdownTable,
    details: MarkdownDetails,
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
  return components as Partial<Components>;
}

export interface MarkdownProps {
  readonly text: string;
  readonly context: MarkdownContext;
  readonly mentions?: MessageMentions | null;
  readonly onOpenTopic: (topic: string) => void;
  readonly className?: string;
}

/** Shared content uses stock block rendering with a restricted component and parser set. */
export const Markdown = memo(function Markdown({ text, context, mentions = null, onOpenTopic, className }: MarkdownProps) {
  const renderer = useMemo(() => createMarkdownRenderer({
    markdown: {
      math: false,
      breaks: true,
      escapeHtml: true,
      insights: false,
      extensions: { channel: { sanitize: (tree) => sanitizeChannelContent(tree, context, mentions) } },
    },
    components: buildComponents(onOpenTopic),
    // The channel parser has already validated URLs and removed resource attributes.
    urlTransform: (url) => url,
  }), [context, mentions, onOpenTopic]);
  const blocks = useMemo(() => {
    const source = boundChannelMarkdown(text);
    const split = isChannelMarkdownParseable(source) ? splitMarkdownBlocks(source) : null;
    return split && split.length <= 64 ? split : [source];
  }, [text]);
  const deadline = performance.now() + 100;
  return (
    <div className={cn("chat-markdown", className)} data-slot="message-body">
      {blocks.map((block, index) => {
        if (performance.now() > deadline) return <Fragment key={index}>{block}</Fragment>;
        const entry = renderer.parse(block);
        renderer.remember(block, entry);
        return <Fragment key={index}>{renderer.element(entry)}</Fragment>;
      })}
    </div>
  );
});
