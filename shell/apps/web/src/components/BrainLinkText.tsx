import { Fragment } from "react";
import { brainLinkSegments } from "../../../../packages/contracts/src/index.ts";

export interface BrainLinkTextProps {
  readonly text: string;
  readonly topics: readonly string[];
  readonly onOpenTopic: (topic: string) => void;
}

/**
 * Renders untrusted signal/body text with validated Brain topic controls using
 * canonical brainLinkSegments (BRAIN_SLUG_SEPARATORS) and pure React text nodes
 * with no raw HTML injection.
 */
export function BrainLinkText({ text, topics, onOpenTopic }: BrainLinkTextProps) {
  // Split inline code spans (`...`) so bare single-word topics link ONLY when exact code span.
  const parts = text.split(/(`[^`\n]+`)/g);
  return (
    <>
      {parts.map((part, partIndex) => {
        const isCode = part.length >= 2 && part.startsWith("`") && part.endsWith("`");
        const inner = isCode ? part.slice(1, -1) : part;
        const segments = brainLinkSegments(inner, topics, isCode ? { codeSpan: inner } : {});
        const rendered = segments.map((seg, segIndex) =>
          seg.topic ? (
            <button
              key={`${partIndex}-${segIndex}`}
              type="button"
              className="cs-brain-link"
              onClick={() => onOpenTopic(seg.topic!)}
            >
              {seg.text}
            </button>
          ) : (
            <Fragment key={`${partIndex}-${segIndex}`}>{seg.text}</Fragment>
          ),
        );
        return isCode ? (
          <code key={partIndex} className="cs-mono">
            {rendered}
          </code>
        ) : (
          <Fragment key={partIndex}>{rendered}</Fragment>
        );
      })}
    </>
  );
}
