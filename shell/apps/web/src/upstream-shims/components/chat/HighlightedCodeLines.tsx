import type { ElementContent, Root } from "hast";
import { Fragment, type ReactNode } from "react";

function renderToken(node: ElementContent, key: number): ReactNode {
  if (node.type === "text") return node.value;
  if (node.type !== "element") return null;
  const children = node.children.map(renderToken);
  switch (node.tagName) {
    case "pre": return <pre key={key}>{children}</pre>;
    case "code": return <code key={key}>{children}</code>;
    case "span": return <span key={key}>{children}</span>;
    default: return <Fragment key={key}>{children}</Fragment>;
  }
}

export function HighlightedCodeLines({ root }: { root: Root }) {
  return root.children.map((node, key) => node.type === "doctype" ? null : renderToken(node, key));
}
