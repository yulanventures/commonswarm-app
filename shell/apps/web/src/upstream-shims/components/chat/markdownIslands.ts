import type { Element, ElementContent, Properties, Root } from "hast";
import { toJsxRuntime, type Components } from "hast-util-to-jsx-runtime";
import { Fragment, jsx, jsxs } from "react/jsx-runtime";

export interface MarkdownIslandOptions {
  readonly components: Partial<Components>;
  readonly isIsland: (node: Element) => boolean;
  readonly staticElement: (node: Element) => Element;
  readonly variant: string;
}

const tags = new Set("a blockquote br code del div em h1 h2 h3 h4 h5 h6 hr kbd li ol p pre s span strong table tbody td th thead tr ul".split(" "));

export function renderHastWithIslands(tree: Root, options: MarkdownIslandOptions) {
  function restrict(node: ElementContent): ElementContent[] {
    if (node.type === "text") return [node];
    if (node.type !== "element") return [];
    const candidate = options.isIsland(node) ? node : options.staticElement(node);
    const children = candidate.children.flatMap(restrict);
    if (candidate.tagName === "img") {
      return [{ type: "text", value: String(candidate.properties.alt ?? "") }];
    }
    if (!tags.has(candidate.tagName)) return children;
    const properties: Properties = {};
    const { href, title, className, start } = candidate.properties;
    if (typeof title === "string") properties.title = title;
    if (typeof start === "number" && candidate.tagName === "ol") properties.start = start;
    if (candidate.tagName === "code" && Array.isArray(className)) {
      properties.className = className.filter((name) => /^language-[\w+#.-]{1,32}$/.test(String(name)));
    }
    if (candidate.tagName === "a") {
      if (typeof href !== "string" || !/^(?:https?:\/\/|mailto:)/i.test(href)) return children;
      try { new URL(href); } catch { return children; }
      properties.href = href;
      properties.target = "_blank";
      properties.rel = ["noopener", "noreferrer"];
    }
    return [{ type: "element", tagName: candidate.tagName, properties, children }];
  }
  return toJsxRuntime({ type: "root", children: tree.children.flatMap((node) => node.type === "doctype" ? [] : restrict(node)) }, {
    Fragment, jsx, jsxs, components: options.components, passNode: true, passKeys: true,
  });
}

export function withProperties(node: Element, properties: Properties): Element {
  return { ...node, properties: { ...node.properties, ...properties } };
}
