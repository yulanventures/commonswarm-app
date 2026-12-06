// GENERATED from byte-identical upstream mirror (packages/client-runtime/src/markdownImages.ts); do not hand-edit.
import {
  normalizeMarkdownLinkDestination,
  splitMarkdownLinkSearchAndHash,
} from "../shared/markdownLinks.ts";

export {
  classifyMarkdownImageSource,
  type MarkdownImageSource,
} from "../shared/markdownLinks.ts";

export function markdownImageSourceFragment(source: string): string {
  return splitMarkdownLinkSearchAndHash(normalizeMarkdownLinkDestination(source)).hash;
}
