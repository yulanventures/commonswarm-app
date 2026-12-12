// Source policy for first-party and mirrored browser modules.
// HTML sinks fail closed globally; only exact audited mirrored viewer paths are exempted.
const HTML_SINK = /\bdangerouslySetInnerHTML\b|\bsrcdoc\s*=|(?:\.\s*|\[\s*["'`])(?:innerHTML|outerHTML|insertAdjacentHTML|srcdoc)\b|\b(?:innerHTML|outerHTML|srcdoc)\s*:|["'`]srcdoc["'`]/gi;

const WEB_MIRROR_LOCAL_PREFIX = "apps/web/upstream/src/";
const WEB_MIRROR_UPSTREAM_PREFIX = "apps/web/src/";

/**
 * Exact upstream relative paths audited for sanitized DOMPurify or sandboxed iframe HTML sinks.
 * Never add wildcards, directories, or first-party files here.
 */
export const REVIEWED_HTML_SINK_FILES = Object.freeze(new Set([
  "apps/web/src/components/chat/MermaidDiagram.tsx",
  "apps/web/src/components/files/DocumentPages.tsx",
  "apps/web/src/components/files/EpubViewer.tsx",
  "apps/web/src/components/files/FontViewer.tsx",
]));

function normalizeRelativePath(filePath) {
  return String(filePath ?? "").replaceAll("\\", "/").replace(/^\.\//, "");
}

/** True only for an exact reviewed upstream mirror path (e.g. `apps/web/src/...`). */
export function isReviewedHtmlSinkMirrorPath(upstreamPath) {
  return REVIEWED_HTML_SINK_FILES.has(normalizeRelativePath(upstreamPath));
}

/** True only for an exact reviewed mirrored file inside `apps/web/upstream/src/`. */
export function isReviewedHtmlSinkLocalPath(shellRelativePath) {
  const normalized = normalizeRelativePath(shellRelativePath);
  if (!normalized.startsWith(WEB_MIRROR_LOCAL_PREFIX)) return false;
  const upstreamPath = WEB_MIRROR_UPSTREAM_PREFIX + normalized.slice(WEB_MIRROR_LOCAL_PREFIX.length);
  return REVIEWED_HTML_SINK_FILES.has(upstreamPath);
}

export function htmlSinks(source) {
  return [...source.matchAll(HTML_SINK)].map((match) => match[0]);
}

export function browserImports(source) {
  return [...source.matchAll(/(?:\bfrom\s*|\bimport\s*(?:\(\s*)?|\brequire\s*\(\s*)(["'`])([^"'`\r\n]+)\1/g)]
    .map((match) => match[2]);
}

export function isDeniedBrowserImport(specifier) {
  return /^(?:@clerk(?:\/|$)|gt-react(?:-native)?(?:\/|$)|gt-i18n(?:\/|$))/i.test(specifier);
}

export function isDeniedBrowserUrl(source) {
  return /(?:\b(?:https?|wss?):\/\/[^\s/"'`]*\b(?:t3\.codes|t3\.tools|clerk\.com|clerk\.accounts\.dev)(?=[:/\s"'`]|$)|\bt3code:\/\/)/i.test(source.replace(/^\s*\/\/[^\n]*/gm, ""));
}
