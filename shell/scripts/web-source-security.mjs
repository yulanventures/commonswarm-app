// Source policy for first-party and mirrored browser modules. The exception set is empty.
const HTML_SINK = /\bdangerouslySetInnerHTML\b|\bsrcdoc\s*=|(?:\.\s*|\[\s*["'`])(?:innerHTML|outerHTML|insertAdjacentHTML|srcdoc)\b|\b(?:innerHTML|outerHTML|srcdoc)\s*:|["'`]srcdoc["'`]/gi;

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
