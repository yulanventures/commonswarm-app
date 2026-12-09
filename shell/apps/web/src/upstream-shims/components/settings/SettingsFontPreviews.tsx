export function PromptFontPreview() {
  return <p className="p-3">The quick brown fox jumps over the lazy dog.</p>;
}

export function CodeFontPreview() {
  return <pre className="p-3 font-mono"><code>{'const message = "Hello, world!";'}</code></pre>;
}

export function TerminalFontPreview(_props: { family: string; size: number }) {
  return <pre className="p-3 font-mono"><code>{"$ ls"}</code></pre>;
}
