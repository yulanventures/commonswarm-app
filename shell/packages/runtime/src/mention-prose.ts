/**
 * Keep offsets intact for the editor and Markdown. Only the parser sees the
 * masked text. The original message, including every literal @, goes on the wire.
 */
const timestamp = /^\s*\[?(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}|\d{2}:\d{2}:\d{2})/;
const logLevel = /^\s*(?:\[(?:trace|debug|info|warn(?:ing)?|error|fatal)\]|(?:trace|debug|info|warn(?:ing)?|error|fatal):)/i;
const logLine = /^\s*(?:(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL)\s|at\s+\S+\s+\([^)]*:\d+:\d+\)|\{\s*"(?:level|timestamp|time|msg)"\s*:)/;

export function mentionProse(text: string): string {
  if (!text.includes("@")) return text;
  let fence = "";
  let ticks = 0;
  return text.split("\n").map((line) => {
    const marker = /^ {0,3}(`{3,}|~{3,})/.exec(line)?.[1];
    if (fence || marker) {
      if (!fence) fence = marker!;
      else if (marker && marker.startsWith(fence) && !line.trim().slice(marker.length).trim()) fence = "";
      ticks = 0;
      return line.replaceAll("@", " ");
    }
    if (timestamp.test(line) || logLevel.test(line) || logLine.test(line) || /^(?: {4}|\t)/.test(line)) {
      return line.replaceAll("@", " ");
    }
    if (!line.trim()) ticks = 0;
    // Backtick runs must match in length. An unfinished span stays literal while typing.
    return line.replace(/`+|@/g, (token: string, at: number) => {
      if (token !== "@") {
        if (!ticks) ticks = token.length;
        else if (ticks === token.length) ticks = 0;
        return token;
      }
      if (ticks || line[at - 1] === "\\") return " ";
      // A federated handle such as @account@example.test is a single literal.
      if (/^@[\w.+-]+@[\w.-]+/.test(line.slice(at))) return " ";
      return token;
    });
  }).join("\n");
}
