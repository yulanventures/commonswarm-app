/**
 * Pure unified-diff parser and lightweight syntax tokenizer for CommonSwarm Mobile.
 *
 * Parses `DiffHunk[]` patches into structured files, hunk headers, dual line-number gutters,
 * and language-aware syntax tokens with zero native/WebView dependencies so native iOS and
 * Android views render crisp syntax-tinted diffs at 60fps.
 */
import type { DiffHunk } from "../../../../packages/session-client/src/index.ts";
import { orderDiffFilesForReview } from "../kit/upstream-mobile.ts";

export type DiffLanguage =
  | "ts"
  | "js"
  | "swift"
  | "kotlin"
  | "json"
  | "markdown"
  | "shell"
  | "python"
  | "css"
  | "sql"
  | "yaml"
  | "plain";

export type DiffSyntaxTokenKind =
  | "plain"
  | "keyword"
  | "string"
  | "comment"
  | "number"
  | "type"
  | "property";

export interface DiffSyntaxToken {
  readonly kind: DiffSyntaxTokenKind;
  readonly text: string;
}

export type ParsedDiffLineKind = "context" | "add" | "del" | "meta";

export interface ParsedDiffLine {
  readonly id: string;
  readonly kind: ParsedDiffLineKind;
  readonly oldLineNumber: number | null;
  readonly newLineNumber: number | null;
  readonly prefix: "+" | "-" | " " | "";
  readonly content: string;
  readonly tokens: readonly DiffSyntaxToken[];
}

export interface ParsedDiffHunk {
  readonly id: string;
  readonly header: string;
  readonly oldStart: number;
  readonly newStart: number;
  readonly lines: readonly ParsedDiffLine[];
}

export interface ParsedDiffFile {
  readonly filePath: string;
  readonly fileName: string;
  readonly directory: string;
  readonly language: DiffLanguage;
  readonly addedLines: number;
  readonly removedLines: number;
  readonly isBinary: boolean;
  readonly truncated: boolean;
  readonly hunks: readonly ParsedDiffHunk[];
}

export interface ParsedDiffDocument {
  readonly fileCount: number;
  readonly totalAdded: number;
  readonly totalRemoved: number;
  readonly files: readonly ParsedDiffFile[];
}

const MAX_TOKENIZE_LINE_LENGTH = 400;
const DEFAULT_MAX_LINES_PER_FILE = 400;

const KEYWORDS_BY_LANG: Readonly<Record<DiffLanguage, ReadonlySet<string>>> = Object.freeze({
  ts: new Set([
    "import", "export", "from", "const", "let", "var", "function", "return", "if", "else",
    "for", "while", "switch", "case", "break", "continue", "default", "try", "catch", "finally",
    "throw", "new", "async", "await", "type", "interface", "enum", "class", "extends",
    "implements", "readonly", "public", "private", "protected", "as", "in", "of", "typeof",
    "keyof", "void", "null", "undefined", "true", "false", "satisfies",
  ]),
  js: new Set([
    "import", "export", "from", "const", "let", "var", "function", "return", "if", "else",
    "for", "while", "switch", "case", "break", "continue", "default", "try", "catch", "finally",
    "throw", "new", "async", "await", "class", "extends", "in", "of", "typeof", "void",
    "null", "undefined", "true", "false",
  ]),
  swift: new Set([
    "import", "let", "var", "func", "return", "if", "else", "guard", "for", "while", "switch",
    "case", "break", "continue", "default", "do", "try", "catch", "throw", "throws", "async",
    "await", "struct", "class", "enum", "protocol", "extension", "public", "private", "internal",
    "fileprivate", "static", "self", "nil", "true", "false", "init", "in",
  ]),
  kotlin: new Set([
    "import", "package", "val", "var", "fun", "return", "if", "else", "when", "for", "while",
    "break", "continue", "try", "catch", "finally", "throw", "class", "interface", "object",
    "data", "sealed", "suspend", "private", "public", "internal", "override", "null", "true",
    "false", "this", "in", "is",
  ]),
  python: new Set([
    "import", "from", "as", "def", "return", "if", "elif", "else", "for", "while", "break",
    "continue", "try", "except", "finally", "raise", "with", "async", "await", "class", "pass",
    "lambda", "yield", "in", "not", "and", "or", "is", "None", "True", "False",
  ]),
  shell: new Set([
    "if", "then", "else", "elif", "fi", "for", "in", "do", "done", "while", "case", "esac",
    "function", "export", "local", "return", "exit", "set", "echo", "cd", "true", "false",
  ]),
  sql: new Set([
    "SELECT", "FROM", "WHERE", "INSERT", "INTO", "VALUES", "UPDATE", "SET", "DELETE", "CREATE",
    "TABLE", "ALTER", "DROP", "INDEX", "JOIN", "LEFT", "RIGHT", "INNER", "ON", "AND", "OR",
    "NOT", "NULL", "PRIMARY", "KEY", "REFERENCES", "BEGIN", "COMMIT", "POLICY", "SECURITY",
    "select", "from", "where", "insert", "into", "values", "update", "set", "delete", "create",
    "table", "alter", "drop", "index", "join", "left", "right", "inner", "on", "and", "or",
    "not", "null", "primary", "key", "references", "begin", "commit",
  ]),
  json: new Set(["true", "false", "null"]),
  yaml: new Set(["true", "false", "null", "yes", "no"]),
  css: new Set(["important", "from", "to", "media", "keyframes", "import", "root", "var"]),
  markdown: new Set<string>(),
  plain: new Set<string>(),
});

export function detectDiffLanguage(filePath: string): DiffLanguage {
  const clean = filePath.trim().toLowerCase();
  const dot = clean.lastIndexOf(".");
  const ext = dot >= 0 ? clean.slice(dot + 1) : "";
  switch (ext) {
    case "ts":
    case "tsx":
    case "mts":
    case "cts":
      return "ts";
    case "js":
    case "jsx":
    case "mjs":
    case "cjs":
      return "js";
    case "swift":
      return "swift";
    case "kt":
    case "kts":
      return "kotlin";
    case "json":
    case "jsonc":
      return "json";
    case "md":
    case "mdx":
      return "markdown";
    case "sh":
    case "bash":
    case "zsh":
      return "shell";
    case "py":
      return "python";
    case "css":
    case "scss":
      return "css";
    case "sql":
      return "sql";
    case "yml":
    case "yaml":
      return "yaml";
    default:
      return "plain";
  }
}

export function splitDiffFilePath(filePath: string): {
  readonly fileName: string;
  readonly directory: string;
} {
  const normalized = filePath.replace(/\\/g, "/").replace(/^\/+/, "");
  const slash = normalized.lastIndexOf("/");
  if (slash < 0) {
    return { fileName: normalized || filePath, directory: "" };
  }
  return {
    fileName: normalized.slice(slash + 1),
    directory: normalized.slice(0, slash),
  };
}

function pushToken(out: DiffSyntaxToken[], kind: DiffSyntaxTokenKind, text: string): void {
  if (!text) return;
  const prev = out[out.length - 1];
  if (prev && prev.kind === kind) {
    out[out.length - 1] = { kind, text: prev.text + text };
  } else {
    out.push({ kind, text });
  }
}

export function tokenizeDiffCodeLine(
  content: string,
  language: DiffLanguage,
): readonly DiffSyntaxToken[] {
  if (!content) return Object.freeze([]);
  if (language === "plain" || content.length > MAX_TOKENIZE_LINE_LENGTH) {
    return Object.freeze([{ kind: "plain", text: content }]);
  }

  const keywords = KEYWORDS_BY_LANG[language];
  const out: DiffSyntaxToken[] = [];
  const len = content.length;
  let i = 0;

  while (i < len) {
    const ch = content[i]!;
    const next = i + 1 < len ? content[i + 1] : "";

    // Line comments: //, #, --
    if (
      (ch === "/" && next === "/" && (language === "ts" || language === "js" || language === "swift" || language === "kotlin" || language === "css")) ||
      (ch === "#" && (language === "python" || language === "shell" || language === "yaml")) ||
      (ch === "-" && next === "-" && language === "sql")
    ) {
      pushToken(out, "comment", content.slice(i));
      break;
    }

    // Block comment inline snippet: /* ... */
    if (ch === "/" && next === "*") {
      const end = content.indexOf("*/", i + 2);
      const sliceEnd = end >= 0 ? end + 2 : len;
      pushToken(out, "comment", content.slice(i, sliceEnd));
      i = sliceEnd;
      continue;
    }

    // Strings: "...", '...', `...`
    if (ch === "\"" || ch === "'" || (ch === "`" && (language === "ts" || language === "js" || language === "markdown"))) {
      let j = i + 1;
      while (j < len) {
        if (content[j] === "\\" && j + 1 < len) {
          j += 2;
          continue;
        }
        if (content[j] === ch) {
          j += 1;
          break;
        }
        j += 1;
      }
      const tokenText = content.slice(i, j);
      // JSON property keys: "key":
      if (language === "json" && ch === "\"") {
        let k = j;
        while (k < len && content[k] === " ") k += 1;
        if (content[k] === ":") {
          pushToken(out, "property", tokenText);
          i = j;
          continue;
        }
      }
      pushToken(out, "string", tokenText);
      i = j;
      continue;
    }

    // Numbers
    if (ch >= "0" && ch <= "9") {
      let j = i + 1;
      while (j < len && /[0-9a-fA-FxXoObB_.]/.test(content[j]!)) {
        j += 1;
      }
      pushToken(out, "number", content.slice(i, j));
      i = j;
      continue;
    }

    // Identifiers / keywords / PascalCase types
    if (/[A-Za-z_$]/.test(ch)) {
      let j = i + 1;
      while (j < len && /[A-Za-z0-9_$-]/.test(content[j]!)) {
        // Only include '-' in CSS/YAML identifiers
        if (content[j] === "-" && language !== "css" && language !== "yaml") break;
        j += 1;
      }
      const word = content.slice(i, j);
      if (keywords.has(word)) {
        pushToken(out, "keyword", word);
      } else if (
        (language === "ts" || language === "swift" || language === "kotlin") &&
        /^[A-Z][A-Za-z0-9_]*$/.test(word)
      ) {
        pushToken(out, "type", word);
      } else if (language === "yaml" && content[j] === ":") {
        pushToken(out, "property", word);
      } else {
        pushToken(out, "plain", word);
      }
      i = j;
      continue;
    }

    pushToken(out, "plain", ch);
    i += 1;
  }

  return Object.freeze(out);
}

const HUNK_HEADER_RE = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@(.*)$/;

export function parseUnifiedDiffHunks(
  diffHunks: readonly DiffHunk[],
  maxLinesPerFileOrOptions:
    | number
    | {
        readonly maxLinesPerFile?: number;
        readonly orderForReview?: boolean;
      } = DEFAULT_MAX_LINES_PER_FILE,
): ParsedDiffDocument {
  const maxLinesPerFile =
    typeof maxLinesPerFileOrOptions === "number"
      ? maxLinesPerFileOrOptions
      : (maxLinesPerFileOrOptions.maxLinesPerFile ?? DEFAULT_MAX_LINES_PER_FILE);
  const orderForReview =
    typeof maxLinesPerFileOrOptions === "object" && maxLinesPerFileOrOptions.orderForReview === true;
  let totalAdded = 0;
  let totalRemoved = 0;
  const files: ParsedDiffFile[] = [];

  for (let fileIdx = 0; fileIdx < diffHunks.length; fileIdx += 1) {
    const hunkEntry = diffHunks[fileIdx]!;
    const filePath = hunkEntry.filePath;
    const { fileName, directory } = splitDiffFilePath(filePath);
    const language = detectDiffLanguage(filePath);
    const rawLines = hunkEntry.patch ? hunkEntry.patch.replace(/\r\n/g, "\n").split("\n") : [];

    let isBinary = false;
    let addedLines = 0;
    let removedLines = 0;
    let renderedLineCount = 0;
    let truncated = false;

    const hunks: ParsedDiffHunk[] = [];
    let currentHunkHeader: string | null = null;
    let currentOldStart = 1;
    let currentNewStart = 1;
    let oldLine = 1;
    let newLine = 1;
    let currentLines: ParsedDiffLine[] = [];

    const flushHunk = () => {
      if (currentHunkHeader !== null || currentLines.length > 0) {
        hunks.push(
          Object.freeze({
            id: `${fileIdx}:hunk:${hunks.length}`,
            header: currentHunkHeader ?? `@@ -${currentOldStart} +${currentNewStart} @@`,
            oldStart: currentOldStart,
            newStart: currentNewStart,
            lines: Object.freeze(currentLines),
          }),
        );
      }
      currentLines = [];
    };

    for (let i = 0; i < rawLines.length; i += 1) {
      const line = rawLines[i]!;
      // Skip trailing empty newline at the end of a patch
      if (i === rawLines.length - 1 && line === "") {
        continue;
      }
      if (/^Binary files .* differ$/i.test(line) || line === "GIT binary patch") {
        isBinary = true;
      }

      const isFileHeader =
        line.startsWith("diff --git ") ||
        line.startsWith("index ") ||
        line.startsWith("--- ") ||
        line.startsWith("+++ ") ||
        line.startsWith("new file mode ") ||
        line.startsWith("deleted file mode ") ||
        line.startsWith("old mode ") ||
        line.startsWith("new mode ") ||
        line.startsWith("rename from ") ||
        line.startsWith("rename to ");

      if (isFileHeader) {
        continue;
      }

      const hunkMatch = HUNK_HEADER_RE.exec(line);
      if (hunkMatch) {
        if (currentLines.length > 0 || currentHunkHeader !== null) {
          flushHunk();
        }
        currentOldStart = Number.parseInt(hunkMatch[1]!, 10) || 1;
        currentNewStart = Number.parseInt(hunkMatch[2]!, 10) || 1;
        oldLine = currentOldStart;
        newLine = currentNewStart;
        currentHunkHeader = line;
        continue;
      }

      const isAdd = line.startsWith("+") && !line.startsWith("+++");
      const isDel = line.startsWith("-") && !line.startsWith("---");
      if (isAdd) addedLines += 1;
      else if (isDel) removedLines += 1;

      if (renderedLineCount >= maxLinesPerFile) {
        truncated = true;
        continue;
      }

      renderedLineCount += 1;

      if (isAdd) {
        const content = line.slice(1);
        currentLines.push(
          Object.freeze({
            id: `${fileIdx}:${i}`,
            kind: "add",
            oldLineNumber: null,
            newLineNumber: newLine,
            prefix: "+",
            content,
            tokens: tokenizeDiffCodeLine(content, language),
          }),
        );
        newLine += 1;
      } else if (isDel) {
        const content = line.slice(1);
        currentLines.push(
          Object.freeze({
            id: `${fileIdx}:${i}`,
            kind: "del",
            oldLineNumber: oldLine,
            newLineNumber: null,
            prefix: "-",
            content,
            tokens: tokenizeDiffCodeLine(content, language),
          }),
        );
        oldLine += 1;
      } else if (line.startsWith("\\ No newline")) {
        currentLines.push(
          Object.freeze({
            id: `${fileIdx}:${i}`,
            kind: "meta",
            oldLineNumber: null,
            newLineNumber: null,
            prefix: "",
            content: line,
            tokens: Object.freeze<DiffSyntaxToken[]>([{ kind: "comment", text: line }]),
          }),
        );
      } else {
        const hasLeadingSpace = line.startsWith(" ");
        const content = hasLeadingSpace ? line.slice(1) : line;
        currentLines.push(
          Object.freeze({
            id: `${fileIdx}:${i}`,
            kind: "context",
            oldLineNumber: oldLine,
            newLineNumber: newLine,
            prefix: " ",
            content,
            tokens: tokenizeDiffCodeLine(content, language),
          }),
        );
        oldLine += 1;
        newLine += 1;
      }
    }

    flushHunk();

    totalAdded += addedLines;
    totalRemoved += removedLines;

    files.push(
      Object.freeze({
        filePath,
        fileName,
        directory,
        language,
        addedLines,
        removedLines,
        isBinary,
        truncated,
        hunks: Object.freeze(hunks),
      }),
    );
  }

  const orderedFiles =
    orderForReview && files.length > 1
      ? orderDiffFilesForReview(
          files.map((file) => ({
            file,
            additionLines: file.hunks.flatMap((h) =>
              h.lines.filter((l) => l.kind === "add").map((l) => l.content),
            ),
            deletionLines: file.hunks.flatMap((h) =>
              h.lines.filter((l) => l.kind === "del").map((l) => l.content),
            ),
          })),
          (item) => item.file.filePath,
        ).map((item) => item.file)
      : files;

  return Object.freeze({
    fileCount: orderedFiles.length,
    totalAdded,
    totalRemoved,
    files: Object.freeze(orderedFiles),
  });
}
