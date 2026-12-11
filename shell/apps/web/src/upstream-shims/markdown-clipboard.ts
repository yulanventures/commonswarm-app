/**
 * XSS-safe CommonSwarm stand-in for upstream `markdown-clipboard.ts`.
 * Serializes rendered DOM tables strictly from `textContent` without ever reading or assigning
 * `innerHTML` or parsing untrusted HTML.
 */

export const MARKDOWN_CHROME_SELECTOR = ".select-none, .sr-only";

/**
 * Shared literal-cell policy for spreadsheet-consumable table formats (CSV, HTML, and Chat rich
 * copy). Collapses line breaks and prefixes any cell starting with a spreadsheet formula trigger
 * (`=`, `+`, `-`, `@`, tab, or CR) with a literal apostrophe before format-specific escaping so
 * spreadsheets treat untrusted table content as plain text.
 */
export function neutralizeSpreadsheetCell(text: string): string {
  const normalized = text.replace(/\r?\n/g, " ").trim();
  return /^[=+\-@\t\r]/.test(normalized) ? `'${normalized}` : normalized;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function escapeHtmlTableCell(text: string): string {
  return escapeHtml(neutralizeSpreadsheetCell(text));
}

function escapeMarkdownCell(text: string): string {
  return text.replace(/\r?\n/g, " ").replace(/\|/g, "\\|").trim();
}

function escapeCsvCell(text: string): string {
  const safe = neutralizeSpreadsheetCell(text);
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

interface TableMatrix {
  readonly header: readonly string[];
  readonly rows: readonly (readonly string[])[];
}

function extractTableMatrix(table: Element): TableMatrix {
  const trNodes = Array.from(table.querySelectorAll("tr"));
  const allRows = trNodes
    .map((tr) =>
      Array.from(tr.children)
        .filter((cell) => cell.tagName === "TH" || cell.tagName === "TD")
        .map((cell) => (cell.textContent ?? "").trim()),
    )
    .filter((cells) => cells.length > 0);
  if (allRows.length === 0) {
    return { header: [], rows: [] };
  }
  const hasThead = Boolean(table.querySelector("thead tr th, thead tr td"));
  const firstRowAllTh = trNodes[0]
    ? Array.from(trNodes[0].children).every((cell) => cell.tagName === "TH")
    : false;
  if (hasThead || firstRowAllTh) {
    return { header: allRows[0] ?? [], rows: allRows.slice(1) };
  }
  return { header: [], rows: allRows };
}

export function serializeTableElementToMarkdown(table: Element): string {
  const { header, rows } = extractTableMatrix(table);
  const colCount = Math.max(header.length, ...rows.map((row) => row.length), 0);
  if (colCount === 0) return "";
  const pad = (cells: readonly string[]) =>
    Array.from({ length: colCount }, (_, index) => escapeMarkdownCell(cells[index] ?? ""));
  const headRow = header.length > 0 ? pad(header) : Array.from({ length: colCount }, () => "");
  const sepRow = Array.from({ length: colCount }, () => "---");
  const lines = [
    `| ${headRow.join(" | ")} |`,
    `| ${sepRow.join(" | ")} |`,
    ...rows.map((row) => `| ${pad(row).join(" | ")} |`),
  ];
  return lines.join("\n");
}

export function serializeTableElementToCsv(table: Element): string {
  const { header, rows } = extractTableMatrix(table);
  const all = header.length > 0 ? [header, ...rows] : rows;
  return all.map((row) => row.map(escapeCsvCell).join(",")).join("\n");
}

export function serializeTableElementToHtml(table: Element): string {
  const { header, rows } = extractTableMatrix(table);
  const parts: string[] = ["<table>"];
  if (header.length > 0) {
    parts.push("<thead><tr>");
    for (const cell of header) {
      parts.push(`<th>${escapeHtmlTableCell(cell)}</th>`);
    }
    parts.push("</tr></thead>");
  }
  if (rows.length > 0) {
    parts.push("<tbody>");
    for (const row of rows) {
      parts.push("<tr>");
      for (const cell of row) {
        parts.push(`<td>${escapeHtmlTableCell(cell)}</td>`);
      }
      parts.push("</tr>");
    }
    parts.push("</tbody>");
  }
  parts.push("</table>");
  return parts.join("");
}

export function serializeTableElementForChat(table: Element): {
  readonly text: string;
  readonly html: string;
} {
  return {
    text: serializeTableElementToMarkdown(table),
    html: serializeTableElementToHtml(table),
  };
}

export function restorePastedMarkdownLinks(plain: string, _richText: string): string {
  return plain;
}

export function serializeRenderedMarkdownFragment(container: Node): string {
  return container.textContent ?? "";
}

export function serializeCodeBlockToMarkdown(source: string, language: string | null): string {
  const length = Math.max(2, ...Array.from(source.matchAll(/`+/g), (match) => match[0].length));
  const fence = "`".repeat(length + 1);
  const tag = language && /^[\w+#.-]+$/.test(language) ? language : "";
  return `${fence}${tag}\n${source}\n${fence}`;
}

export function mathWrapperOf(_element: Element | null): Element | null {
  return null;
}

export interface MarkdownClipboardPayload { readonly text: string; readonly html: string }

export function chatMarkdownClipboardPayload(selection: Selection): MarkdownClipboardPayload | null {
  const text = selection.toString();
  return text ? { text, html: "" } : null;
}
