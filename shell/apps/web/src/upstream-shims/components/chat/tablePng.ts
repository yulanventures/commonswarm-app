/**
 * Lightweight CommonSwarm stand-in for upstream `components/chat/tablePng.ts`.
 * Avoids pulling image compression and HEIC workers into the web bundle; text formats
 * (Markdown, CSV, HTML, Chat) remain directly available on MarkdownTable.
 */
export async function renderTablePng(_table: HTMLTableElement): Promise<Blob> {
  throw new Error("PNG table export is not enabled in this build. Use Markdown, CSV, or HTML copy.");
}
