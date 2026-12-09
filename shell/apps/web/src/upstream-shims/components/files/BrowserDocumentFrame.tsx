export const isPdfPreviewFile = (path: string): boolean => /\.pdf$/i.test(path);

export function BrowserDocumentFrame(_props: Record<string, unknown> & { onContentHeight?: (height: number) => void }) {
  return <p className="p-4">Document preview unavailable.</p>;
}

export function HtmlRenderDocument(_props: Record<string, unknown> & { onContentHeight?: (height: number) => void }) {
  return <p className="p-4">Document preview unavailable.</p>;
}
