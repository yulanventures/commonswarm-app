import assert from "node:assert/strict";
import { resolveObjectURL } from "node:buffer";
import { createRequire } from "node:module";
import { join } from "node:path";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import { build } from "esbuild";
import { upstreamOverlayPlugin } from "../apps/web/vite/upstream-overlay.ts";

const shell = join(import.meta.dirname, "..");
const web = join(shell, "apps/web");
const requireWeb = createRequire(join(web, "package.json"));
const { createElement } = requireWeb("react");
const { renderToStaticMarkup } = requireWeb("react-dom/server");

// Resolve the preview imports from AttachmentFilePreview through the production Vite overlay.
const overlay = upstreamOverlayPlugin(shell, { stockEntry: true });
const resolveId = overlay.resolveId as (source: string, importer: string) => string | null;
const attachment = join(web, "upstream/src/components/files/AttachmentFilePreview.tsx");
const bundle = await build({
  absWorkingDir: web,
  stdin: {
    contents: `
      export { localFileUrl } from "./archiveImageUrl";
      export { BrowserDocumentFrame, isPdfPreviewFile } from "./BrowserDocumentFrame";
    `,
    resolveDir: web,
  },
  bundle: true, write: false, platform: "node", format: "cjs", jsx: "automatic",
  alias: { effect: "stock-effect" },
  plugins: [{
    name: "preview",
    setup(builder) {
      builder.onResolve({ filter: /.*/ }, ({ path, importer }) => {
        if (importer.endsWith("/BrowserDocumentFrame.tsx")) return { path, external: true };
        if (path.startsWith("effect/") || importer.includes("/node_modules/")) return;
        const resolved = resolveId(path, importer === "<stdin>" ? attachment : importer);
        if (resolved) return { path: resolved };
      });
    },
  }],
});

// Render the real native branch with a PDF-capable desktop browser and no app shell.
const mod = { exports: {} };
runInNewContext(bundle.outputFiles[0]!.text, {
  module: mod, URL, Blob, TextEncoder, TextDecoder,
  navigator: { pdfViewerEnabled: true, userAgent: "Chrome", platform: "Linux" },
  require: (id: string) => id.startsWith("react") ? requireWeb(id) : {
    MODEL_PICKER_JUMP_KEYBINDING_COMMANDS: [], THREAD_JUMP_KEYBINDING_COMMANDS: [],
    isElectron: false, useOpenLink: () => undefined,
  },
});
const { localFileUrl, BrowserDocumentFrame, isPdfPreviewFile } = mod.exports as {
  localFileUrl(file: Blob, name: string): Promise<{ url: string; revoke(): void }>;
  BrowserDocumentFrame: unknown;
  isPdfPreviewFile(name: string): boolean;
};

const blankPdf = `%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 72 72] /Resources << >> >> endobj
xref
0 4
0000000000 65535 f\r
0000000009 00000 n\r
0000000058 00000 n\r
0000000115 00000 n\r
trailer
<< /Root 1 0 R /Size 4 >>
startxref
201
%%EOF
`;

for (const [type, bytes] of [["text/html", "<p>untrusted</p>"], ["application/pdf", blankPdf]] as const) {
  test(`native PDF frame gets application/pdf for report.pdf declared ${type}`, async (t) => {
    const file = new File([bytes], "report.pdf", { type });
    const { url, revoke } = await localFileUrl(file, file.name);
    t.after(revoke);
    const markup = renderToStaticMarkup(createElement(BrowserDocumentFrame, {
      src: url, title: file.name, pdf: isPdfPreviewFile(file.name),
    }));
    const src = markup.match(/<iframe[^>]* src="(blob:[^"#]+)/)?.[1];
    assert.equal(src, url, markup);
    assert.doesNotMatch(markup, / sandbox=/);
    const blob = resolveObjectURL(src);
    assert.ok(blob);
    assert.equal(blob.type, "application/pdf");
    assert.equal(await blob.text(), bytes);
    assert.equal(file.type, type);
  });
}

test("a local HTML preview retains its declared type", async (t) => {
  const file = new File(["<p>page</p>"], "report.html", { type: "text/html" });
  const { url, revoke } = await localFileUrl(file, file.name);
  t.after(revoke);
  assert.equal(resolveObjectURL(url)?.type, "text/html");
});
