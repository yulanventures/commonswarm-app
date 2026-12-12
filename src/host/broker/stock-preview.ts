import { randomUUID } from "node:crypto";
import { stockRecord } from "./stock-scope.js";
import { requestStockEngine } from "./stock-engine-transport.js";
import type { StockEngineLease } from "./stock-engine-lease.js";

export const STOCK_PREVIEW_ORIGIN = "app://commonswarm";
export const STOCK_PREVIEW_PREFIX = "/api/preview-stream/scoped/";
const ENGINE_PREVIEW_PATH = "/api/preview-stream";
export const STOCK_PREVIEW_MAX_UPLOAD_BYTES = 25 * 1024 * 1024;
export const STOCK_PREVIEW_MAX_HANDLES = 64;
const MAX_POPUPS_PER_TAB = 8;
const MAX_URL = 4_096;
const KEY = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;

// Inspect the raw path before any URL parser can normalize dots or separators.
export function stockPreviewHttpRequest(url: string, method: string) {
  if (url.length > MAX_URL || /[\x00-\x20\x7f#\\]/.test(url)) return null;
  const prefix = STOCK_PREVIEW_ORIGIN + STOCK_PREVIEW_PREFIX;
  if (!url.startsWith(prefix)) return null;
  const [path, search] = url.slice(prefix.length).split(/\?(.*)/s);
  const parts = path!.split("/");
  const [key, route, handle] = parts;
  if (!key || !KEY.test(key)) return null;
  const query = new URLSearchParams(search);
  query.delete("wsTicket");
  query.delete("token");
  if (method === "GET" && route === "download" && parts.length === 3 && handle && KEY.test(handle) && !query.size) {
    return { key, route, handle } as const;
  }
  const chooser = query.get("chooser");
  if (method === "POST" && route === "upload" && parts.length === 2 && chooser && KEY.test(chooser) && query.size === 3 &&
      query.has("threadId") && query.has("tabId")) {
    return { key, route, handle: chooser, threadId: query.get("threadId"), tabId: query.get("tabId") } as const;
  }
  return null;
}

/** The engine download path for a handle main resolved to the engine's own id. */
export function stockPreviewEngineDownloadPath(threadId: string, tabId: string, engineId: string): string {
  return `${ENGINE_PREVIEW_PATH}/download?${new URLSearchParams({ threadId, tabId, id: engineId }).toString()}`;
}

/** The engine upload path for a chooser handle main resolved to the engine's own id. */
export function stockPreviewEngineUploadPath(threadId: string, tabId: string, engineChooser: string): string {
  return `${ENGINE_PREVIEW_PATH}/upload?${new URLSearchParams({ threadId, tabId, chooser: engineChooser }).toString()}`;
}

/** A file name reduced to its last path part, with no control characters or quotes. */
export function stockPreviewFileName(raw: unknown): string {
  const text = typeof raw === "string" ? raw : "";
  const base = text.split(/[/\\]/).pop() ?? "";
  const clean = base.replace(/[\x00-\x1f\x7f":\u202a-\u202e\u2066-\u2069]/g, "").trim().slice(0, 255).replace(/[\ud800-\udbff]$/, "");
  return clean === "" || clean === "." || clean === ".." ? "download" : clean;
}

/**
 * A download's response headers: always an attachment of `application/octet-stream`, nosniff and a
 * sandbox CSP, whatever the engine sent. Only the length, range and accept-ranges headers pass.
 */
export function stockPreviewDownloadHeaders(engine: Headers, fileName: string): Headers {
  const name = stockPreviewFileName(fileName);
  const headers = new Headers({
    "content-type": "application/octet-stream",
    "content-disposition": `attachment; filename="${name.replace(/[^\x20-\x7e]/g, "_")}"; filename*=UTF-8''${encodeURIComponent(name)}`,
    "x-content-type-options": "nosniff",
    "content-security-policy": "sandbox",
    "cache-control": "no-store",
  });
  const length = engine.get("content-length");
  if (length && /^\d{1,15}$/.test(length)) headers.set("content-length", length);
  const range = engine.get("content-range");
  if (range && /^bytes (?:\d{1,15}-\d{1,15}|\*)\/(?:\d{1,15}|\*)$/.test(range)) headers.set("content-range", range);
  const ranges = engine.get("accept-ranges");
  if (ranges === "bytes" || ranges === "none") headers.set("accept-ranges", ranges);
  return headers;
}

/**
 * Rebuilds an upload body: a multipart form of `file` parts only, each renamed to its basename,
 * after the whole body was read under the 25 MiB cap. An empty form passes: it cancels the picker.
 */
export async function stockPreviewUploadForm(request: Request, signal = request.signal): Promise<FormData | null> {
  const type = request.headers.get("content-type") ?? "";
  if (!/^multipart\/form-data;\s*boundary=/i.test(type)) return null;
  const declared = request.headers.get("content-length");
  if (declared !== null && (!/^\d{1,15}$/.test(declared) || Number(declared) > STOCK_PREVIEW_MAX_UPLOAD_BYTES)) return null;
  if (!request.body || signal.aborted) return null;
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", cancel, { once: true });
  try {
    for (;;) {
      const next = await reader.read();
      if (signal.aborted) return null;
      if (next.done) break;
      total += next.value.byteLength;
      if (total > STOCK_PREVIEW_MAX_UPLOAD_BYTES) {
        cancel();
        return null;
      }
      chunks.push(next.value);
    }
  } finally {
    signal.removeEventListener("abort", cancel);
    reader.releaseLock();
  }
  let parsed: FormData;
  try {
    parsed = await new Response(Buffer.concat(chunks), { headers: { "content-type": type } }).formData();
  } catch {
    return null;
  }
  const form = new FormData();
  for (const [name, entry] of parsed) {
    if (name !== "file" || typeof entry === "string") return null;
    form.append("file", new Blob([entry], { type: "application/octet-stream" }), stockPreviewFileName(entry.name));
  }
  return form;
}

export interface PreviewSource {
  readonly threadId: string;
  readonly tabId: string;
  readonly stop: AbortController;
}

interface Grant {
  source: PreviewSource;
  kind: "download" | "chooser" | "popup";
  engineId: string;
  fileName: string;
}

export class PreviewHandles {
  private readonly grants = new Map<string, Grant>();

  mint(source: PreviewSource, kind: Grant["kind"], engineId: string, fileName = "") {
    if (source.stop.signal.aborted) return null;
    let used = 0;
    for (const [handle, grant] of this.grants) {
      if (grant.source === source && grant.kind === kind && grant.engineId === engineId) return handle;
      if (kind === "popup") {
        if (grant.kind === "popup" && grant.source.threadId === source.threadId && grant.source.tabId === source.tabId) used++;
      } else if (grant.kind !== "popup") used++;
    }
    if (used >= (kind === "popup" ? MAX_POPUPS_PER_TAB : STOCK_PREVIEW_MAX_HANDLES)) return null;
    const handle = randomUUID();
    this.grants.set(handle, { source, kind, engineId, fileName });
    return handle;
  }

  withdraw(source: PreviewSource, kind: Grant["kind"], engineId?: string) {
    for (const [handle, grant] of this.grants) {
      if (grant.source === source && grant.kind === kind && (!engineId || grant.engineId === engineId)) {
        this.grants.delete(handle);
        if (engineId) return handle;
      }
    }
    return null;
  }

  close(source: PreviewSource) {
    for (const [handle, grant] of this.grants) if (grant.source === source) this.grants.delete(handle);
  }

  takePopup(source: PreviewSource, handle: string) {
    const grant = this.grants.get(handle);
    if (grant?.kind !== "popup" || grant.source !== source || source.stop.signal.aborted) return null;
    this.grants.delete(handle);
    return grant.engineId;
  }

  resolve(key: string, url: string, method: string) {
    const request = stockPreviewHttpRequest(url, method);
    if (!request || request.key !== key) return null;
    const grant = this.grants.get(request.handle);
    if (!grant || grant.source.stop.signal.aborted) return null;
    if (request.route === "download") return grant.kind === "download" ? grant : null;
    return grant.kind === "chooser" && request.threadId === grant.source.threadId &&
      request.tabId === grant.source.tabId ? grant : null;
  }
}

export type PreviewFence = (signal: AbortSignal) => Promise<() => void>;

// Each transport opens its own readiness-proved connection. The synchronous fence runs
// after that connection opens, immediately before writing to it. The ticket endpoint
// supplies the lifetime and audience. Never reuse a media ticket on another request.
export async function previewTicket(
  lease: StockEngineLease, signal: AbortSignal, authorize: PreviewFence, register: (ticket: string) => void,
) {
  const check = await authorize(signal);
  const response = await requestStockEngine(lease, "/api/auth/websocket-ticket/media", "POST", signal,
    async () => {}, undefined, undefined, check);
  try {
    if (response.status !== 200 || !response.body) throw new Error();
    const chunks: Uint8Array[] = [];
    let length = 0;
    const reader = response.body.getReader();
    try {
      for (;;) {
        const next = await reader.read();
        if (next.done) break;
        if ((length += next.value.byteLength) > 4096) throw new Error();
        chunks.push(next.value);
      }
    } finally {
      reader.releaseLock();
    }
    const value = stockRecord(JSON.parse(Buffer.concat(chunks).toString("utf8")))?.ticket;
    if (typeof value !== "string" || !/^[A-Za-z0-9_.~-]{1,2048}$/.test(value)) throw new Error();
    signal.throwIfAborted();
    register(value);
    (await authorize(signal))();
    return value;
  } finally {
    await response.body?.cancel().catch(() => {});
  }
}

export async function previewTransfer(
  request: Request, grant: Grant, lease: StockEngineLease, signal: AbortSignal, authorize: PreviewFence,
  register: (ticket: string) => void,
) {
  const { threadId, tabId } = grant.source;
  let upload: { bytes: Uint8Array; mimeType: string } | undefined;
  if (grant.kind === "chooser") {
    const form = await stockPreviewUploadForm(request, signal);
    if (!form) throw new Error();
    const rebuilt = new Response(form);
    const bytes = new Uint8Array(await rebuilt.arrayBuffer());
    if (bytes.byteLength > STOCK_PREVIEW_MAX_UPLOAD_BYTES) throw new Error();
    upload = { bytes, mimeType: rebuilt.headers.get("content-type")! };
  }
  const path = upload ? stockPreviewEngineUploadPath(threadId, tabId, grant.engineId)
    : stockPreviewEngineDownloadPath(threadId, tabId, grant.engineId);
  const range = request.headers.get("range");
  if (range && (upload || !/^bytes=(?:\d{1,15}-\d{0,15}|-\d{1,15})$/.test(range))) throw new Error();
  const ticket = await previewTicket(lease, signal, authorize, register);
  const check = await authorize(signal);
  const response = await requestStockEngine(lease, path + "&wsTicket=" + encodeURIComponent(ticket),
    request.method, signal, async () => {}, range ?? undefined, upload, check);
  try {
    (await authorize(signal))();
    if (!response.ok) throw new Error();
    if (upload) {
      await response.body?.cancel();
      return new Response("{}", { headers: {
        "content-type": "application/json", "x-content-type-options": "nosniff", "cache-control": "no-store",
      } });
    }
    if (!response.body || (response.status !== 200 && response.status !== 206)) throw new Error();
    return new Response(response.body, {
      status: response.status, headers: stockPreviewDownloadHeaders(response.headers, grant.fileName),
    });
  } catch {
    await response.body?.cancel().catch(() => {});
    throw new Error("Preview unavailable.");
  }
}
