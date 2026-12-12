// Shared by the isolated preload and main. Neither accepts a renderer-built engine path.
import { STOCK_THREAD_ID } from "./stock-commands.js";

const ENGINE_PREVIEW_PATH = "/api/preview-stream";
export const STOCK_PREVIEW_MAX_STREAMS = 4;
export const STOCK_PREVIEW_MAX_FRAME_BYTES = 2 * 1024 * 1024;
/** The engine socket's own limit sits above the frame cap, so an oversize frame is dropped, not fatal. */
export const STOCK_PREVIEW_SOCKET_MAX_PAYLOAD = 4 * 1024 * 1024;
export const STOCK_PREVIEW_MAX_INPUT_BYTES = 16 * 1024;
export const STOCK_PREVIEW_MAX_EVENT_BYTES = 64 * 1024;
/** Frames sent to the renderer and not yet acknowledged, per stream and per registration. */
export const STOCK_PREVIEW_STREAM_QUEUE_BYTES = 4 * 1024 * 1024;
export const STOCK_PREVIEW_REGISTRATION_QUEUE_BYTES = 8 * 1024 * 1024;
const MAX_SIZE = 4_096;
const MAX_URL = 4_096;
const KEY = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
export const STOCK_PREVIEW_TAB_ID = /^[A-Za-z0-9_-]{1,64}$/;
/** Query keys that carry an engine credential: dropped wherever they arrive from the renderer. */
const CREDENTIAL_QUERY = new Set(["wsTicket", "token"]);

function scopedUrl(url: unknown) {
  if (typeof url !== "string" || url.length > MAX_URL || /[\x00-\x20\x7f#\\]/.test(url)) return null;
  const [path, search] = url.split(/\?(.*)/s);
  const key = /^app:\/\/commonswarm\/api\/device-hub\/scoped\/([^/]+)\/ws$/.exec(path!)?.[1];
  if (!key || !KEY.test(key)) return null;
  const query = new URLSearchParams();
  for (const [name, value] of new URLSearchParams(search)) {
    if (CREDENTIAL_QUERY.has(name)) continue;
    if (query.has(name)) return null;
    query.set(name, value);
  }
  return { key, query };
}

function onlyQueryKeys(query: URLSearchParams, required: readonly string[], optional: readonly string[] = []): boolean {
  for (const name of query.keys()) {
    if (!required.includes(name) && !optional.includes(name)) return false;
  }
  return required.every((name) => query.has(name));
}

export interface StockPreviewStreamTarget {
  readonly key: string;
  readonly threadId: string;
  readonly tabId: string;
  readonly maxWidth: number;
  readonly maxHeight: number;
  readonly interactive: boolean;
  readonly paused: boolean;
}

const size = (raw: string | null): number | null =>
  raw !== null && /^[1-9]\d{0,3}$/.test(raw) && Number(raw) <= MAX_SIZE ? Number(raw) : null;

/** Validates the stream URL upstream's preview client opens: `${wsBase}/ws?threadId&tabId&maxWidth&maxHeight`. */
export function stockPreviewStreamTarget(url: unknown): StockPreviewStreamTarget | null {
  const parsed = scopedUrl(url);
  if (!parsed) return null;
  const { query } = parsed;
  if (!onlyQueryKeys(query, ["threadId", "tabId", "maxWidth", "maxHeight"], ["interactive", "paused"])) return null;
  const threadId = query.get("threadId")!;
  const tabId = query.get("tabId")!;
  const maxWidth = size(query.get("maxWidth"));
  const maxHeight = size(query.get("maxHeight"));
  const interactive = query.get("interactive");
  const paused = query.get("paused");
  if (!STOCK_THREAD_ID.test(threadId) || !STOCK_PREVIEW_TAB_ID.test(tabId) || maxWidth === null || maxHeight === null ||
      (interactive !== null && interactive !== "false") || (paused !== null && paused !== "true")) return null;
  return { key: parsed.key, threadId, tabId, maxWidth, maxHeight, interactive: interactive === null, paused: paused === "true" };
}

/** The engine stream path, rebuilt from validated parts; the ticket is main's own, appended last. */
export function stockPreviewEngineStreamPath(target: StockPreviewStreamTarget, ticket: string): string {
  const query = new URLSearchParams({
    threadId: target.threadId,
    tabId: target.tabId,
    maxWidth: String(target.maxWidth),
    maxHeight: String(target.maxHeight),
  });
  if (!target.interactive) query.set("interactive", "false");
  if (target.paused) query.set("paused", "true");
  query.set("wsTicket", ticket);
  return `${ENGINE_PREVIEW_PATH}/ws?${query.toString()}`;
}

const finite = (value: unknown, limit = 1_000_000): value is number =>
  typeof value === "number" && Number.isFinite(value) && Math.abs(value) <= limit;
const int = (value: unknown, min: number, max: number): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= min && value <= max;
const text = (value: unknown, max: number): value is string => typeof value === "string" && value.length <= max;
const MODIFIERS = 15;

/**
 * Renderer to engine input (C7): pointer (the `mouse` wire type), key, wheel, text, resize, pause,
 * resume and ack. Each is rebuilt from its own fields; every other type is dropped.
 */
export const STOCK_PREVIEW_INPUT_TYPES = ["mouse", "key", "wheel", "text", "resize", "pause", "resume", "ack"] as const;

export function stockPreviewInput(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length > STOCK_PREVIEW_MAX_INPUT_BYTES ||
      new TextEncoder().encode(raw).byteLength > STOCK_PREVIEW_MAX_INPUT_BYTES) return null;
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const input = value as Record<string, unknown>;
  if (!STOCK_PREVIEW_INPUT_TYPES.some((type) => type === input.type)) return null;
  switch (input.type) {
    case "mouse":
      return (input.action === "move" || input.action === "down" || input.action === "up") &&
        finite(input.x) && finite(input.y) &&
        (input.button === "none" || input.button === "left" || input.button === "middle" || input.button === "right") &&
        int(input.buttons, 0, 7) && int(input.clickCount, 0, 3) && int(input.modifiers, 0, MODIFIERS)
        ? JSON.stringify({
          type: "mouse", action: input.action, x: input.x, y: input.y, button: input.button,
          buttons: input.buttons, clickCount: input.clickCount, modifiers: input.modifiers,
        })
        : null;
    case "wheel":
      return finite(input.x) && finite(input.y) && finite(input.deltaX) && finite(input.deltaY) &&
        int(input.modifiers, 0, MODIFIERS)
        ? JSON.stringify({
          type: "wheel", x: input.x, y: input.y, deltaX: input.deltaX, deltaY: input.deltaY, modifiers: input.modifiers,
        })
        : null;
    case "key":
      return (input.action === "down" || input.action === "up") && text(input.key, 64) && input.key.length > 0 &&
        text(input.code, 64) && (input.keyCode === undefined || int(input.keyCode, 0, 255)) &&
        (input.text === undefined || text(input.text, 16)) && int(input.modifiers, 0, MODIFIERS)
        ? JSON.stringify({
          type: "key", action: input.action, key: input.key, code: input.code,
          ...(input.keyCode === undefined ? {} : { keyCode: input.keyCode }),
          ...(input.text === undefined ? {} : { text: input.text }),
          modifiers: input.modifiers,
        })
        : null;
    case "text":
      return text(input.text, 4_096) ? JSON.stringify({ type: "text", text: input.text }) : null;
    case "resize":
      return int(input.width, 1, MAX_SIZE) && int(input.height, 1, MAX_SIZE)
        ? JSON.stringify({ type: "resize", width: input.width, height: input.height })
        : null;
    case "pause":
    case "resume":
    case "ack":
      return Object.keys(input).length === 1 ? JSON.stringify({ type: input.type }) : null;
    default:
      return null;
  }
}


export function previewCommand(raw: unknown, expectedKey?: string) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const { reference, key, stream, action, kind, url, frame, receipt, handle } = raw as Record<string, unknown>;
  if (!expectedKey || key !== expectedKey || kind !== "preview" ||
      typeof reference !== "string" || !KEY.test(reference) || typeof stream !== "string" || !KEY.test(stream)) return null;
  const base = { reference, key, stream, kind } as const;
  switch (action) {
    case "open": {
      const target = stockPreviewStreamTarget(url);
      if (!target || target.key !== key || typeof url !== "string") return null;
      const sanitized = new URL(url);
      for (const name of CREDENTIAL_QUERY) sanitized.searchParams.delete(name);
      return { ...base, action, url: sanitized.href, target } as const;
    }
    case "send": {
      const input = stockPreviewInput(frame);
      return input ? { ...base, action, frame: input } as const : null;
    }
    case "close": return { ...base, action } as const;
    case "received": return typeof receipt === "string" && KEY.test(receipt) ? { ...base, action, receipt } as const : null;
    case "popup": return typeof handle === "string" && KEY.test(handle) ? { ...base, action, handle } as const : null;
    default: return null;
  }
}
