/**
 * The local owner's device hub proxy. The renderer reaches the engine's `/api/device-hub/*` only
 * through `app://commonswarm/api/device-hub/scoped/<key>/...`, so the page CSP stays unchanged and
 * no hub ticket or engine address ever reaches the renderer.
 *
 * Every request is rebuilt from an allowlist: the serve-sim and serve-emu routes the device panel
 * uses, a device id the engine listed, the local host, and a fixed set of query keys. Encoded,
 * doubled or dot path segments are refused rather than normalized, `wsTicket` is dropped, and the
 * WebRTC routes are refused so the panel falls back to the MJPEG stream.
 */
export const STOCK_DEVICE_HUB_ORIGIN = "app://commonswarm";
export const STOCK_DEVICE_HUB_PREFIX = "/api/device-hub/scoped/";
const ENGINE_HUB_PATH = "/api/device-hub";
const KEY = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const DEVICE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$/;
const PANEL = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_URL = 4_096;
export const STOCK_DEVICE_HUB_MAX_BODY = 16 * 1024;

export interface StockDeviceHubRequest {
  readonly key: string;
  /** The engine path and query, rebuilt from validated parts only. */
  readonly enginePath: string;
  readonly method: "GET" | "POST";
  /** Device ids the request names, each of which must be one the engine listed. */
  readonly deviceIds: readonly string[];
}

type Route = readonly [pattern: readonly (string | RegExp)[], methods: readonly ("GET" | "POST")[], vendors: readonly string[]];

const ALL = ["serve-sim", "serve-emu"] as const;
const ROUTES: readonly Route[] = [
  [["helper", DEVICE, "stream.mjpeg"], ["GET"], ALL],
  [["helper", DEVICE, "stream.avcc"], ["GET"], ALL],
  [["helper", DEVICE, "panel", PANEL, "stream.avcc"], ["GET"], ALL],
  [["helper", DEVICE, "ax"], ["GET"], ALL],
  [["api"], ["GET"], ALL],
  [["api", "accessibility"], ["GET"], ALL],
  [["appstate"], ["GET"], ALL],
  [["api", "event-log", "events"], ["GET"], ALL],
  [["api", "fold"], ["GET", "POST"], ["serve-emu"]],
];

const QUERY: Readonly<Record<string, RegExp>> = {
  device: DEVICE,
  limit: /^\d{1,4}$/,
  video: /^[01]$/,
  "frame-meta": /^[01]$/,
  hostId: /^local$/,
};

/** Validates one proxied hub request; null refuses it. */
export function stockDeviceHubRequest(url: unknown, method: unknown): StockDeviceHubRequest | null {
  if (typeof url !== "string" || url.length > MAX_URL || (method !== "GET" && method !== "POST")) return null;
  const prefix = STOCK_DEVICE_HUB_ORIGIN + STOCK_DEVICE_HUB_PREFIX;
  if (!url.startsWith(prefix) || /[\x00-\x20\x7f#\\]/.test(url)) return null;
  const rest = url.slice(prefix.length);
  const queryIndex = rest.indexOf("?");
  const path = queryIndex === -1 ? rest : rest.slice(0, queryIndex);
  const rawQuery = queryIndex === -1 ? "" : rest.slice(queryIndex + 1);
  // Encoded bytes, empty segments and dot segments are refused, never normalized.
  if (path.includes("%") || path.includes("//")) return null;
  const segments = path.split("/");
  if (segments.some((segment) => segment === "" || segment === "." || segment === "..")) return null;
  const [key, vendorRoot, vendor, ...routePath] = segments;
  if (!key || !KEY.test(key) || vendorRoot !== "vendor" || (vendor !== "serve-sim" && vendor !== "serve-emu")) return null;
  const deviceIds: string[] = [];
  const route = ROUTES.find(([pattern, methods, vendors]) =>
    pattern.length === routePath.length && methods.includes(method) && vendors.includes(vendor) &&
    pattern.every((part, index) => typeof part === "string" ? part === routePath[index] : part.test(routePath[index]!)));
  if (!route) return null;
  if (route[0][0] === "helper") deviceIds.push(routePath[1]!);
  const query = new URLSearchParams();
  if (rawQuery) {
    let parsed: URLSearchParams;
    try {
      parsed = new URLSearchParams(rawQuery);
    } catch {
      return null;
    }
    for (const [name, value] of parsed) {
      if (name === "wsTicket") continue;
      const valid = Object.hasOwn(QUERY, name) ? QUERY[name] : undefined;
      if (!valid || query.has(name) || !valid.test(value)) return null;
      query.set(name, value);
      if (name === "device") deviceIds.push(value);
    }
  }
  query.set("hostId", "local");
  return {
    key,
    method,
    deviceIds,
    enginePath: `${ENGINE_HUB_PATH}/vendor/${vendor}/${routePath.join("/")}?${query.toString()}`,
  };
}

const CONTENT_TYPES = new Set([
  "image/jpeg", "image/png", "application/json", "text/event-stream", "application/octet-stream",
]);
const MULTIPART = /^multipart\/x-mixed-replace;\s*boundary="?[A-Za-z0-9'()+_,\-./:=?]{1,70}"?$/i;

/** The proxied response's headers: an allowlisted type, no-store, nosniff and a closed CSP. */
export function stockDeviceHubResponseHeaders(engine: Headers): Headers | null {
  const raw = engine.get("content-type")?.trim() ?? "";
  const base = raw.split(";", 1)[0]!.trim().toLowerCase();
  let type: string;
  if (MULTIPART.test(raw)) type = raw;
  else if (CONTENT_TYPES.has(base)) type = base === "text/event-stream" ? "text/event-stream; charset=utf-8" : base;
  else return null;
  return new Headers({
    "content-type": type,
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'none'; sandbox",
  });
}
