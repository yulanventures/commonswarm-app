import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { isLinkLocalOrMetadataHost, ipv6Groups, stockDisposition, stockRecord, type StockRecord } from "./stock-scope.js";
import { STOCK_PREVIEW_TAB_ID } from "./stock-preview-wire.js";

const MAX_NAVIGATION_URL = 2048;

// The pin does not publish the private device hub listener. It uses listen(0), so exclude
// OS-assigned ports, including a nonstandard lower bound. Never probe listeners. If Desktop
// cannot establish the range, keep loopback closed. Cache the read across tabs.
let dynamicFloor: number | undefined;
function firstDynamicPort(): number {
  if (dynamicFloor !== undefined) return dynamicFloor;
  dynamicFloor = 0;
  try {
    const bounds = process.platform === "darwin"
      ? execFileSync("/usr/sbin/sysctl", ["-n", "net.inet.ip.portrange.first", "net.inet.ip.portrange.last",
          "net.inet.ip.portrange.hifirst", "net.inet.ip.portrange.hilast"],
          { timeout: 500, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] })
      : process.platform === "linux" ? readFileSync("/proc/sys/net/ipv4/ip_local_port_range", "utf8") : "";
    const ports = bounds.trim().split(/\s+/).map(Number);
    if (ports.length >= 2 && ports.every((n) => Number.isInteger(n) && n > 0 && n <= 65535)) {
      dynamicFloor = Math.min(...ports);
    }
  } catch { /* Fail closed. */ }
  return dynamicFloor;
}

const isLoopbackHost = (hostname: string): boolean => {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (lower === "localhost" || lower.endsWith(".localhost")) return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(lower)) return lower.startsWith("127.") || lower === "0.0.0.0";
  if (!lower.includes(":")) return false;
  const groups = ipv6Groups(lower);
  if (!groups) return true;
  if (groups.every((group) => group === 0)) return true;
  if (groups.slice(0, 7).every((group) => group === 0) && groups[7] === 1) return true;
  // IPv4-mapped and IPv4-compatible loopback.
  return groups.slice(0, 5).every((group) => group === 0) && (groups[5] === 0xffff || groups[5] === 0) &&
    ((groups[6]! >> 8) === 127 || (groups[6] === 0 && groups[7] === 0));
};

/**
 * The navigation gate (C3): `http:` and `https:` only, no credentials, no link-local or metadata
 * host, and no loopback address on a port of this Desktop's own engine, owner port or device hub.
 * Returns the re-serialized URL. Refused redirects and in-page navigations are closed after
 * the fact when the engine reports them. DNS resolution to loopback inside Chromium remains
 * a residual risk.
 */
// The device hub's WebKit inspector bridge takes the first free port here, with no token or
// Origin check. Nothing starts it today; preview never reaches it if something does.
const isInspectorBridgePort = (port: number) => port >= 9222 && port <= 9271;

export function stockPreviewNavigationUrl(
  raw: unknown, blockedLoopbackPorts: ReadonlySet<number>, dynamicRangeFloor: number | null | (() => number | null),
): string | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_NAVIGATION_URL || /[\x00-\x1f\x7f]/.test(raw)) {
    return null;
  }
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    return null;
  }
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username !== "" || url.password !== "" ||
      url.hostname === "") return null;
  if (isLinkLocalOrMetadataHost(url.hostname)) return null;
  const port = url.port === "" ? (url.protocol === "https:" ? 443 : 80) : Number(url.port);
  if (isLoopbackHost(url.hostname)) {
    const floor = typeof dynamicRangeFloor === "function" ? dynamicRangeFloor() : dynamicRangeFloor;
    if (blockedLoopbackPorts.has(port) || port === 3774 || isInspectorBridgePort(port) || floor === null ||
        !Number.isInteger(floor) || port >= Math.min(floor, 32768)) return null;
  }
  for (const key of url.searchParams.keys()) if (/^(wsTicket|token|access_token)$/i.test(key)) return null;
  const href = url.href;
  return href.length <= MAX_NAVIGATION_URL ? href : null;
}


const tab = (id: unknown): id is string => typeof id === "string" && STOCK_PREVIEW_TAB_ID.test(id);
const only = (row: StockRecord, keys: string[]) => Object.keys(row).every((key) => keys.includes(key));
const zoom = [0.25, 0.33, 0.5, 0.67, 0.75, 0.8, 0.9, 1, 1.1, 1.25, 1.5, 1.75, 2, 2.5, 3, 4, 5];

function viewport(value: unknown) {
  const row = stockRecord(value);
  if (!row) return null;
  const { _tag, width, height, presetId } = row;
  if (_tag === "fill") return { _tag };
  const dimension = (size: unknown): size is number => typeof size === "number" && Number.isInteger(size) &&
    size >= 240 && size <= 3840;
  if (!dimension(width) || !dimension(height) || width * height > 3840 * 2160) return null;
  if (_tag === "freeform") return { _tag, width, height };
  return _tag === "preset" && typeof presetId === "string" && /^[a-z0-9-]{1,48}$/.test(presetId)
    ? { _tag, width, height, presetId } : null;
}

function appearance(row: StockRecord) {
  const { colorScheme, zoomFactor } = row;
  if (colorScheme !== undefined && colorScheme !== "light" && colorScheme !== "dark" && colorScheme !== "system") return null;
  if (zoomFactor !== undefined && (typeof zoomFactor !== "number" || !zoom.includes(zoomFactor))) return null;
  return { ...(colorScheme ? { colorScheme } : {}), ...(zoomFactor ? { zoomFactor } : {}) };
}

// Only the Desktop port calls this parser. The general stock tunnel has no preview methods.
export function previewRpcInput(method: string, raw: unknown, tabs: PreviewTabs) {
  const row = stockRecord(raw);
  if (!row || !stockDisposition("rpc", method).startsWith("scoped_")) return null;
  if (method === "subscribePreviewEvents") return only(row, []) ? {} : null;
  const { threadId, tabId } = row;
  if (typeof threadId !== "string") return null;
  if (method === "preview.list") return only(row, ["threadId"]) ? { threadId } : null;
  if (method === "preview.open") {
    if (!only(row, ["threadId", "url", "viewport", "runtime", "profileId", "zoomFactor", "colorScheme", "reveal"]) ||
        (row.runtime !== undefined && row.runtime !== "server") ||
        (row.profileId !== undefined && row.profileId !== "default" && row.profileId !== "incognito") ||
        (row.reveal !== undefined && typeof row.reveal !== "boolean")) return null;
    const url = row.url === undefined ? undefined : tabs.navigationUrl(row.url);
    const size = row.viewport === undefined ? undefined : viewport(row.viewport);
    const style = appearance(row);
    if (url === null || size === null || !style) return null;
    return {
      threadId, runtime: "server", profileId: "incognito", ...style,
      ...(url ? { url } : {}), ...(size ? { viewport: size } : {}), ...(row.reveal === false ? { reveal: false } : {}),
    };
  }
  if (!tab(tabId) || !tabs.has(threadId, tabId)) return null;
  if (method === "preview.close" && only(row, ["threadId", "tabId"])) return { threadId, tabId };
  if (method === "preview.resize" && only(row, ["threadId", "tabId", "viewport"])) {
    const size = viewport(row.viewport);
    return size ? { threadId, tabId, viewport: size } : null;
  }
  if (method === "preview.adjust" && only(row, ["threadId", "tabId", "zoomFactor", "colorScheme"])) {
    const style = appearance(row);
    return style && Object.keys(style).length ? { threadId, tabId, ...style } : null;
  }
  return null;
}

const tabKey = (threadId: string, tabId: string) => threadId + "/" + tabId;

export class PreviewTabs {
  private readonly tabs = new Set<string>();
  private readonly popups = new Map<string, { opener: string; url: string }>();

  private readonly blockedPorts: ReadonlySet<number>;

  constructor(port: number, private readonly floor: () => number | null = firstDynamicPort) {
    this.blockedPorts = new Set([port]);
  }

  navigationUrl(raw: unknown) {
    return stockPreviewNavigationUrl(raw, this.blockedPorts, this.floor);
  }

  has(threadId: string, tabId: string) {
    return this.tabs.has(tabKey(threadId, tabId));
  }

  popup(threadId: string, opener: string, tabId: string) {
    const entry = this.popups.get(tabKey(threadId, tabId));
    return entry?.opener === opener ? entry.url : null;
  }

  forget(threadId: string, tabId: string) {
    const key = tabKey(threadId, tabId);
    this.popups.delete(key);
    return this.tabs.delete(key);
  }

  private navigation(raw: unknown, failure = false): StockRecord | null {
    const row = stockRecord(raw);
    if (!row) return null;
    const _tag = failure ? "LoadFailed" : row._tag;
    if (_tag === "Idle") return { _tag };
    const url = this.navigationUrl(row.url);
    if (!url || typeof row.title !== "string" || row.title.length > 512) return null;
    const title = /(?:https?|wss?):\/\/(?:localhost|127\.|\[::1\])|[?&](?:wsTicket|access_token|token)=/i.test(row.title)
      ? "" : row.title;
    if (_tag === "Success" || _tag === "Loading") return { _tag, url, title };
    // The stream offers a handle for the file. Never copy a raw failure download or engine error.
    return _tag === "LoadFailed" && Number.isSafeInteger(row.code)
      ? { _tag, url, title, code: row.code, description: "Page failed to load." } : null;
  }

  snapshot(threadId: string, raw: unknown, expected?: string) {
    const row = stockRecord(raw);
    if (!row || row.threadId !== threadId || !tab(row.tabId) || (expected && expected !== row.tabId) ||
        row.runtime !== "server" || typeof row.updatedAt !== "string") return null;
    const navStatus = this.navigation(row.navStatus);
    if (!navStatus) return null;
    const key = tabKey(threadId, row.tabId);
    if (row.openerTabId !== undefined) {
      if (tab(row.openerTabId) && typeof navStatus.url === "string" && this.popups.size < 64) {
        this.popups.set(key, { opener: row.openerTabId, url: navStatus.url });
      }
      return null;
    }
    const size = viewport(row.viewport);
    if (this.tabs.size >= 256 && !this.tabs.has(key)) return null;
    this.tabs.add(key);
    return {
      threadId, tabId: row.tabId, runtime: "server", headless: true, navStatus, updatedAt: row.updatedAt,
      canGoBack: false, canGoForward: false, ...(size ? { viewport: size } : {}), ...appearance(row),
      ...(row.profileId === "incognito" ? { profileId: "incognito" } : {}),
      ...(typeof row.reveal === "boolean" ? { reveal: row.reveal } : {}),
    };
  }

  list(threadId: string, raw: unknown) {
    const row = stockRecord(raw);
    if (!row || !Array.isArray(row.sessions) || typeof row.serverEpoch !== "string" ||
        !Number.isSafeInteger(row.revision)) return null;
    return { serverEpoch: row.serverEpoch, revision: row.revision,
      sessions: row.sessions.map((s) => this.snapshot(threadId, s)).filter(Boolean) };
  }

  event(
    row: StockRecord, threadId: string, closed: (tabId: string, refused: boolean) => void, containsSecret: boolean,
  ) {
    const { tabId, type, createdAt, serverEpoch, revision } = row;
    if (!tab(tabId) || typeof type !== "string" || typeof createdAt !== "string" ||
        typeof serverEpoch !== "string" || !Number.isSafeInteger(revision) ||
        stockDisposition("event", "preview.ts:" + type) !== "scoped_stream") return null;
    // Check both the failure URL and snapshot navigation before suppressing secret-bearing events.
    const nav = stockRecord(stockRecord(row.snapshot)?.navStatus);
    if ([row.url, nav?.url].some((url) => url !== undefined && !this.navigationUrl(url))) {
      this.forget(threadId, tabId);
      closed(tabId, true);
      return null;
    }
    const base = { threadId, tabId, type, createdAt, serverEpoch, revision };
    if (type === "closed") {
      if (!this.forget(threadId, tabId)) return null;
      closed(tabId, false);
      return containsSecret ? null : base;
    }
    if (containsSecret) return null;
    if (type === "failed") {
      const nav = this.navigation(row, true);
      if (!nav || !this.has(threadId, tabId)) return null;
      return { ...base, url: nav.url, title: nav.title, code: nav.code, description: nav.description };
    }
    if (type !== "opened" && type !== "navigated" && type !== "resized") return null;
    const snapshot = this.snapshot(threadId, row.snapshot, tabId);
    return snapshot ? { ...base, snapshot } : null;
  }
}
