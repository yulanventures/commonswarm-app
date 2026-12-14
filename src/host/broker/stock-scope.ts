import inventory from "./stock-protocol-inventory.js";
import { isOpaqueEngineId, MAX_TOOL_OVERRIDES, safeThreadGroup, safeThreadTag, STOCK_THREAD_ID, TOOL_OVERRIDE_NAME } from "./stock-commands.js";

export { STOCK_THREAD_ID };
export { STOCK_DEVICE_HUB_PREFIX } from "./stock-device-hub.js";

export interface StockBinding {
  readonly kind?: "thread" | "host";
  readonly ownerId: string;
  readonly workspaceId: string;
  readonly seatId: string;
  readonly projectId: string;
  readonly threadId: string;
  readonly engineId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly bindingId: string;
  readonly epoch: number;
  readonly runtimeCeiling?: "approval-required" | "auto-accept-edits" | "auto" | "full-access";
  readonly provider?: string;
  readonly allowedProviders?: readonly string[];
  readonly workspaceRoot?: string;
  readonly allowTerminal?: boolean;
  readonly allowAcceptAlways?: boolean;
  readonly canWrite?: boolean;
  /** An owner can inspect this local binding, but it is not a private chat. */
  readonly channelWakeOnly?: true;
  readonly localOwner?: boolean;
  readonly keyId?: string;
  readonly role: "owner" | "admin" | "member" | "viewer";
}

export function isHostScopedStockBinding(scope: StockBinding): boolean {
  return scope.kind === "host";
}

export function isAdmittedHostScopedStockBinding(scope: StockBinding): boolean {
  return (
    scope.kind === "host" &&
    scope.localOwner === true &&
    scope.role === "owner" &&
    scope.canWrite === true &&
    typeof scope.keyId === "string" &&
    scope.keyId.trim().length > 0 &&
    typeof scope.ownerId === "string" &&
    scope.ownerId.trim().length > 0 &&
    typeof scope.workspaceId === "string" &&
    scope.workspaceId.trim().length > 0 &&
    typeof scope.deviceId === "string" &&
    scope.deviceId.trim().length > 0 &&
    Number.isSafeInteger(scope.deviceGeneration) &&
    scope.deviceGeneration >= 1 &&
    scope.engineId === "local" &&
    scope.seatId === "" &&
    scope.projectId === "" &&
    scope.threadId === "" &&
    scope.bindingId === "" &&
    scope.epoch === 0 &&
    scope.workspaceRoot === undefined &&
    scope.allowTerminal !== true &&
    scope.allowAcceptAlways !== true &&
    Array.isArray(scope.allowedProviders) &&
    scope.allowedProviders.every((provider) => typeof provider === "string" && provider.length > 0)
  );
}

export function isLocalOwnerStockScope(scope: StockBinding): boolean {
  if (isHostScopedStockBinding(scope)) return isAdmittedHostScopedStockBinding(scope);
  return scope.localOwner === true && scope.role !== "viewer";
}

export const STOCK_HOST_EMPTY_SHELL: Readonly<{
  readonly schemaVersion: 2;
  readonly snapshotSequence: 0;
  readonly projects: readonly [];
  readonly threads: readonly [];
  readonly archivedThreads: readonly [];
}> = Object.freeze({
  schemaVersion: 2,
  snapshotSequence: 0,
  projects: Object.freeze([] as const),
  threads: Object.freeze([] as const),
  archivedThreads: Object.freeze([] as const),
});

const HOST_SCOPED_HTTP_ROUTES = new Set<string>([
  "GET /api/auth/session",
  "GET /.well-known/t3/environment",
  "GET /api/orchestration/shell",
]);

const HOST_SCOPED_RPC_METHODS = new Set<string>([
  "orchestration.subscribeShell",
  "subscribeServerConfig",
  "server.probe",
  "server.getConfig",
  "server.getSettings",
  "server.refreshProviders",
  // Workflows are host-wide, so only the admitted Desktop local owner host scope reads or answers them.
  "workflows.subscribe",
  "workflows.counts",
  "workflows.get",
  "workflows.about",
  "workflows.getDefinition",
  "workflows.answer",
  "workflows.resume",
  "workflows.cancel",
  "server.getUsageSummary",
  "server.refreshUsageRates",
  "server.getHostResources",
  "server.getProcessDiagnostics",
  "server.getProcessResourceHistory",
  "server.getResourceTelemetryHistory",
  "subscribeResourceTelemetry",
  "server.retryResourceTelemetry",
  "server.signalProcess",
  "server.getTraceDiagnostics",
  "server.getDatabaseStorage",
  "server.getStorageCleanupReport",
  "server.runStorageCleanup",
  "server.reclaimDatabaseSpace",
  // The environment's own MCP servers are host-wide too.
  "mcpGateway.servers",
  "mcpGateway.serverIcons",
  // Devices and peer links are host-wide; only the admitted local owner host scope reaches them.
  "device.list",
  "device.detail",
  "device.configure",
  "device.shutdown",
  "subscribeDeviceState",
  "peerLinks.list",
  "peerLinks.names",
  "peerLinks.link",
  "peerLinks.unlink",
]);

export const STOCK_UPLOAD_PREFIX = "/api/attachments/upload/";
export const STOCK_RESOURCE_PREFIX = "/api/assets/scoped/";
export const STOCK_HTTP_ORIGIN = "https://stock.invalid";
export const STOCK_WS_ORIGIN = "wss://stock.invalid";
export const STOCK_MAX_FRAME = 1024 * 1024;
export const STOCK_RESOURCE_CHUNK_BYTES = 192 * 1024;
export const STOCK_RESOURCE_MAX_BYTES = 16 * 1024 * 1024;
export const STOCK_ID = /^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$/;
export const STOCK_TUNNEL_METHODS = [
  "register", "http", "open", "send", "closeFromRenderer", "cancel", "readResource", "uploadResource",
] as const;
export type StockTunnelMethod = (typeof STOCK_TUNNEL_METHODS)[number];

export function remoteStockEnvironmentId(bindingId: string, epoch: number, generation: number): string {
  return `stock-${bindingId}-${epoch}-${generation}`;
}

export type StockRecord = Record<string, unknown>;
export function stockRecord(value: unknown): StockRecord | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as StockRecord : null;
}

export function stockDisposition(kind: keyof typeof inventory.classifications, name: string): string {
  const entries: Readonly<Record<string, string>> = inventory.classifications[kind];
  return Object.hasOwn(entries, name) ? entries[name]! : "denied";
}

function sameStringList(a: readonly string[] | undefined, b: readonly string[] | undefined): boolean {
  if (a === b) return true;
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function sameStockBinding(a: StockBinding, b: StockBinding): boolean {
  return (a.kind ?? "thread") === (b.kind ?? "thread") &&
    a.ownerId === b.ownerId && a.workspaceId === b.workspaceId &&
    a.seatId === b.seatId && a.projectId === b.projectId && a.threadId === b.threadId &&
    a.engineId === b.engineId && a.deviceId === b.deviceId && a.deviceGeneration === b.deviceGeneration &&
    a.bindingId === b.bindingId && a.epoch === b.epoch && a.role === b.role &&
    a.runtimeCeiling === b.runtimeCeiling && a.provider === b.provider && a.canWrite === b.canWrite &&
    a.channelWakeOnly === b.channelWakeOnly &&
    a.workspaceRoot === b.workspaceRoot && a.allowTerminal === b.allowTerminal &&
    a.allowAcceptAlways === b.allowAcceptAlways && Boolean(a.localOwner) === Boolean(b.localOwner) &&
    sameStringList(a.allowedProviders, b.allowedProviders) &&
    a.keyId === b.keyId;
}

const allowedHttpQueries = new Set([
  "omitIdleSubagents", "omitOlderSettled", "resumeFrom", "compactShell", "compactIds",
  "deferWork", "deferTurns", "compactTurnItems", "dedupeBodies", "compactItemBodies",
  "pruneOffWindowMessages", "cursor", "throughEntryId", "view", "detach",
]);
const deniedProxyHeader = /^(?:proxy-|sec-websocket-|forwarded$|x-forwarded-|connection$|upgrade$|host$|transfer-encoding$|te$|trailer$|origin$|referer$)/i;

export function stockThreadPath(threadId: string): string {
  return "/api/orchestration/threads/" + encodeURIComponent(threadId);
}

/**
 * A renderer GET, pinned to the bound thread. `sideChatAdmitted` lets the thread routes name an
 * admitted side chat of the local owner instead; the result then carries that id as `threadId`.
 */
export function stockHttpRequest(raw: unknown, scope: StockBinding, sideChatAdmitted?: (threadId: string) => boolean): {
  route: string; path: string; query: URLSearchParams; threadId: string;
} | null {
  const input = stockRecord(raw);
  if (!input || input.method !== "GET" || input.body !== undefined ||
      !Array.isArray(input.segments) || input.segments.length < 2 || input.segments.length > 5) return null;
  if (!validRendererHeaders(input.headers)) return null;

  if (isHostScopedStockBinding(scope) && !isAdmittedHostScopedStockBinding(scope)) return null;
  const isThread = input.segments[0] === "api" && input.segments[1] === "orchestration" &&
    input.segments[2] === "threads";
  if (isThread && isHostScopedStockBinding(scope)) return null;
  let threadId = scope.threadId;
  const validSegments = input.segments.every((part, index) => {
    if (typeof part !== "string") return false;
    if (!isThread || index !== 3) return STOCK_ID.test(part) || part === ".well-known";
    // URL.pathname may carry either literal or percent-encoded colons. Never decode other bytes.
    if (part.length > 384) return false;
    const named = part.replace(/%3a/gi, ":");
    if (named === scope.threadId) return STOCK_THREAD_ID.test(scope.threadId);
    if (!sideChatAdmitted || !isLocalOwnerStockScope(scope) || !STOCK_THREAD_ID.test(named) ||
        !sideChatAdmitted(named)) return false;
    threadId = named;
    return true;
  });
  if (!validSegments || (isThread && input.segments.length < 4)) return null;
  const suffix = input.segments.length === 5 ? "/" + input.segments[4] : "";
  const path = isThread ? stockThreadPath(threadId) + suffix : "/" + input.segments.join("/");
  const route = "GET " + (isThread ?
    "/api/orchestration/threads/:threadId" + suffix : path);
  if (stockDisposition("http", route) !== "scoped_read") return null;
  if (isHostScopedStockBinding(scope) && !HOST_SCOPED_HTTP_ROUTES.has(route)) return null;

  const query = new URLSearchParams();
  if (input.query !== undefined) {
    if (!Array.isArray(input.query) || input.query.length > 15) return null;
    for (const pair of input.query) {
      if (!Array.isArray(pair) || pair.length !== 2) return null;
      const [key, value] = pair;
      if (typeof key !== "string" || !allowedHttpQueries.has(key) || query.has(key) ||
          typeof value !== "string" || value.length > 1024 || /[\u0000-\u001f\u007f]/.test(value)) return null;
      query.set(key, value);
    }
  }
  return { route, path, query, threadId };
}

export function validRendererHeaders(raw: unknown): boolean {
  if (raw === undefined) return true;
  if (!Array.isArray(raw) || raw.length > 24) return false;
  return raw.every((pair) => Array.isArray(pair) && pair.length === 2 &&
    typeof pair[0] === "string" && /^[\w-]{1,64}$/.test(pair[0]) && !deniedProxyHeader.test(pair[0]) &&
    typeof pair[1] === "string" && pair[1].length <= 4096 && !/[\r\n\0]/.test(pair[1]));
}

function normalizeRoot(value: string): string {
  const trimmed = value.trim();
  return trimmed.length > 1 ? trimmed.replace(/\/+$/, "") : trimmed;
}

export function scopedWorkspaceCwd(
  raw: unknown, scope: StockBinding, canonicalizePath?: (path: string) => string | null,
): string | null {
  if (isHostScopedStockBinding(scope) || typeof raw !== "string" || !scope.workspaceRoot) return null;
  const root = normalizeRoot(scope.workspaceRoot);
  const candidate = normalizeRoot(raw);
  if (!candidate || /[\x00-\x1f\x7f]/.test(candidate)) return null;
  if (candidate === root) return scope.workspaceRoot;
  if (canonicalizePath) {
    try {
      const realRoot = canonicalizePath(root);
      const realCandidate = canonicalizePath(candidate);
      if (realRoot && realCandidate && realCandidate === realRoot) {
        return scope.workspaceRoot;
      }
    } catch {
      return null;
    }
  }
  return null;
}

export function scopedWorktreePath(
  raw: unknown,
  scope: StockBinding,
  canonicalizePath?: (path: string) => string | null,
): string | null {
  if (isHostScopedStockBinding(scope) || typeof raw !== "string" || !scope.workspaceRoot) return null;
  const root = normalizeRoot(scope.workspaceRoot);
  const candidate = normalizeRoot(raw);
  if (
    !candidate ||
    !candidate.startsWith("/") ||
    /[\x00-\x1f\x7f\\]/.test(candidate) ||
    candidate.split("/").some((segment) => segment === "..")
  ) {
    return null;
  }
  if (candidate === root) return scope.workspaceRoot;
  if (!isLocalOwnerStockScope(scope)) {
    return scopedWorkspaceCwd(raw, scope, canonicalizePath);
  }
  if (canonicalizePath) {
    try {
      const realRoot = canonicalizePath(root);
      if (!realRoot) return null;
      const normRealRoot = normalizeRoot(realRoot);
      if (normRealRoot === "/") return null;
      let probe = candidate;
      const suffix: string[] = [];
      let realProbe: string | null = null;
      for (let depth = 0; depth < 64; depth++) {
        realProbe = canonicalizePath(probe);
        if (realProbe !== null) break;
        const slash = probe.lastIndexOf("/");
        if (slash <= 0) break;
        const tail = probe.slice(slash + 1);
        if (!tail || tail === "." || tail === "..") return null;
        suffix.unshift(tail);
        probe = probe.slice(0, slash);
      }
      if (!realProbe) return null;
      const normRealProbe = normalizeRoot(realProbe);
      if (normRealProbe !== normRealRoot && !normRealProbe.startsWith(normRealRoot + "/")) {
        return null;
      }
      return suffix.length ? `${normRealProbe}/${suffix.join("/")}` : normRealProbe;
    } catch {
      return null;
    }
  }
  if (root === "/" || !candidate.startsWith(root + "/")) return null;
  return candidate;
}

const PR_LIST_STATES = new Set(["all", "open", "closed", "merged"]);
const PR_INVOLVEMENTS = new Set(["all", "reviewing", "authored"]);
const PR_FILTER_OPTION_KINDS = new Set(["labels", "authors", "references"]);
const PR_LINK_SOURCES = new Set(["manual", "created", "agent", "stack", "stack-dismissed"]);
const PR_FILTER_DRAFTS = new Set(["only", "hide"]);
const PR_FILTER_REVIEWS = new Set(["approved", "changes-requested", "review-required", "none"]);
const PR_FILTER_CHECKS = new Set(["passing", "failing"]);
const PR_SIGILS = new Set(["#", "!"]);

function safePrHost(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 255 || !/^[A-Za-z0-9.-]+(?::\d{1,5})?$/.test(trimmed) || trimmed.includes("..")) {
    return null;
  }
  return trimmed;
}

function safePrRepo(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed.length > 255 ||
    trimmed.includes("..") ||
    !/^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)+$/.test(trimmed)
  ) {
    return null;
  }
  return trimmed;
}

function safeHttpsPrUrl(raw: unknown, expectedHost?: string): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048 || /[\x00-\x1f\x7f]/.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) return null;
  const hostLower = parsed.hostname.toLowerCase();
  if (!hostLower || hostLower === "localhost" || hostLower === "127.0.0.1" || hostLower === "[::1]" || hostLower === "::1") {
    return null;
  }
  if (expectedHost && parsed.host.toLowerCase() !== expectedHost.toLowerCase() && hostLower !== expectedHost.toLowerCase()) {
    return null;
  }
  return parsed.toString();
}

function scopedPullRequestRef(raw: unknown, scope: StockBinding): StockRecord | null {
  if (!isLocalOwnerStockScope(scope)) return null;
  const input = stockRecord(raw);
  if (!input || input.projectId !== scope.projectId) return null;
  const repository = safePrRepo(input.repository);
  const number = safeBoundInt(input.number, 1, 2_147_483_647);
  if (!repository || number === null) return null;
  const out: StockRecord = { projectId: scope.projectId, repository, number };
  if (input.host !== undefined) {
    const host = safePrHost(input.host);
    if (!host) return null;
    out.host = host;
  }
  if (typeof input.allowStale === "boolean") out.allowStale = input.allowStale;
  return out;
}

function safeQualifierValue(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 && trimmed.length <= 200 && !/[\x00-\x1f\x7f]/.test(trimmed) ? trimmed : null;
}

function scopedPullRequestListFilters(raw: unknown): StockRecord | null {
  const filters = stockRecord(raw);
  if (!filters) return null;
  const out: StockRecord = {};
  if (filters.draft !== undefined) {
    if (typeof filters.draft !== "string" || !PR_FILTER_DRAFTS.has(filters.draft)) return null;
    out.draft = filters.draft;
  }
  if (filters.review !== undefined) {
    if (typeof filters.review !== "string" || !PR_FILTER_REVIEWS.has(filters.review)) return null;
    out.review = filters.review;
  }
  if (filters.checks !== undefined) {
    if (typeof filters.checks !== "string" || !PR_FILTER_CHECKS.has(filters.checks)) return null;
    out.checks = filters.checks;
  }
  if (filters.author !== undefined) {
    const author = safeQualifierValue(filters.author);
    if (!author) return null;
    out.author = author;
  }
  if (filters.excludedLabels !== undefined) {
    if (!Array.isArray(filters.excludedLabels) || filters.excludedLabels.length > 10) return null;
    const excluded: string[] = [];
    for (const item of filters.excludedLabels) {
      const val = safeQualifierValue(item);
      if (!val) return null;
      excluded.push(val);
    }
    out.excludedLabels = excluded;
  }
  if (filters.labels !== undefined) {
    if (!Array.isArray(filters.labels) || filters.labels.length > 10) return null;
    const groups: string[][] = [];
    for (const group of filters.labels) {
      if (!Array.isArray(group) || group.length > 10) return null;
      const safeGroup: string[] = [];
      for (const item of group) {
        const val = safeQualifierValue(item);
        if (!val) return null;
        safeGroup.push(val);
      }
      groups.push(safeGroup);
    }
    out.labels = groups;
  }
  return out;
}

function safeRelPath(raw: unknown, allowEmpty = false): string | null {
  if (typeof raw !== "string") return null;
  if (raw.length === 0) return allowEmpty ? "" : null;
  if (raw.length > 4096 || /[\x00-\x1f\x7f\\]/.test(raw) || raw.startsWith("/") || /^[A-Za-z]:/.test(raw)) return null;
  if (raw.split("/").some((segment) => segment === "..")) return null;
  return raw;
}

function scopedWorkspaceAssetPath(
  raw: unknown,
  scope: StockBinding,
  canonicalizePath?: (path: string) => string | null,
): string | null {
  if (isHostScopedStockBinding(scope) || typeof raw !== "string" || !scope.workspaceRoot) return null;
  if (raw.length === 0 || raw.length > 4096 || /[\x00-\x1f\x7f\\]/.test(raw) || /^[A-Za-z]:/.test(raw)) return null;
  const root = normalizeRoot(scope.workspaceRoot);
  if (!root || root === "/") return null;
  const isInside = (candidate: string, base: string) =>
    base !== "/" && candidate.startsWith(base + "/");
  if (!raw.startsWith("/")) {
    const rel = safeRelPath(raw, false);
    if (!rel) return null;
    if (canonicalizePath) {
      const realRoot = canonicalizePath(root);
      const realCandidate = canonicalizePath(`${root}/${rel}`);
      if (!realRoot || !realCandidate) return null;
      const normRealRoot = normalizeRoot(realRoot);
      const normRealCandidate = normalizeRoot(realCandidate);
      if (!isInside(normRealCandidate, normRealRoot)) return null;
    }
    return rel;
  }
  const candidate = normalizeRoot(raw);
  if (!candidate || candidate.split("/").some((segment) => segment === ".." || segment === ".")) return null;
  if (canonicalizePath) {
    const realRoot = canonicalizePath(root);
    const realCandidate = canonicalizePath(candidate);
    if (!realRoot || !realCandidate) return null;
    const normRealRoot = normalizeRoot(realRoot);
    const normRealCandidate = normalizeRoot(realCandidate);
    return isInside(normRealCandidate, normRealRoot) ? normRealCandidate : null;
  }
  return isInside(candidate, root) ? candidate : null;
}

function safeAssetDisposition(raw: unknown): "inline" | "attachment" | undefined | null {
  if (raw === undefined) return undefined;
  return raw === "inline" || raw === "attachment" ? raw : null;
}

function safeAssetMimeType(raw: unknown): string | undefined | null {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || trimmed.length > 100 || !/^[a-z0-9][a-z0-9.+-]{0,48}\/[a-z0-9][a-z0-9.+-]{0,48}$/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

function safeAssetFileName(raw: unknown): string | undefined | null {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 255 || /[\x00-\x1f\x7f\\/]/.test(trimmed)) return null;
  return trimmed;
}

function safeGitRef(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 256 || trimmed.startsWith("-") ||
      /[\x00-\x1f\x7f\s~^:?*[\]\\]/.test(trimmed) || trimmed.includes("..")) return null;
  return trimmed;
}

const MAX_MCP_APP_URI = 2_048;
const MAX_MCP_APP_CONTENT = 64;
const MAX_MCP_APP_JSON_BYTES = 64 * 1024;
const MAX_MCP_APP_DEPTH = 8;
const MAX_ACP_CURSOR = 65_536;
const MCP_TOOL_NAME = /^[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,127}$/;
const MCP_APP_DOCUMENT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Every required key present and no key outside the allowlist. */
function exactStockKeys(input: StockRecord, required: readonly string[], optional: readonly string[] = []): boolean {
  return required.every((key) => Object.hasOwn(input, key)) &&
    Object.keys(input).every((key) => required.includes(key) || optional.includes(key));
}

function safeEngineId(raw: unknown): string | null {
  return isOpaqueEngineId(raw) ? raw : null;
}

function safeMcpToolName(raw: unknown): string | null {
  return typeof raw === "string" && MCP_TOOL_NAME.test(raw) ? raw : null;
}

/**
 * A JSON value an app sends to its own server, at most eight levels deep and 64 KiB, with no
 * prototype keys. Returns a fresh copy, or null.
 */
function boundedStockValue(raw: unknown): unknown {
  let text: string;
  try {
    text = JSON.stringify(raw);
  } catch {
    return null;
  }
  if (typeof text !== "string" || new TextEncoder().encode(text).byteLength > MAX_MCP_APP_JSON_BYTES) return null;
  const copy: unknown = JSON.parse(text);
  const safe = (node: unknown, depth: number): boolean => {
    if (depth > MAX_MCP_APP_DEPTH) return false;
    if (Array.isArray(node)) return node.every((entry) => safe(entry, depth + 1));
    const record = stockRecord(node);
    if (!record) return true;
    return Object.entries(record).every(([key, value]) =>
      key !== "__proto__" && key !== "constructor" && key !== "prototype" && safe(value, depth + 1));
  };
  return safe(copy, 0) ? copy : null;
}

function boundedStockRecord(raw: unknown): StockRecord | null {
  if (!stockRecord(raw)) return null;
  return stockRecord(boundedStockValue(raw));
}

/** An https URL without userinfo, or null. */
function stockHttpsUrl(value: unknown, max = 2_048): string | null {
  if (typeof value !== "string" || value.length > max || value !== value.trim() || /[\x00-\x1f\x7f]/.test(value)) return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.hostname && !url.username && !url.password ? url.toString() : null;
  } catch {
    return null;
  }
}

const MCP_ICON = /^data:image\/(?:png|jpeg|gif|webp|x-icon|vnd\.microsoft\.icon);base64,[A-Za-z0-9+/]+=*$/;
const MAX_MCP_ICON = 65_536;

/** A server icon only as a small raster data URL; an SVG or a remote address never passes. */
export function stockMcpServerIcon(value: unknown): string | undefined {
  return typeof value === "string" && value.length <= MAX_MCP_ICON && MCP_ICON.test(value) ? value : undefined;
}

/**
 * What a row may show for a server's transport: an https origin (a path or query may carry a
 * key), or a command's own name. Never arguments, environment, headers or OAuth secrets.
 */
export function stockMcpTransportSummary(raw: unknown): string | null {
  const transport = stockRecord(raw);
  if (transport?.type === "http") {
    const url = stockHttpsUrl(transport.url);
    if (!url) return null;
    return new URL(url).origin;
  }
  if (transport?.type === "stdio" && typeof transport.command === "string") {
    const base = transport.command.trim().split(/[\\/]/).pop() ?? "";
    return /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(base) ? base : null;
  }
  return null;
}


function safeItemId(raw: unknown): string | null {
  return typeof raw === "string" && /^[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$/.test(raw) ? raw : null;
}

/** A non-empty bounded string. With `multiline`, tabs and line breaks are allowed. */
function workflowText(raw: unknown, maxLength: number, multiline = false): string | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > maxLength) return null;
  return (multiline ? /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/ : /[\x00-\x1f\x7f]/).test(raw) ? null : raw;
}

function safeTerminalId(raw: unknown): string | null {
  return typeof raw === "string" && /^[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$/.test(raw) ? raw : null;
}

function safeBoundInt(raw: unknown, min: number, max: number): number | null {
  return typeof raw === "number" && Number.isSafeInteger(raw) && raw >= min && raw <= max ? raw : null;
}

function allowedProvider(raw: unknown, scope: StockBinding): string | null {
  if (typeof raw !== "string" || !safeItemId(raw)) return null;
  if (scope.allowedProviders && scope.allowedProviders.length > 0) {
    return scope.allowedProviders.includes(raw) ? raw : null;
  }
  return scope.provider && raw === scope.provider ? raw : null;
}

function isWritable(scope: StockBinding): boolean {
  return scope.canWrite === true && scope.role !== "viewer";
}

function pinnedTerminalEnv(scope: StockBinding, worktreePath: string | null): Record<string, string> {
  const root = scope.workspaceRoot ?? "/";
  return worktreePath ? { COMMONSWARM_PROJECT_ROOT: root, COMMONSWARM_WORKTREE_PATH: root } : { COMMONSWARM_PROJECT_ROOT: root };
}

// Local-owner PR writes, issues and source control. Every enum below is the pinned contract's
// literal set (`pullRequest.ts`, `issue.ts`, `git.ts`, `sourceControl.ts`).
const PR_STATES = new Set(["open", "closed", "merged"]);
const PR_ACTIONS = new Set([
  "merge", "ready", "draft", "close", "reopen", "delete-branch", "update-branch", "enable-auto-merge",
  "disable-auto-merge", "revert", "approve-workflows",
]);
const PR_MERGE_METHODS = new Set(["merge", "squash", "rebase", "fast-forward"]);
const PR_UPDATE_METHODS = new Set(["merge", "rebase"]);
const PR_VERDICTS = new Set(["comment", "approve", "request-changes"]);
const PR_REACTIONS = new Set(["thumbs-up", "thumbs-down", "laugh", "hooray", "confused", "heart", "rocket", "eyes"]);
const PR_REVIEWER_KINDS = new Set(["user", "team"]);
const PR_COMMENT_KINDS = new Set(["issue-comment", "review-comment"]);
const PR_DIFF_SIDES = new Set(["left", "right"]);
const PR_VIEWED_FILE_STORES = new Set(["host", "environment"]);
const PR_REF_KEYS = ["projectId", "host", "expectedAccountId", "allowStale", "repository", "number"] as const;
const PR_CHANGE_BATCH_LIMIT = 25;
const PR_MAX_FILES_VIEWED = 500;
const PR_MAX_REVIEW_COMMENTS = 500;
const PR_MAX_STACK_HEADS = 100;
const PR_MAX_LINE = 10_000_000;
const MARKDOWN_BODY_MAX = 65_536;
const ISSUE_LIST_STATES = new Set(["all", "open", "closed"]);
const ISSUE_INVOLVEMENTS = new Set(["all", "assigned", "authored", "mentioned"]);
const ISSUE_LIST_SORTS = new Set(["updated", "created"]);
const ISSUE_COMMENT_AUDIENCES = new Set(["internal", "public"]);
const ISSUE_REF_KEYS = ["projectId", "tracker", "host", "scope", "key"] as const;
const ISSUE_SCOPE_REF_KEYS = ["projectId", "tracker", "host", "scope"] as const;
const ISSUE_MAX_EXCLUDED_PROJECTS = 1_000;
const TRACKER_KIND = /^[a-z][a-z0-9-]{0,63}$/;
const GIT_PREPARE_PR_MODES = new Set(["local"]);

function onlyKeys(input: StockRecord, allowed: readonly string[]): boolean {
  return Object.keys(input).every((key) => allowed.includes(key));
}

/** A `TrimmedNonEmptyString`: trimmed as the contract decodes it, bounded, with no control characters. */
function safeTrimmedText(raw: unknown, max: number): string | null {
  if (typeof raw !== "string" || raw.length > max * 4) return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 && trimmed.length <= max && !/[\x00-\x1f\x7f]/.test(trimmed) ? trimmed : null;
}

/** Markdown keeps its whitespace and newlines; only NUL and the bound are refused. */
function safeMarkdownBody(raw: unknown, allowEmpty: boolean): string | null {
  if (typeof raw !== "string" || raw.length > MARKDOWN_BODY_MAX || raw.includes("\u0000")) return null;
  if (!allowEmpty && raw.length === 0) return null;
  return raw;
}

function safeEnum(raw: unknown, allowed: ReadonlySet<string>): string | null {
  return typeof raw === "string" && allowed.has(raw) ? raw : null;
}

function safeTextList(raw: unknown, maxItems: number, maxLength: number, minItems = 0): string[] | null {
  if (!Array.isArray(raw) || raw.length < minItems || raw.length > maxItems) return null;
  const out: string[] = [];
  for (const entry of raw) {
    const value = safeTrimmedText(entry, maxLength);
    if (!value) return null;
    out.push(value);
  }
  return out;
}

/**
 * A PR ref for the local owner's write and the newly admitted reads: the exact contract key set,
 * the project pinned to the bound one, and `expectedAccountId` kept so the engine refuses a ref
 * routed through another forge account.
 */
function scopedPullRequestWriteRef(
  input: StockRecord, scope: StockBinding, extraKeys: readonly string[] = [],
): StockRecord | null {
  if (!isLocalOwnerStockScope(scope) || !onlyKeys(input, [...PR_REF_KEYS, ...extraKeys])) return null;
  if (input.allowStale !== undefined && typeof input.allowStale !== "boolean") return null;
  const ref = scopedPullRequestRef(input, scope);
  if (!ref) return null;
  if (input.expectedAccountId !== undefined) {
    const account = safeTrimmedText(input.expectedAccountId, 256);
    if (!account) return null;
    ref.expectedAccountId = account;
  }
  return ref;
}

function safeReviewPosition(raw: unknown): StockRecord | null {
  const position = stockRecord(raw);
  if (!position) return null;
  if (position.kind === "added") {
    const newLine = safeBoundInt(position.newLine, 1, PR_MAX_LINE);
    return onlyKeys(position, ["kind", "newLine"]) && newLine !== null ? { kind: "added", newLine } : null;
  }
  if (position.kind === "deleted") {
    const oldLine = safeBoundInt(position.oldLine, 1, PR_MAX_LINE);
    return onlyKeys(position, ["kind", "oldLine"]) && oldLine !== null ? { kind: "deleted", oldLine } : null;
  }
  if (position.kind === "context") {
    const oldLine = safeBoundInt(position.oldLine, 1, PR_MAX_LINE);
    const newLine = safeBoundInt(position.newLine, 1, PR_MAX_LINE);
    const side = safeEnum(position.side, PR_DIFF_SIDES);
    return onlyKeys(position, ["kind", "oldLine", "newLine", "side"]) && oldLine !== null && newLine !== null && side
      ? { kind: "context", oldLine, newLine, side } : null;
  }
  return null;
}

function safeReviewCommentDraft(raw: unknown): StockRecord | null {
  const draft = stockRecord(raw);
  if (!draft || !onlyKeys(draft, ["path", "oldPath", "position", "startPosition", "body"])) return null;
  const path = typeof draft.path === "string" ? safeRelPath(draft.path.trim()) : null;
  const position = safeReviewPosition(draft.position);
  const body = safeMarkdownBody(draft.body, false);
  if (!path || !position || body === null) return null;
  const out: StockRecord = { path, position, body };
  if (draft.oldPath !== undefined) {
    const oldPath = typeof draft.oldPath === "string" ? safeRelPath(draft.oldPath.trim()) : null;
    if (!oldPath) return null;
    out.oldPath = oldPath;
  }
  if (draft.startPosition !== undefined) {
    const startPosition = safeReviewPosition(draft.startPosition);
    if (!startPosition) return null;
    out.startPosition = startPosition;
  }
  return out;
}

function safeTrackerKind(raw: unknown): string | null {
  return typeof raw === "string" && TRACKER_KIND.test(raw) ? raw : null;
}

/**
 * An issue address pinned to the bound project. `scope` is the tracker's own container (an
 * `owner/repo`, a Linear team key), so it is bounded text rather than a repository path.
 */
function scopedIssueRef(
  input: StockRecord, scope: StockBinding, withKey: boolean, extraKeys: readonly string[] = [],
): StockRecord | null {
  if (!isLocalOwnerStockScope(scope) || input.projectId !== scope.projectId) return null;
  if (!onlyKeys(input, [...(withKey ? ISSUE_REF_KEYS : ISSUE_SCOPE_REF_KEYS), ...extraKeys])) return null;
  const tracker = safeTrackerKind(input.tracker);
  const issueScope = safeTrimmedText(input.scope, 256);
  if (!tracker || !issueScope) return null;
  const out: StockRecord = { projectId: scope.projectId, tracker, scope: issueScope };
  if (input.host !== undefined) {
    const host = safePrHost(input.host);
    if (!host) return null;
    out.host = host;
  }
  if (withKey) {
    const key = safeTrimmedText(input.key, 256);
    if (!key) return null;
    out.key = key;
  }
  return out;
}

function sourceControlRepositoryInput(input: StockRecord, scope: StockBinding): StockRecord | null {
  if (!isLocalOwnerStockScope(scope) || !onlyKeys(input, ["provider", "host", "repository"])) return null;
  const provider = safeTrackerKind(input.provider);
  const host = safePrHost(input.host);
  const repository = safePrRepo(input.repository);
  return provider && host && repository ? { provider, host, repository } : null;
}

const REVIEW_CHANGE_TYPES = new Set(["change", "rename-pure", "rename-changed", "new", "deleted"]);
const REVIEW_SOURCE_KINDS = new Set(["working-tree", "branch-range", "commit"]);
const GIT_STACKED_ACTIONS = new Set(["commit", "push", "create_pr", "commit_push", "commit_push_pr"]);
const USAGE_DAY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const USAGE_TIMEZONE_RE = /^[A-Za-z0-9_./+-]{1,128}$/;
const USAGE_RESOLUTIONS = new Set(["day", "hour"]);
const PROCESS_SIGNALS = new Set(["SIGINT", "SIGKILL"]);
const WORKTREE_KEEP_WHEN = new Set(["any-local-files", "uncommitted-changes", "tracked-changes"]);
const USAGE_LIMIT_SOURCE_KINDS = new Set(["cliproxy", "http"]);
const USAGE_LIMIT_SOURCE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const MAX_RESOURCE_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_RESOURCE_BUCKET_MS = 24 * 60 * 60 * 1000;
const MAX_USAGE_STALE_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_USAGE_FILTER_SELECTORS = 200;
const MAX_USAGE_LIMIT_SOURCES = 32;
const MAX_MANAGEMENT_KEY_CHARS = 4096;

function safeUsageDay(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  const match = USAGE_DAY_RE.exec(trimmed);
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (year < 2000 || year > 2100 || month < 1 || month > 12 || day < 1 || day > 31) return null;
  const check = new Date(Date.UTC(year, month - 1, day));
  if (check.getUTCFullYear() !== year || check.getUTCMonth() !== month - 1 || check.getUTCDate() !== day) {
    return null;
  }
  return trimmed;
}

function safeUsageText(raw: unknown, maxLen: number): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 && trimmed.length <= maxLen && !/[\x00-\x1f\x7f]/.test(trimmed) ? trimmed : null;
}

function safeUsageModelSelectors(raw: unknown): StockRecord[] | null {
  if (!Array.isArray(raw) || raw.length > MAX_USAGE_FILTER_SELECTORS) return null;
  const out: StockRecord[] = [];
  for (const entry of raw) {
    const rec = stockRecord(entry);
    const model = safeUsageText(rec?.model, 200);
    if (!rec || !model) return null;
    const keys = Object.keys(rec);
    if (keys.some((k) => k !== "model" && k !== "provider")) return null;
    if (rec.provider !== undefined) {
      const provider = safeUsageText(rec.provider, 128);
      if (!provider) return null;
      out.push({ provider, model });
    } else {
      out.push({ model });
    }
  }
  return out;
}

function safeUsageModelFilter(raw: unknown): StockRecord | null {
  const filter = stockRecord(raw);
  if (!filter) return null;
  const keys = Object.keys(filter);
  if (keys.some((k) => k !== "include" && k !== "exclude")) return null;
  const out: StockRecord = {};
  if (filter.include !== undefined) {
    const include = safeUsageModelSelectors(filter.include);
    if (!include) return null;
    out.include = include;
  }
  if (filter.exclude !== undefined) {
    const exclude = safeUsageModelSelectors(filter.exclude);
    if (!exclude) return null;
    out.exclude = exclude;
  }
  return out;
}

function isPlainSettingsObject(value: unknown): value is StockRecord {
  const rec = stockRecord(value);
  if (!rec) return false;
  const proto = Object.getPrototypeOf(rec);
  return proto === Object.prototype || proto === null;
}

export function sanitizeStorageCleanupSettings(raw: unknown): StockRecord | null {
  if (!isPlainSettingsObject(raw)) return null;
  const keys = Object.keys(raw);
  const allowed = new Set([
    "worktreeKeepWhen",
    "worktreeAfterDays",
    "worktreeSettledAfterDays",
    "worktreeOnMerge",
    "worktreeOnDelete",
    "worktreeUnchanged",
    "browserArtifactsAfterDays",
    "logsAfterDays",
  ]);
  if (keys.some((k) => !allowed.has(k))) return null;
  const out: StockRecord = {};
  if (Object.hasOwn(raw, "worktreeKeepWhen")) {
    if (typeof raw.worktreeKeepWhen !== "string" || !WORKTREE_KEEP_WHEN.has(raw.worktreeKeepWhen)) return null;
    out.worktreeKeepWhen = raw.worktreeKeepWhen;
  }
  for (const key of ["worktreeAfterDays", "browserArtifactsAfterDays", "logsAfterDays"] as const) {
    if (!Object.hasOwn(raw, key)) continue;
    if (raw[key] === null) {
      out[key] = null;
    } else {
      const days = safeBoundInt(raw[key], 1, 3650);
      if (days === null) return null;
      out[key] = days;
    }
  }
  if (Object.hasOwn(raw, "worktreeSettledAfterDays")) {
    if (raw.worktreeSettledAfterDays === null) {
      out.worktreeSettledAfterDays = null;
    } else {
      const days = safeBoundInt(raw.worktreeSettledAfterDays, 0, 3650);
      if (days === null) return null;
      out.worktreeSettledAfterDays = days;
    }
  }
  for (const key of ["worktreeOnMerge", "worktreeOnDelete", "worktreeUnchanged"] as const) {
    if (!Object.hasOwn(raw, key)) continue;
    if (typeof raw[key] !== "boolean") return null;
    out[key] = raw[key];
  }
  return out;
}

function ipv4Octets(text: string): readonly number[] | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!match) return null;
  const octets = match.slice(1).map(Number);
  return octets.every((octet) => octet <= 255) ? octets : null;
}

/** An IPv6 literal as eight 16-bit groups, with a dotted IPv4 tail folded in; null when malformed. */
export function ipv6Groups(text: string): readonly number[] | null {
  let body = text;
  const tail: number[] = [];
  const dotted = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(body);
  if (dotted) {
    const octets = ipv4Octets(dotted[2]!);
    if (!octets) return null;
    tail.push((octets[0]! << 8) | octets[1]!, (octets[2]! << 8) | octets[3]!);
    body = dotted[1]!.endsWith("::") ? dotted[1]! : dotted[1]!.slice(0, -1);
  }
  const halves = body.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string) => (part ? part.split(":") : []).map((group) =>
    /^[0-9a-f]{1,4}$/.test(group) ? parseInt(group, 16) : Number.NaN);
  const head = parse(halves[0]!);
  const rest = halves.length === 2 ? parse(halves[1]!) : [];
  const fill = 8 - head.length - rest.length - tail.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return null;
  const groups = [...head, ...Array(Math.max(fill, 0)).fill(0), ...rest, ...tail];
  return groups.length === 8 && groups.every((group) => Number.isInteger(group)) ? groups : null;
}

/**
 * Refuses link-local and cloud-metadata hosts written as LITERALS in a URL the owner enters (a
 * usage-limit source, an ACP provider base URL, a peer link URL): 169.254.0.0/16 (also as an
 * IPv4-mapped or IPv4-compatible IPv6 address, hex or dotted), fe80::/10, the AWS IPv6 metadata
 * address, `metadata.goog`, and any name under the `internal` label. Every trailing root dot is
 * stripped first, so `name..` is judged as `name`. A DNS name that resolves to one of these is
 * not caught here; the engine's fetch is the real boundary, so this guard only stops the obvious
 * forms early.
 */
export function isLinkLocalOrMetadataHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  const linkLocalV4 = (octets: readonly number[] | null) => octets !== null && octets[0] === 169 && octets[1] === 254;
  if (linkLocalV4(ipv4Octets(lower))) return true;
  if (lower.includes(":")) {
    const groups = ipv6Groups(lower);
    if (!groups) return true;
    if ((groups[0]! & 0xffc0) === 0xfe80) return true;
    if (groups.join(":") === [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254].join(":")) return true;
    // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d) forms carry an IPv4 address.
    if (groups.slice(0, 5).every((group) => group === 0) && (groups[5] === 0xffff || groups[5] === 0)) {
      const [high, low] = [groups[6]!, groups[7]!];
      if (linkLocalV4([high >> 8, high & 0xff, low >> 8, low & 0xff])) return true;
    }
    return false;
  }
  return lower === "metadata.goog" || lower.split(".").pop() === "internal";
}

function safeUsageLimitSourceUrl(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048 || /[\x00-\x1f\x7f]/.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.username || parsed.password) {
    return null;
  }
  if (!parsed.hostname || isLinkLocalOrMetadataHost(parsed.hostname)) return null;
  return parsed.toString();
}

/**
 * A peer link address: http or https only, no credentials, query or fragment, and no link-local or
 * metadata literal. A DNS name that resolves to such an address is the engine fetch's boundary.
 */
export function safePeerLinkUrl(raw: unknown): string | null {
  const trimmed = safeTrimmedText(raw, 2048);
  if (!trimmed) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.username || parsed.password ||
      parsed.search || parsed.hash || trimmed.includes("@")) {
    return null;
  }
  if (!parsed.hostname || isLinkLocalOrMetadataHost(parsed.hostname)) return null;
  return parsed.toString();
}

/** The only device host a stock session may name. Remote, Expo and Simlock hosts stay closed. */
export const STOCK_LOCAL_DEVICE_HOST = "local";
const DEVICE_PLATFORMS = new Set(["ios", "android"]);
const DEVICE_APPEARANCES = new Set(["light", "dark"]);
const DEVICE_TEXT_SIZES = new Set(["small", "default", "large", "extra-large"]);
const DEVICE_TOGGLES = new Set([
  "reduceMotion", "increaseContrast", "reduceTransparency", "showBorders", "voiceOver", "networkEnabled",
]);
const DEVICE_LIQUID_GLASS = new Set(["clear", "tinted"]);
const DEVICE_COLOR_FILTERS = new Set(["none", "grayscale", "red-green", "green-red", "blue-yellow"]);
const DEVICE_ORIENTATIONS = new Set(["portrait", "landscape_left", "portrait_upside_down", "landscape_right"]);
const DEVICE_PERMISSIONS = new Set([
  "camera", "microphone", "photos", "contacts", "calendar", "reminders", "location", "notifications", "motion",
  "media-library", "faceid",
]);
const DEVICE_PERMISSION_DECISIONS = new Set(["grant", "revoke", "reset"]);
const PEER_LINK_ACCESS = new Set(["read-only", "approval-required", "auto-accept-edits", "auto", "full-access"]);
const STOCK_ENVIRONMENT_ID = /^[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$/;
const MAX_PEER_LINK_URLS = 8;
const MAX_DEVICE_PUSH_PAYLOAD = 4_096;
// A shorter code would match too much ordinary output once registered as a secret.
export const MIN_PEER_LINK_PAIRING_CODE = 8;

export function safeStockEnvironmentId(raw: unknown): string | null {
  return typeof raw === "string" && STOCK_ENVIRONMENT_ID.test(raw) ? raw : null;
}

/** `undefined` and `"local"` both pin the local host; any other host id is refused. */
function localDeviceHost(raw: unknown): boolean {
  return raw === undefined || raw === STOCK_LOCAL_DEVICE_HOST;
}

function safeDeviceId(raw: unknown): string | null {
  return safeTrimmedText(raw, 256);
}

function safeDeviceTarget(input: StockRecord): StockRecord | null {
  const deviceId = safeDeviceId(input.deviceId);
  return localDeviceHost(input.hostId) && deviceId ? { hostId: STOCK_LOCAL_DEVICE_HOST, deviceId } : null;
}

function safeOptionalBoolean(input: StockRecord, key: string, out: StockRecord): boolean {
  if (input[key] === undefined) return true;
  if (typeof input[key] !== "boolean") return false;
  out[key] = input[key];
  return true;
}

function safePeerLinkUrls(raw: unknown, min: number): string[] | null {
  if (!Array.isArray(raw) || raw.length < min || raw.length > MAX_PEER_LINK_URLS) return null;
  const urls: string[] = [];
  for (const entry of raw) {
    const url = safePeerLinkUrl(entry);
    if (!url) return null;
    urls.push(url);
  }
  return urls;
}

function safePairingCode(raw: unknown): string | null {
  const code = safeTrimmedText(raw, 512);
  return code && code.length >= MIN_PEER_LINK_PAIRING_CODE ? code : null;
}

function safeDeviceAction(input: StockRecord): StockRecord | null {
  const target = safeDeviceTarget(input);
  if (!target || typeof input.type !== "string") return null;
  const base = ["hostId", "deviceId", "type"];
  const withValue = (allowed: ReadonlySet<string>) =>
    onlyKeys(input, [...base, "value"]) && safeEnum(input.value, allowed) !== null
      ? { ...target, type: input.type, value: input.value } : null;
  switch (input.type) {
    case "setAppearance": return withValue(DEVICE_APPEARANCES);
    case "setTextSize": return withValue(DEVICE_TEXT_SIZES);
    case "setLiquidGlass": return withValue(DEVICE_LIQUID_GLASS);
    case "setColorFilter": return withValue(DEVICE_COLOR_FILTERS);
    case "setOrientation": return withValue(DEVICE_ORIENTATIONS);
    case "setToggle":
      return onlyKeys(input, [...base, "setting", "value"]) && safeEnum(input.setting, DEVICE_TOGGLES) !== null &&
        typeof input.value === "boolean"
        ? { ...target, type: input.type, setting: input.setting, value: input.value } : null;
    case "setLocation": {
      const { latitude, longitude } = input;
      return onlyKeys(input, [...base, "latitude", "longitude"]) &&
        typeof latitude === "number" && Number.isFinite(latitude) && latitude >= -90 && latitude <= 90 &&
        typeof longitude === "number" && Number.isFinite(longitude) && longitude >= -180 && longitude <= 180
        ? { ...target, type: input.type, latitude, longitude } : null;
    }
    case "clearLocation":
    case "shake":
      return onlyKeys(input, base) ? { ...target, type: input.type } : null;
    case "setPermission": {
      const appId = safeTrimmedText(input.appId, 256);
      return onlyKeys(input, [...base, "appId", "permission", "decision"]) && appId &&
        safeEnum(input.permission, DEVICE_PERMISSIONS) !== null &&
        safeEnum(input.decision, DEVICE_PERMISSION_DECISIONS) !== null
        ? { ...target, type: input.type, appId, permission: input.permission, decision: input.decision } : null;
    }
    case "openUrl": {
      const url = safeTrimmedText(input.url, 2048);
      return onlyKeys(input, [...base, "url"]) && url ? { ...target, type: input.type, url } : null;
    }
    case "launchApp":
    case "terminateApp": {
      const appId = safeTrimmedText(input.appId, 256);
      return onlyKeys(input, [...base, "appId"]) && appId ? { ...target, type: input.type, appId } : null;
    }
    case "sendPush": {
      const appId = safeTrimmedText(input.appId, 256);
      if (!onlyKeys(input, [...base, "appId", "payload"]) || !appId) return null;
      let payload: unknown;
      if (typeof input.payload === "string") {
        payload = input.payload;
      } else {
        const record = stockRecord(input.payload);
        if (!record || Object.getPrototypeOf(record) !== Object.prototype) return null;
        payload = record;
      }
      let encoded: string;
      try {
        encoded = JSON.stringify(payload);
      } catch {
        return null;
      }
      if (encoded.length > MAX_DEVICE_PUSH_PAYLOAD || encoded.includes("\\u0000")) return null;
      return { ...target, type: input.type, appId, payload: JSON.parse(encoded) as unknown };
    }
    default:
      return null;
  }
}

/**
 * Item 10B and Item 8 inputs. Every call is the local owner's own: devices pin the local host,
 * thread moves and link answers pin the bound thread, and peer link addresses pass the literal
 * link-local and metadata guard. Tool updates and host retries stay closed.
 */
function scopedDevicePeerInput(method: string, input: StockRecord, scope: StockBinding): StockRecord | null {
  if (!isLocalOwnerStockScope(scope)) return null;
  const hostScoped = isHostScopedStockBinding(scope);
  const boundThread = (raw: unknown) => !hostScoped && typeof raw === "string" && raw === scope.threadId;
  switch (method) {
    case "device.list": {
      if (!onlyKeys(input, ["inspectOnly"])) return null;
      const out: StockRecord = {};
      return safeOptionalBoolean(input, "inspectOnly", out) ? out : null;
    }
    case "subscribeDeviceState":
    case "peerLinks.list":
    case "peerLinks.names":
      return Object.keys(input).length === 0 ? {} : null;
    case "device.detail":
      return onlyKeys(input, ["hostId", "deviceId"]) ? safeDeviceTarget(input) : null;
    case "device.configure": {
      if (!onlyKeys(input, ["enabled", "agentAccessEnabled", "onboardingCompleted"]) || Object.keys(input).length === 0) {
        return null;
      }
      const out: StockRecord = {};
      return safeOptionalBoolean(input, "enabled", out) && safeOptionalBoolean(input, "agentAccessEnabled", out) &&
        safeOptionalBoolean(input, "onboardingCompleted", out) ? out : null;
    }
    case "device.open": {
      const target = safeDeviceTarget(input);
      if (!onlyKeys(input, ["threadId", "hostId", "deviceId", "platform", "boot"]) || !target ||
          !boundThread(input.threadId) || safeEnum(input.platform, DEVICE_PLATFORMS) === null) return null;
      const out: StockRecord = { threadId: scope.threadId, ...target, platform: input.platform };
      return safeOptionalBoolean(input, "boot", out) ? out : null;
    }
    case "device.close": {
      if (!onlyKeys(input, ["hostId", "threadId", "deviceId", "shutdown"]) || !localDeviceHost(input.hostId) ||
          !boundThread(input.threadId)) return null;
      const out: StockRecord = { hostId: STOCK_LOCAL_DEVICE_HOST, threadId: scope.threadId };
      if (input.deviceId !== undefined) {
        const deviceId = safeDeviceId(input.deviceId);
        if (!deviceId) return null;
        out.deviceId = deviceId;
      }
      return safeOptionalBoolean(input, "shutdown", out) ? out : null;
    }
    case "device.shutdown": {
      const target = safeDeviceTarget(input);
      return onlyKeys(input, ["hostId", "deviceId", "platform"]) && target &&
        safeEnum(input.platform, DEVICE_PLATFORMS) !== null ? { ...target, platform: input.platform } : null;
    }
    case "device.action":
      return safeDeviceAction(input);
    case "peerLinks.link": {
      if (!onlyKeys(input, ["url", "alternateUrls", "pairingCode", "access", "expectedEnvironmentId", "expectedLabel"])) {
        return null;
      }
      const url = safePeerLinkUrl(input.url);
      const pairingCode = safePairingCode(input.pairingCode);
      if (!url || !pairingCode || safeEnum(input.access, PEER_LINK_ACCESS) === null) return null;
      const out: StockRecord = { url, pairingCode, access: input.access };
      if (input.alternateUrls !== undefined) {
        const alternateUrls = safePeerLinkUrls(input.alternateUrls, 0);
        if (!alternateUrls) return null;
        out.alternateUrls = alternateUrls;
      }
      if (input.expectedEnvironmentId !== undefined) {
        const expected = safeStockEnvironmentId(input.expectedEnvironmentId);
        if (!expected) return null;
        out.expectedEnvironmentId = expected;
      }
      if (input.expectedLabel !== undefined) {
        const label = safeTrimmedText(input.expectedLabel, 256);
        if (!label) return null;
        out.expectedLabel = label;
      }
      return out;
    }
    case "peerLinks.unlink": {
      const environmentId = safeStockEnvironmentId(input.environmentId);
      return onlyKeys(input, ["environmentId"]) && environmentId ? { environmentId } : null;
    }
    case "peerLinks.answerRequest": {
      const turnItemId = safeEngineId(input.turnItemId);
      const answer = stockRecord(input.answer);
      if (!onlyKeys(input, ["threadId", "turnItemId", "answer"]) || !boundThread(input.threadId) || !turnItemId ||
          !answer) return null;
      const outer = { threadId: scope.threadId, turnItemId };
      if (answer.type === "decline") {
        return onlyKeys(answer, ["type"]) ? { ...outer, answer: { type: "decline" } } : null;
      }
      if (answer.type === "use-existing") {
        const environmentId = safeStockEnvironmentId(answer.environmentId);
        return onlyKeys(answer, ["type", "environmentId"]) && environmentId
          ? { ...outer, answer: { type: "use-existing", environmentId } } : null;
      }
      if (answer.type !== "link" ||
          !onlyKeys(answer, ["type", "environmentId", "label", "urls", "access", "pairingCode"])) return null;
      const urls = safePeerLinkUrls(answer.urls, 1);
      const pairingCode = safePairingCode(answer.pairingCode);
      if (!urls || !pairingCode || safeEnum(answer.access, PEER_LINK_ACCESS) === null) return null;
      const link: StockRecord = { type: "link", urls, access: answer.access, pairingCode };
      if (answer.environmentId !== undefined) {
        const environmentId = safeStockEnvironmentId(answer.environmentId);
        if (!environmentId) return null;
        link.environmentId = environmentId;
      }
      if (answer.label !== undefined) {
        const label = safeTrimmedText(answer.label, 256);
        if (!label) return null;
        link.label = label;
      }
      return { ...outer, answer: link };
    }
    case "threadHandoff.options":
    case "threadHandoff.adopt":
      return onlyKeys(input, ["threadId"]) && boundThread(input.threadId) ? { threadId: scope.threadId } : null;
    case "threadHandoff.start": {
      const environmentId = safeStockEnvironmentId(input.environmentId);
      if (!onlyKeys(input, ["threadId", "environmentId", "projectId", "turnItemId"]) || !boundThread(input.threadId) ||
          !environmentId) return null;
      const out: StockRecord = { threadId: scope.threadId, environmentId };
      if (input.projectId !== undefined) {
        const projectId = safeItemId(input.projectId);
        if (!projectId) return null;
        out.projectId = projectId;
      }
      if (input.turnItemId !== undefined) {
        const turnItemId = safeEngineId(input.turnItemId);
        if (!turnItemId) return null;
        out.turnItemId = turnItemId;
      }
      return out;
    }
    case "threadHandoff.cancel": {
      if (!onlyKeys(input, ["threadId", "turnItemId", "handoffId"]) || !boundThread(input.threadId)) return null;
      const out: StockRecord = { threadId: scope.threadId };
      if (input.turnItemId !== undefined) {
        const turnItemId = safeEngineId(input.turnItemId);
        if (!turnItemId) return null;
        out.turnItemId = turnItemId;
      }
      if (input.handoffId !== undefined) {
        const handoffId = safeTrimmedText(input.handoffId, 256);
        if (!handoffId) return null;
        out.handoffId = handoffId;
      }
      return out;
    }
    default:
      return null;
  }
}

/** Methods validated by `scopedDevicePeerInput`. */
export const STOCK_DEVICE_PEER_METHODS: ReadonlySet<string> = new Set([
  "device.list", "device.detail", "device.configure", "device.open", "device.close", "device.shutdown",
  "device.action", "subscribeDeviceState", "peerLinks.list", "peerLinks.names", "peerLinks.link",
  "peerLinks.unlink", "peerLinks.answerRequest", "threadHandoff.options", "threadHandoff.start",
  "threadHandoff.cancel", "threadHandoff.adopt",
]);

const LOCAL_OWNER_SETTINGS_PATCH_KEYS = new Set([
  "storageCleanup", "usageLimitSources", "enableDeviceSupport", "linkedEnvironmentsEnabled",
]);

/**
 * Validates a narrow local-owner `server.updateSettings` payload touching only `storageCleanup`,
 * `usageLimitSources` and the device and linked environment switches. Rejects unknown keys, secret
 * references, and metadata URLs. Simlock device hosts stay off: their switch is never admitted.
 */
export function scopedLocalOwnerSettingsPatch(raw: unknown): {
  readonly patch: StockRecord;
  readonly secrets: readonly string[];
} | null {
  if (!isPlainSettingsObject(raw)) return null;
  const topKeys = Object.keys(raw);
  if (
    !Object.hasOwn(raw, "patch") ||
    topKeys.some((k) => k !== "patch" && k !== "sparseResult" && k !== "settingsDefaultsDigest")
  ) {
    return null;
  }
  if (raw.sparseResult !== undefined && typeof raw.sparseResult !== "boolean") return null;
  if (raw.settingsDefaultsDigest !== undefined) {
    if (!safeUsageText(raw.settingsDefaultsDigest, 256)) return null;
  }
  const patch = raw.patch;
  if (!isPlainSettingsObject(patch)) return null;
  const patchKeys = Object.keys(patch);
  if (patchKeys.length === 0 || patchKeys.some((k) => !LOCAL_OWNER_SETTINGS_PATCH_KEYS.has(k))) {
    return null;
  }
  const out: StockRecord = {};
  const secrets: string[] = [];
  for (const key of ["enableDeviceSupport", "linkedEnvironmentsEnabled"] as const) {
    if (!Object.hasOwn(patch, key)) continue;
    if (typeof patch[key] !== "boolean") return null;
    out[key] = patch[key];
  }
  if (Object.hasOwn(patch, "storageCleanup")) {
    const storageCleanup = sanitizeStorageCleanupSettings(patch.storageCleanup);
    if (!storageCleanup || Object.keys(storageCleanup).length === 0) return null;
    out.storageCleanup = storageCleanup;
  }
  if (Object.hasOwn(patch, "usageLimitSources")) {
    const sources = patch.usageLimitSources;
    if (!isPlainSettingsObject(sources)) return null;
    const entries = Object.entries(sources);
    if (entries.length === 0 || entries.length > MAX_USAGE_LIMIT_SOURCES) return null;
    const safeSources: Record<string, StockRecord | null> = {};
    for (const [id, rawEntry] of entries) {
      if (!USAGE_LIMIT_SOURCE_ID_RE.test(id) || id in Object.prototype) return null;
      if (rawEntry === null) {
        safeSources[id] = null;
        continue;
      }
      if (!isPlainSettingsObject(rawEntry)) return null;
      const entryKeys = Object.keys(rawEntry);
      if (entryKeys.some((k) => k !== "kind" && k !== "label" && k !== "url" && k !== "managementKey" && k !== "enabled")) {
        return null;
      }
      if (typeof rawEntry.kind !== "string" || !USAGE_LIMIT_SOURCE_KINDS.has(rawEntry.kind)) return null;
      const url = safeUsageLimitSourceUrl(rawEntry.url);
      if (!url) return null;
      const safeEntry: StockRecord = { kind: rawEntry.kind, url };
      if (rawEntry.label !== undefined) {
        const label = safeUsageText(rawEntry.label, 128);
        if (!label) return null;
        safeEntry.label = label;
      }
      if (rawEntry.enabled !== undefined) {
        if (typeof rawEntry.enabled !== "boolean") return null;
        safeEntry.enabled = rawEntry.enabled;
      }
      if (rawEntry.managementKey !== undefined) {
        if (
          typeof rawEntry.managementKey !== "string" ||
          rawEntry.managementKey.length > MAX_MANAGEMENT_KEY_CHARS ||
          /[\x00-\x1f\x7f]/.test(rawEntry.managementKey)
        ) {
          return null;
        }
        const trimmedKey = rawEntry.managementKey.trim();
        // The projection always shows an empty key, so an empty one is an editor echo, not a clear:
        // it is left out so the engine keeps the stored key.
        if (trimmedKey.length > 0) {
          safeEntry.managementKey = trimmedKey;
          secrets.push(trimmedKey);
        }
      }
      safeSources[id] = safeEntry;
    }
    out.usageLimitSources = safeSources;
  }
  return { patch: out, secrets };
}

export function scopedRpcInput(
  method: string,
  raw: unknown,
  scope: StockBinding,
  hasAttachment: (id: string) => boolean,
  canonicalizePath?: (path: string) => string | null,
  resolvePrCursor?: (key: string, value: string) => { readonly key: string; readonly value: string } | null,
  familyHas?: (threadId: string) => boolean,
  hasMcpAppAttachment?: (id: string) => boolean,
): StockRecord | null {
  if (isHostScopedStockBinding(scope)) {
    if (!isAdmittedHostScopedStockBinding(scope) || !HOST_SCOPED_RPC_METHODS.has(method)) return null;
  }
  const disposition = stockDisposition("rpc", method);
  const input = stockRecord(raw);
  if (
    !input ||
    (disposition !== "scoped_read" &&
      disposition !== "scoped_stream" &&
      disposition !== "scoped_write" &&
      disposition !== "local_owner_write" &&
      disposition !== "local_owner_stream")
  ) {
    return null;
  }
  if (disposition === "scoped_write" && !isWritable(scope)) return null;
  if (disposition === "local_owner_write") {
    if (!isLocalOwnerStockScope(scope) || !isWritable(scope) || !scope.keyId) return null;
  }
  if (disposition === "local_owner_stream") {
    if (
      !isLocalOwnerStockScope(scope) ||
      !isWritable(scope) ||
      !scope.keyId ||
      stockDisposition("subscription", method) !== "local_owner_stream"
    ) {
      return null;
    }
  }
  const cwdFor = (rawCwd: unknown) => scopedWorkspaceCwd(rawCwd, scope, canonicalizePath);
  // The bound thread, or for the local owner a thread of its admitted subagent family.
  const familyThread = (raw: unknown): string | null => {
    if (isHostScopedStockBinding(scope) || typeof raw !== "string") return null;
    if (raw === scope.threadId) return raw;
    return isLocalOwnerStockScope(scope) && STOCK_THREAD_ID.test(raw) && familyHas?.(raw) === true ? raw : null;
  };
  switch (method) {
    case "orchestration.subscribeShell":
      return input.requestCompletionMarker === true ? { requestCompletionMarker: true } : {};
    case "subscribeServerConfig": {
      if (!isLocalOwnerStockScope(scope)) return {};
      const out: StockRecord = {};
      if (typeof input.usageLimitSources === "boolean") out.usageLimitSources = input.usageLimitSources;
      if (typeof input.hostPressure === "boolean") out.hostPressure = input.hostPressure;
      return out;
    }
    case "scheduledTasks.subscribe":
    case "server.probe":
    case "server.getConfig":
    case "server.getSettings":
      return {};
    case "server.getUsageSummary": {
      if (!isLocalOwnerStockScope(scope)) return null;
      const sinceDay = safeUsageDay(input.sinceDay);
      const untilDay = safeUsageDay(input.untilDay);
      const timeZone =
        typeof input.timeZone === "string" && USAGE_TIMEZONE_RE.test(input.timeZone.trim())
          ? input.timeZone.trim()
          : null;
      if (!sinceDay || !untilDay || sinceDay > untilDay || !timeZone) return null;
      const out: StockRecord = { sinceDay, untilDay, timeZone };
      if (input.resolution !== undefined) {
        if (typeof input.resolution !== "string" || !USAGE_RESOLUTIONS.has(input.resolution)) return null;
        out.resolution = input.resolution;
      }
      if (input.sinceTime !== undefined) {
        const sinceTime = safeUsageText(input.sinceTime, 64);
        if (!sinceTime) return null;
        out.sinceTime = sinceTime;
      }
      if (input.untilTime !== undefined) {
        const untilTime = safeUsageText(input.untilTime, 64);
        if (!untilTime) return null;
        out.untilTime = untilTime;
      }
      if (input.awaitRefresh !== undefined) {
        if (typeof input.awaitRefresh !== "boolean") return null;
        out.awaitRefresh = input.awaitRefresh;
      }
      if (input.provisional !== undefined) {
        if (typeof input.provisional !== "boolean") return null;
        out.provisional = input.provisional;
      }
      if (input.maxStaleMs !== undefined) {
        const maxStaleMs = safeBoundInt(input.maxStaleMs, 0, MAX_USAGE_STALE_MS);
        if (maxStaleMs === null) return null;
        out.maxStaleMs = maxStaleMs;
      }
      if (input.modelFilter !== undefined) {
        const modelFilter = safeUsageModelFilter(input.modelFilter);
        if (!modelFilter) return null;
        out.modelFilter = modelFilter;
      }
      if (input.ifRevision !== undefined) {
        const ifRevision = safeUsageText(input.ifRevision, 256);
        if (!ifRevision) return null;
        out.ifRevision = ifRevision;
      }
      return out;
    }
    case "server.getHostResources":
    case "server.getProcessDiagnostics":
    case "server.getTraceDiagnostics":
      return isLocalOwnerStockScope(scope) ? {} : null;
    case "server.getProcessResourceHistory":
    case "server.getResourceTelemetryHistory": {
      if (!isLocalOwnerStockScope(scope)) return null;
      const windowMs = safeBoundInt(input.windowMs, 0, MAX_RESOURCE_WINDOW_MS);
      const bucketMs = safeBoundInt(input.bucketMs, 1, MAX_RESOURCE_BUCKET_MS);
      if (windowMs === null || bucketMs === null) return null;
      const out: StockRecord = { windowMs, bucketMs };
      if (input.sinceTimestamp !== undefined) {
        const sinceTimestamp = safeBoundInt(input.sinceTimestamp, 0, Number.MAX_SAFE_INTEGER);
        if (sinceTimestamp === null) return null;
        out.sinceTimestamp = sinceTimestamp;
      }
      return out;
    }
    case "server.refreshUsageRates":
    case "server.retryResourceTelemetry":
    case "server.runStorageCleanup":
    case "server.reclaimDatabaseSpace":
    case "subscribeResourceTelemetry":
    case "server.getDatabaseStorage":
    case "server.getStorageCleanupReport":
      return {};
    case "server.signalProcess": {
      const keys = Object.keys(input);
      if (keys.length !== 3 || !Object.hasOwn(input, "pid") || !Object.hasOwn(input, "startTimeMs") || !Object.hasOwn(input, "signal")) {
        return null;
      }
      const pid = safeBoundInt(input.pid, 2, 2_147_483_647);
      const startTimeMs = safeBoundInt(input.startTimeMs, 0, Number.MAX_SAFE_INTEGER);
      const signal = typeof input.signal === "string" && PROCESS_SIGNALS.has(input.signal) ? input.signal : null;
      return pid !== null && startTimeMs !== null && signal ? { pid, startTimeMs, signal } : null;
    }
    case "server.refreshProviders": {
      const out: StockRecord = {};
      if (input.instanceId !== undefined) {
        const provider = allowedProvider(input.instanceId, scope);
        if (!provider) return null;
        out.instanceId = provider;
      }
      if (input.cwd !== undefined) {
        const cwd = cwdFor(input.cwd);
        if (!cwd) return null;
        out.cwd = cwd;
      }
      for (const flag of [
        "fresh", "refreshModels", "modelCatalogOnly", "limitsOnly",
        "workspaceSnapshotsOnDemand", "providerCatalogsOnDemand", "omitProviders", "machineCatalog",
      ]) {
        if (typeof input[flag] === "boolean") out[flag] = input[flag];
      }
      return out;
    }
    case "server.getProviderRuntimeModeLimits": {
      const instanceId = allowedProvider(input.instanceId, scope);
      const cwd = cwdFor(input.cwd);
      return instanceId && cwd ? { instanceId, cwd } : null;
    }
    case "orchestration.subscribeThread":
      return input.threadId === scope.threadId
        ? {
            threadId: scope.threadId,
            ...(input.requestCompletionMarker === true ? { requestCompletionMarker: true } : {}),
            ...(input.acceptTextDeltas === true ? { acceptTextDeltas: true } : {}),
          }
        : null;
    case "orchestration.getThreadProjection":
    case "orchestration.getThreadFamily":
    case "orchestration.subscribePromptSuggestion":
    case "subscribeWorktreeSetup":
      return input.threadId === scope.threadId ? { threadId: scope.threadId } : null;
    case "orchestration.forceStopThread": {
      if (input.threadId !== scope.threadId) return null;
      if (input.runId !== undefined && !safeEngineId(input.runId)) return null;
      return { threadId: scope.threadId, ...(typeof input.runId === "string" ? { runId: input.runId } : {}) };
    }
    case "orchestration.getFullThreadDiff": {
      const toTurnCount = safeBoundInt(input.toTurnCount, 0, 100_000);
      if (input.threadId !== scope.threadId || toTurnCount === null) return null;
      return {
        threadId: scope.threadId,
        toTurnCount,
        ...(typeof input.ignoreWhitespace === "boolean" ? { ignoreWhitespace: input.ignoreWhitespace } : {}),
      };
    }
    case "orchestration.getTurnDiff": {
      const fromTurnCount = safeBoundInt(input.fromTurnCount, 0, 100_000);
      const toTurnCount = safeBoundInt(input.toTurnCount, 0, 100_000);
      if (input.threadId !== scope.threadId || fromTurnCount === null || toTurnCount === null || fromTurnCount > toTurnCount) {
        return null;
      }
      return {
        threadId: scope.threadId,
        fromTurnCount,
        toTurnCount,
        ...(typeof input.ignoreWhitespace === "boolean" ? { ignoreWhitespace: input.ignoreWhitespace } : {}),
      };
    }
    case "orchestration.getTurnItem": {
      const itemId = safeEngineId(input.itemId);
      if (input.threadId !== scope.threadId || !itemId) return null;
      const revision = typeof input.revision === "string" && input.revision.length <= 128 && !/[\x00-\x1f\x7f]/.test(input.revision)
        ? input.revision : undefined;
      return { threadId: scope.threadId, itemId, ...(revision !== undefined ? { revision } : {}) };
    }
    case "orchestration.subscribeCommandOutput": {
      const itemId = safeEngineId(input.itemId);
      return input.threadId === scope.threadId && itemId ? { threadId: scope.threadId, itemId } : null;
    }
    case "orchestration.searchThread":
      return input.threadId === scope.threadId && typeof input.query === "string" && input.query.length > 0 &&
        input.query.length <= 200 ? { threadId: scope.threadId, query: input.query,
          index: typeof input.index === "number" && Number.isSafeInteger(input.index) && input.index >= 0 ? input.index : 0 }
        : null;
    case "orchestration.searchThreads": {
      if (isHostScopedStockBinding(scope) || typeof input.query !== "string") return null;
      const query = input.query.trim();
      if (query.length < 2 || query.length > 200 || /[\x00-\x1f\x7f]/.test(query)) return null;
      const limit = input.limit === undefined ? undefined : safeBoundInt(input.limit, 1, 50);
      if (limit === null || (input.titlesOnly !== undefined && typeof input.titlesOnly !== "boolean")) return null;
      return {
        query, projectIds: [scope.projectId],
        ...(limit !== undefined ? { limit } : {}),
        ...(input.titlesOnly === true ? { titlesOnly: true } : {}),
      };
    }
    case "orchestration.getOlderSettledThreads": {
      if (isHostScopedStockBinding(scope)) return null;
      const before = stockRecord(input.before);
      const settledAt = safeIsoTimestamp(before?.settledAt);
      const limit = safeBoundInt(input.limit, 0, 50);
      if (!before || !settledAt || limit === null) return null;
      if (before.threadId !== undefined && (typeof before.threadId !== "string" || !STOCK_THREAD_ID.test(before.threadId))) {
        return null;
      }
      // compactShell and compactIds are never forwarded: the reply is filtered as expanded rows.
      return {
        before: { settledAt, ...(typeof before.threadId === "string" ? { threadId: before.threadId } : {}) },
        projectIds: [scope.projectId], limit,
      };
    }
    case "orchestration.getArchivedShellSnapshot":
      return isHostScopedStockBinding(scope) ? null : {};
    case "orchestration.getNativeChildWork": {
      const threadId = familyThread(input.threadId);
      return threadId ? { threadId } : null;
    }
    case "orchestration.getWorkflowScript": {
      const threadId = familyThread(input.threadId);
      const scriptPath = typeof input.scriptPath === "string" && input.scriptPath === input.scriptPath.trim()
        ? safeRelPath(input.scriptPath, false) : null;
      return threadId && scriptPath ? { threadId, scriptPath } : null;
    }
    case "orchestration.stopWorkflow": {
      const threadId = familyThread(input.threadId);
      const subagentId = safeEngineId(input.subagentId);
      return threadId && subagentId ? { threadId, subagentId } : null;
    }
    case "workflows.subscribe":
    case "workflows.counts":
      if (!isAdmittedHostScopedStockBinding(scope)) return null;
      return input.changes === true ? { changes: true } : {};
    case "workflows.getDefinition":
      return isAdmittedHostScopedStockBinding(scope) ? {} : null;
    case "workflows.get":
    case "workflows.resume": {
      if (!isAdmittedHostScopedStockBinding(scope)) return null;
      const runId = safeEngineId(input.runId);
      return runId ? { runId } : null;
    }
    case "workflows.about": {
      // Issue and pull request refs carry engine project ids, so only the subject address is matched.
      if (!isAdmittedHostScopedStockBinding(scope)) return null;
      const subject = workflowText(input.subject, 2048);
      return subject ? { subject } : null;
    }
    case "workflows.answer": {
      if (!isAdmittedHostScopedStockBinding(scope)) return null;
      const runId = safeEngineId(input.runId);
      const name = workflowText(input.name, 255);
      const choice = workflowText(input.choice, 4096);
      if (!runId || !name || !choice) return null;
      if (input.reason === undefined) return { runId, name, choice };
      const reason = workflowText(input.reason, 64_000, true);
      return reason !== null ? { runId, name, choice, reason } : null;
    }
    case "workflows.cancel": {
      if (!isAdmittedHostScopedStockBinding(scope)) return null;
      const runId = safeEngineId(input.runId);
      if (!runId) return null;
      if (input.reason === undefined) return { runId };
      const reason = workflowText(input.reason, 64_000, true);
      return reason !== null ? { runId, reason } : null;
    }
    case "agentFeedback.answerRequest": {
      const turnItemId = safeEngineId(input.turnItemId);
      if (input.threadId !== scope.threadId || !turnItemId ||
          (input.answer !== "send" && input.answer !== "decline")) return null;
      return {
        threadId: scope.threadId, turnItemId, answer: input.answer,
        ...(typeof input.includeConversation === "boolean" ? { includeConversation: input.includeConversation } : {}),
      };
    }
    case "secrets.answerRequest": {
      const turnItemId = safeEngineId(input.turnItemId);
      const answer = stockRecord(input.answer);
      if (input.threadId !== scope.threadId || !turnItemId || !answer) return null;
      if (answer.type === "decline") {
        return { threadId: scope.threadId, turnItemId, answer: { type: "decline" } };
      }
      if (answer.type === "save") {
        if (typeof answer.secret === "string" && answer.secret.trim().length > 0 && answer.secret.length <= 16_384) {
          return { threadId: scope.threadId, turnItemId, answer: { type: "save", secret: answer.secret.trim() } };
        }
        const values = stockRecord(answer.values);
        if (values) {
          const entries = Object.entries(values);
          if (entries.length === 0 || entries.length > 32) return null;
          const safeValues: Record<string, string> = {};
          for (const [k, v] of entries) {
            if (!k || k.length > 128 || k in Object.prototype || /[\x00-\x1f\x7f]/.test(k) ||
                typeof v !== "string" || !v.trim() || v.length > 16_384) return null;
            safeValues[k] = v.trim();
          }
          return { threadId: scope.threadId, turnItemId, answer: { type: "save", values: safeValues } };
        }
      }
      return null;
    }
    case "assets.createUrl": {
      const asset = stockRecord(input.resource);
      if (!asset || isHostScopedStockBinding(scope)) return null;
      const disposition = safeAssetDisposition(asset.disposition);
      if (disposition === null) return null;
      if (asset._tag === "attachment") {
        if (asset.renderIntent !== undefined || asset.mcpAppDocumentId !== undefined) {
          // An MCP App document: only an app the bound thread's own tool call produced, for its
          // local owner, under a fresh document id. Any other render intent is refused.
          if (asset.renderIntent !== "mcp-app" || !isLocalOwnerStockScope(scope) ||
              typeof asset.attachmentId !== "string" || hasMcpAppAttachment?.(asset.attachmentId) !== true ||
              typeof asset.mcpAppDocumentId !== "string" || !MCP_APP_DOCUMENT_ID.test(asset.mcpAppDocumentId) ||
              !exactStockKeys(asset, ["_tag", "attachmentId", "renderIntent", "mcpAppDocumentId"])) return null;
          return {
            resource: {
              _tag: "attachment", attachmentId: asset.attachmentId,
              renderIntent: "mcp-app", mcpAppDocumentId: asset.mcpAppDocumentId,
            },
          };
        }
        if (typeof asset.attachmentId !== "string" || !hasAttachment(asset.attachmentId)) return null;
        const mimeType = safeAssetMimeType(asset.mimeType);
        const fileName = safeAssetFileName(asset.fileName);
        if (mimeType === null || fileName === null) return null;
        return {
          resource: {
            _tag: "attachment",
            attachmentId: asset.attachmentId,
            ...(fileName ? { fileName } : {}),
            ...(mimeType ? { mimeType } : {}),
            ...(disposition ? { disposition } : {}),
          },
        };
      }
      if (asset._tag === "workspace-file") {
        const path = scopedWorkspaceAssetPath(asset.path, scope, canonicalizePath);
        if (asset.threadId !== scope.threadId || !path) return null;
        return {
          resource: {
            _tag: "workspace-file",
            threadId: scope.threadId,
            path,
            ...(disposition ? { disposition } : {}),
          },
        };
      }
      if (asset._tag === "draft-workspace-file") {
        const cwd = cwdFor(asset.cwd);
        const path = scopedWorkspaceAssetPath(asset.path, scope, canonicalizePath);
        if (!cwd || !path) return null;
        return {
          resource: {
            _tag: "draft-workspace-file",
            cwd,
            path,
            ...(disposition ? { disposition } : {}),
          },
        };
      }
      if (asset._tag === "media-file") {
        const path = scopedWorkspaceAssetPath(asset.path, scope, canonicalizePath);
        if (asset.threadId !== scope.threadId || !path) return null;
        if (asset.hostOnly !== undefined && asset.hostOnly !== true) return null;
        return {
          resource: {
            _tag: "media-file",
            threadId: scope.threadId,
            path,
            ...(disposition ? { disposition } : {}),
            ...(asset.hostOnly === true ? { hostOnly: true } : {}),
          },
        };
      }
      return null;
    }
    case "projects.listEntries": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      if (input.directoryPath === undefined) return { cwd };
      const directoryPath = safeRelPath(input.directoryPath, true);
      return directoryPath !== null ? { cwd, directoryPath } : null;
    }
    case "projects.searchEntries": {
      const cwd = cwdFor(input.cwd);
      const limit = safeBoundInt(input.limit, 1, 200);
      if (!cwd || limit === null || typeof input.query !== "string" || input.query.length > 256 ||
          /[\x00-\x1f\x7f]/.test(input.query)) return null;
      const kind = input.kind === "file" || input.kind === "directory" ? input.kind : undefined;
      if (input.kind !== undefined && !kind) return null;
      return {
        cwd, query: input.query.trim(), limit,
        ...(kind ? { kind } : {}),
        ...(typeof input.imageOnly === "boolean" ? { imageOnly: input.imageOnly } : {}),
      };
    }
    case "projects.readFile": {
      const cwd = cwdFor(input.cwd);
      const relativePath = safeRelPath(input.relativePath, false);
      if (!cwd || !relativePath) return null;
      return {
        cwd, relativePath,
        ...(typeof input.allowMissing === "boolean" ? { allowMissing: input.allowMissing } : {}),
      };
    }
    case "projects.searchContents": {
      const cwd = cwdFor(input.cwd);
      const limit = safeBoundInt(input.limit, 1, 500);
      if (!cwd || limit === null || typeof input.query !== "string" || input.query.length === 0 ||
          input.query.length > 256 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(input.query) ||
          typeof input.caseSensitive !== "boolean" || typeof input.wholeWord !== "boolean" ||
          typeof input.useRegex !== "boolean") return null;
      return {
        cwd, query: input.query, limit,
        caseSensitive: input.caseSensitive, wholeWord: input.wholeWord, useRegex: input.useRegex,
      };
    }
    case "projects.listIgnoredFiles": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      if (input.query === undefined) return { cwd };
      if (typeof input.query !== "string" || input.query.length > 256 || /[\x00-\x1f\x7f]/.test(input.query)) return null;
      return { cwd, query: input.query.trim() };
    }
    case "review.getBranchCommits": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      if (input.baseRef === undefined) return { cwd };
      const baseRef = safeGitRef(input.baseRef);
      return baseRef ? { cwd, baseRef } : null;
    }
    case "review.getDiffPreview": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      const out: StockRecord = { cwd };
      if (input.baseRef !== undefined) {
        const baseRef = safeGitRef(input.baseRef);
        if (!baseRef) return null;
        out.baseRef = baseRef;
      }
      if (input.mergeBase !== undefined) {
        if (typeof input.mergeBase !== "string" || !/^(?:[0-9a-f]{40}|[0-9a-f]{64}|HEAD)$/.test(input.mergeBase)) return null;
        out.mergeBase = input.mergeBase;
      }
      if (input.commitSha !== undefined) {
        if (typeof input.commitSha !== "string" || !/^[0-9a-f]{7,64}$/.test(input.commitSha)) return null;
        out.commitSha = input.commitSha;
      }
      if (input.sourceKind !== undefined) {
        if (input.sourceKind !== "working-tree" && input.sourceKind !== "branch-range") return null;
        out.sourceKind = input.sourceKind;
      }
      if (input.completionToken !== undefined) {
        if (typeof input.completionToken !== "string" || input.completionToken.length > 1024 ||
            /[\x00-\x1f\x7f]/.test(input.completionToken)) return null;
        out.completionToken = input.completionToken;
      }
      for (const flag of ["ignoreWhitespace", "trackedOnly", "completionDelta", "includeFileFingerprints", "metadataOnly"]) {
        if (typeof input[flag] === "boolean") out[flag] = input[flag];
      }
      if (input.file !== undefined) {
        const file = stockRecord(input.file);
        const path = safeRelPath(file?.path, false);
        const previousPath = file?.previousPath === null ? null : safeRelPath(file?.previousPath, false);
        if (!file || !path || (file.previousPath !== null && !previousPath) ||
            typeof file.sourceKind !== "string" || !REVIEW_SOURCE_KINDS.has(file.sourceKind)) return null;
        if (file.changeType !== undefined && (typeof file.changeType !== "string" || !REVIEW_CHANGE_TYPES.has(file.changeType))) {
          return null;
        }
        out.file = {
          path, previousPath, sourceKind: file.sourceKind,
          ...(typeof file.changeType === "string" ? { changeType: file.changeType } : {}),
        };
      }
      return out;
    }
    case "review.getDiffFileContents": {
      const cwd = cwdFor(input.cwd);
      const oldPath = safeRelPath(input.oldPath, false);
      const newPath = safeRelPath(input.newPath, false);
      const baseRef = input.baseRef === null ? null : safeGitRef(input.baseRef);
      const headRef = input.headRef === null ? null : safeGitRef(input.headRef);
      if (!cwd || !oldPath || !newPath ||
          (input.baseRef !== null && !baseRef) || (input.headRef !== null && !headRef) ||
          typeof input.sourceKind !== "string" || !REVIEW_SOURCE_KINDS.has(input.sourceKind) ||
          typeof input.changeType !== "string" || !REVIEW_CHANGE_TYPES.has(input.changeType)) return null;
      return { cwd, sourceKind: input.sourceKind, changeType: input.changeType, baseRef, headRef, oldPath, newPath };
    }
    case "vcs.listRefs": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      const out: StockRecord = { cwd };
      if (input.query !== undefined) {
        if (typeof input.query !== "string" || input.query.length > 256 || /[\x00-\x1f\x7f]/.test(input.query)) return null;
        out.query = input.query;
      }
      if (input.cursor !== undefined) {
        const cursor = safeBoundInt(input.cursor, 0, 100_000);
        if (cursor === null) return null;
        out.cursor = cursor;
      }
      if (input.limit !== undefined) {
        const limit = safeBoundInt(input.limit, 1, 200);
        if (limit === null) return null;
        out.limit = limit;
      }
      if (input.refKind !== undefined) {
        if (input.refKind !== "all" && input.refKind !== "local" && input.refKind !== "remote") return null;
        out.refKind = input.refKind;
      }
      if (typeof input.includeMatchingRemoteRefs === "boolean") out.includeMatchingRemoteRefs = input.includeMatchingRemoteRefs;
      if (typeof input.refresh === "boolean") out.refresh = input.refresh;
      return out;
    }
    case "vcs.refreshBranch":
    case "vcs.pull":
    case "subscribeVcsBranch": {
      const cwd = cwdFor(input.cwd);
      return cwd ? { cwd } : null;
    }
    case "vcs.refreshStatus": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      return {
        cwd,
        ...(typeof input.localOnly === "boolean" ? { localOnly: input.localOnly } : {}),
        ...(typeof input.omitResult === "boolean" ? { omitResult: input.omitResult } : {}),
      };
    }
    case "subscribeVcsStatus": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      return {
        cwd,
        ...(typeof input.includeRemote === "boolean" ? { includeRemote: input.includeRemote } : {}),
        ...(typeof input.omitWorkingTreeFiles === "boolean" ? { omitWorkingTreeFiles: input.omitWorkingTreeFiles } : {}),
      };
    }
    case "vcs.createRef": {
      const cwd = cwdFor(input.cwd);
      const refName = safeGitRef(input.refName);
      if (!cwd || !refName) return null;
      return { cwd, refName, ...(typeof input.switchRef === "boolean" ? { switchRef: input.switchRef } : {}) };
    }
    case "vcs.switchRef": {
      const cwd = cwdFor(input.cwd);
      const refName = safeGitRef(input.refName);
      return cwd && refName ? { cwd, refName } : null;
    }
    case "vcs.init": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      if (input.kind !== undefined && input.kind !== "git" && input.kind !== "jj") return null;
      return { cwd, ...(input.kind ? { kind: input.kind } : {}) };
    }
    case "git.runStackedAction": {
      if (!isWritable(scope)) return null;
      const cwd = cwdFor(input.cwd);
      const actionId = safeItemId(input.actionId);
      if (!cwd || !actionId || typeof input.action !== "string" || !GIT_STACKED_ACTIONS.has(input.action)) return null;
      if (input.threadId !== undefined && input.threadId !== scope.threadId) return null;
      if (input.projectId !== undefined && input.projectId !== scope.projectId) return null;
      const out: StockRecord = { actionId, cwd, action: input.action, threadId: scope.threadId, projectId: scope.projectId };
      if (input.commitMessage !== undefined) {
        if (typeof input.commitMessage !== "string" || !input.commitMessage.trim() || input.commitMessage.length > 10_000) return null;
        out.commitMessage = input.commitMessage.trim();
      }
      if (typeof input.featureBranch === "boolean") out.featureBranch = input.featureBranch;
      if (input.expectedBranch !== undefined) {
        const expectedBranch = safeGitRef(input.expectedBranch);
        if (!expectedBranch) return null;
        out.expectedBranch = expectedBranch;
      }
      if (input.filePaths !== undefined) {
        if (!Array.isArray(input.filePaths) || input.filePaths.length === 0 || input.filePaths.length > 500) return null;
        const safePaths: string[] = [];
        for (const p of input.filePaths) {
          const safe = safeRelPath(p, false);
          if (!safe) return null;
          safePaths.push(safe);
        }
        out.filePaths = safePaths;
      }
      return out;
    }
    case "subscribeTerminalMetadata":
      return scope.allowTerminal === true ? {} : null;
    case "terminal.open": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      const terminalId = safeTerminalId(input.terminalId);
      const cwd = cwdFor(input.cwd);
      const worktreePath = input.worktreePath === undefined || input.worktreePath === null
        ? null : cwdFor(input.worktreePath);
      if (input.threadId !== scope.threadId || !terminalId || !cwd ||
          (input.worktreePath !== undefined && input.worktreePath !== null && !worktreePath)) return null;
      const cols = input.cols === undefined ? undefined : safeBoundInt(input.cols, 1, 1000);
      const rows = input.rows === undefined ? undefined : safeBoundInt(input.rows, 1, 500);
      if ((input.cols !== undefined && cols === null) || (input.rows !== undefined && rows === null)) return null;
      return {
        threadId: scope.threadId, terminalId, cwd, worktreePath,
        env: pinnedTerminalEnv(scope, worktreePath),
        ...(cols !== null && cols !== undefined ? { cols } : {}),
        ...(rows !== null && rows !== undefined ? { rows } : {}),
        ...(typeof input.stopOnSettle === "boolean" ? { stopOnSettle: input.stopOnSettle } : {}),
      };
    }
    case "terminal.attach": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      const terminalId = safeTerminalId(input.terminalId);
      if (input.threadId !== scope.threadId || !terminalId) return null;
      const cwd = input.cwd === undefined ? scope.workspaceRoot ?? null : cwdFor(input.cwd);
      if (!cwd) return null;
      const worktreePath = input.worktreePath === undefined || input.worktreePath === null
        ? null : cwdFor(input.worktreePath);
      if (input.worktreePath !== undefined && input.worktreePath !== null && !worktreePath) return null;
      const cols = input.cols === undefined ? undefined : safeBoundInt(input.cols, 1, 1000);
      const rows = input.rows === undefined ? undefined : safeBoundInt(input.rows, 1, 500);
      const maxHistoryBytes = input.maxHistoryBytes === undefined ? undefined : safeBoundInt(input.maxHistoryBytes, 0, 512 * 1024);
      const afterSequence = input.afterSequence === undefined ? undefined : safeBoundInt(input.afterSequence, 0, Number.MAX_SAFE_INTEGER);
      if ((input.cols !== undefined && cols === null) || (input.rows !== undefined && rows === null) ||
          (input.maxHistoryBytes !== undefined && maxHistoryBytes === null) ||
          (input.afterSequence !== undefined && afterSequence === null)) return null;
      const sessionGeneration = typeof input.sessionGeneration === "string" && safeItemId(input.sessionGeneration)
        ? input.sessionGeneration : undefined;
      return {
        threadId: scope.threadId, terminalId, cwd, worktreePath,
        env: pinnedTerminalEnv(scope, worktreePath),
        ...(cols !== null && cols !== undefined ? { cols } : {}),
        ...(rows !== null && rows !== undefined ? { rows } : {}),
        ...(maxHistoryBytes !== null && maxHistoryBytes !== undefined ? { maxHistoryBytes } : {}),
        ...(afterSequence !== null && afterSequence !== undefined ? { afterSequence } : {}),
        ...(sessionGeneration ? { sessionGeneration } : {}),
        ...(typeof input.supportsSnapshotSequenceState === "boolean" ? { supportsSnapshotSequenceState: input.supportsSnapshotSequenceState } : {}),
        ...(typeof input.stopOnSettle === "boolean" ? { stopOnSettle: input.stopOnSettle } : {}),
        ...(typeof input.restartIfNotRunning === "boolean" ? { restartIfNotRunning: input.restartIfNotRunning } : {}),
        ...(typeof input.resume === "boolean" ? { resume: input.resume } : {}),
      };
    }
    case "terminal.observe": {
      if (scope.allowTerminal !== true) return null;
      const terminalId = safeTerminalId(input.terminalId);
      if (input.threadId !== scope.threadId || !terminalId) return null;
      const maxHistoryBytes = input.maxHistoryBytes === undefined ? undefined : safeBoundInt(input.maxHistoryBytes, 0, 512 * 1024);
      const afterSequence = input.afterSequence === undefined ? undefined : safeBoundInt(input.afterSequence, 0, Number.MAX_SAFE_INTEGER);
      if ((input.maxHistoryBytes !== undefined && maxHistoryBytes === null) ||
          (input.afterSequence !== undefined && afterSequence === null)) return null;
      const sessionGeneration = typeof input.sessionGeneration === "string" && safeItemId(input.sessionGeneration)
        ? input.sessionGeneration : undefined;
      return {
        threadId: scope.threadId, terminalId,
        ...(maxHistoryBytes !== null && maxHistoryBytes !== undefined ? { maxHistoryBytes } : {}),
        ...(afterSequence !== null && afterSequence !== undefined ? { afterSequence } : {}),
        ...(sessionGeneration ? { sessionGeneration } : {}),
        ...(typeof input.supportsSnapshotSequenceState === "boolean" ? { supportsSnapshotSequenceState: input.supportsSnapshotSequenceState } : {}),
      };
    }
    case "terminal.write": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      const terminalId = safeTerminalId(input.terminalId);
      if (input.threadId !== scope.threadId || !terminalId || typeof input.data !== "string" || input.data.length > 65_536) return null;
      const out: StockRecord = { threadId: scope.threadId, terminalId, data: input.data };
      if (input.bracketedPaste === "start" || input.bracketedPaste === "continue" ||
          input.bracketedPaste === "end" || input.bracketedPaste === "abort") out.bracketedPaste = input.bracketedPaste;
      if (input.plainWrite === "start" || input.plainWrite === "continue" ||
          input.plainWrite === "end" || input.plainWrite === "abort") out.plainWrite = input.plainWrite;
      if (typeof input.binary === "boolean") out.binary = input.binary;
      if (typeof input.reply === "boolean") out.reply = input.reply;
      const expectedPid = input.expectedPid === undefined ? undefined : safeBoundInt(input.expectedPid, 1, 2_147_483_647);
      if (input.expectedPid !== undefined && expectedPid === null) return null;
      if (expectedPid !== null && expectedPid !== undefined) out.expectedPid = expectedPid;
      return out;
    }
    case "terminal.resize": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      const terminalId = safeTerminalId(input.terminalId);
      const cols = safeBoundInt(input.cols, 1, 1000);
      const rows = safeBoundInt(input.rows, 1, 500);
      return input.threadId === scope.threadId && terminalId && cols !== null && rows !== null
        ? { threadId: scope.threadId, terminalId, cols, rows } : null;
    }
    case "terminal.clear": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      const terminalId = safeTerminalId(input.terminalId);
      return input.threadId === scope.threadId && terminalId ? { threadId: scope.threadId, terminalId } : null;
    }
    case "terminal.close": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      if (input.threadId !== scope.threadId) return null;
      const terminalId = input.terminalId === undefined ? undefined : safeTerminalId(input.terminalId);
      if (input.terminalId !== undefined && !terminalId) return null;
      return {
        threadId: scope.threadId,
        ...(terminalId ? { terminalId } : {}),
        ...(typeof input.deleteHistory === "boolean" ? { deleteHistory: input.deleteHistory } : {}),
      };
    }
    case "mcpApps.callTool":
    case "mcpApps.toolInfo":
    case "mcpApps.readResource":
    case "mcpApps.updateModelContext": {
      // An app runs on the bound thread's own session: only its local owner may drive it.
      if (!isLocalOwnerStockScope(scope) || isHostScopedStockBinding(scope)) return null;
      const target = { threadId: scope.threadId, itemId: safeEngineId(input.itemId) };
      if (input.threadId !== scope.threadId || !target.itemId) return null;
      if (method === "mcpApps.callTool") {
        if (!exactStockKeys(input, ["threadId", "itemId", "name", "arguments"])) return null;
        const name = safeMcpToolName(input.name);
        const args = boundedStockRecord(input.arguments);
        return name && args ? { ...target, name, arguments: args } : null;
      }
      if (method === "mcpApps.toolInfo") {
        if (!exactStockKeys(input, ["threadId", "itemId", "name"])) return null;
        const name = safeMcpToolName(input.name);
        return name ? { ...target, name } : null;
      }
      if (method === "mcpApps.readResource") {
        if (!exactStockKeys(input, ["threadId", "itemId", "uri"])) return null;
        const uri = typeof input.uri === "string" && input.uri.length <= MAX_MCP_APP_URI &&
          input.uri.startsWith("ui://") && input.uri === input.uri.trim() && !/[\x00-\x1f\x7f]/.test(input.uri)
          ? input.uri : null;
        return uri ? { ...target, uri } : null;
      }
      if (!exactStockKeys(input, ["threadId", "itemId", "conversationThreadId"], ["content", "structuredContent"]) ||
          input.conversationThreadId !== scope.threadId) return null;
      const content = input.content === undefined ? undefined
        : Array.isArray(input.content) && input.content.length <= MAX_MCP_APP_CONTENT ? boundedStockValue(input.content) : null;
      const structured = input.structuredContent === undefined ? undefined : boundedStockRecord(input.structuredContent);
      if (content === null || structured === null) return null;
      return {
        ...target, conversationThreadId: scope.threadId,
        ...(content !== undefined ? { content } : {}),
        ...(structured !== undefined ? { structuredContent: structured } : {}),
      };
    }
    case "tools.list":
      // What the bound thread's sessions get; the project-wide form is not offered.
      if (!isLocalOwnerStockScope(scope) || isHostScopedStockBinding(scope) ||
          !exactStockKeys(input, ["threadId"]) || input.threadId !== scope.threadId) return null;
      return { threadId: scope.threadId };
    case "mcpGateway.servers":
    case "mcpGateway.serverIcons":
      // The environment's own servers: only the admitted local owner host binding owns that list.
      return isAdmittedHostScopedStockBinding(scope) && exactStockKeys(input, []) ? {} : null;
    case "server.searchAcpRegistry": {
      if (!isLocalOwnerStockScope(scope) || isHostScopedStockBinding(scope) ||
          !exactStockKeys(input, ["query"], ["limit"])) return null;
      const query = typeof input.query === "string" && input.query.length <= 120 && !/[\x00-\x1f\x7f]/.test(input.query)
        ? input.query.trim() : null;
      const limit = input.limit === undefined ? undefined : safeBoundInt(input.limit, 1, 512);
      if (query === null || limit === null) return null;
      return { query, ...(limit !== undefined ? { limit } : {}) };
    }
    case "server.listAcpRegistryProviders":
    case "server.listAcpRegistrySessions": {
      // An ACP instance must be on the binding's provider allowlist, and only the bound project.
      if (!isLocalOwnerStockScope(scope) || isHostScopedStockBinding(scope) || !scope.allowedProviders?.length) return null;
      const instanceId = typeof input.instanceId === "string" && scope.allowedProviders.includes(input.instanceId)
        ? input.instanceId : null;
      if (!instanceId || input.projectId !== scope.projectId) return null;
      const target = { instanceId, projectId: scope.projectId };
      if (method === "server.listAcpRegistryProviders") return exactStockKeys(input, ["instanceId", "projectId"]) ? target : null;
      if (!exactStockKeys(input, ["instanceId", "projectId"], ["cursor"])) return null;
      if (input.cursor === undefined) return target;
      return typeof input.cursor === "string" && input.cursor.length <= MAX_ACP_CURSOR && !/[\x00-\x1f\x7f]/.test(input.cursor)
        ? { ...target, cursor: input.cursor } : null;
    }
    case "pullRequests.list": {
      if (!isLocalOwnerStockScope(scope)) return null;
      if (typeof input.state !== "string" || !PR_LIST_STATES.has(input.state)) return null;
      if (input.projectId !== undefined && input.projectId !== scope.projectId) return null;
      if (input.projectIds !== undefined) {
        if (!Array.isArray(input.projectIds) || input.projectIds.length === 0 ||
            input.projectIds.some((id) => id !== scope.projectId)) return null;
      }
      const out: StockRecord = { state: input.state, projectId: scope.projectId, projectIds: [scope.projectId] };
      if (input.involvement !== undefined) {
        if (typeof input.involvement !== "string" || !PR_INVOLVEMENTS.has(input.involvement)) return null;
        out.involvement = input.involvement;
      }
      if (input.host !== undefined) {
        const host = safePrHost(input.host);
        if (!host) return null;
        out.host = host;
      }
      if (input.limit !== undefined) {
        const limit = safeBoundInt(input.limit, 1, 500);
        if (limit === null) return null;
        out.limit = limit;
      }
      if (input.query !== undefined) {
        if (typeof input.query !== "string" || input.query.length > 200 || /[\x00-\x1f\x7f]/.test(input.query)) return null;
        if (input.query.trim()) out.query = input.query.trim();
      }
      if (input.filters !== undefined) {
        const filters = scopedPullRequestListFilters(input.filters);
        if (!filters) return null;
        out.filters = filters;
      }
      if (input.cursors !== undefined) {
        if (!resolvePrCursor) return null;
        const cursors = stockRecord(input.cursors);
        if (!cursors) return null;
        const entries = Object.entries(cursors);
        if (entries.length === 0 || entries.length > 16) return null;
        const safeCursors: Record<string, string> = {};
        for (const [k, v] of entries) {
          if (!k || k.length > 256 || k in Object.prototype || /[\x00-\x1f\x7f]/.test(k) ||
              typeof v !== "string" || !v.trim() || v.length > 4096 || /[\x00-\x1f\x7f]/.test(v)) return null;
          const resolved = resolvePrCursor(k, v.trim());
          if (!resolved || !resolved.key || resolved.key in Object.prototype || !resolved.value) return null;
          safeCursors[resolved.key] = resolved.value;
        }
        out.cursors = safeCursors;
      }
      return out;
    }
    case "pullRequests.listStats": {
      if (!isLocalOwnerStockScope(scope) || !Array.isArray(input.refs) || input.refs.length === 0 || input.refs.length > 500) {
        return null;
      }
      const refs: StockRecord[] = [];
      for (const rawRef of input.refs) {
        const safeRef = scopedPullRequestRef(rawRef, scope);
        if (!safeRef) return null;
        refs.push(safeRef);
      }
      return { refs };
    }
    case "pullRequests.filterOptions": {
      if (!isLocalOwnerStockScope(scope)) return null;
      if (typeof input.kind !== "string" || !PR_FILTER_OPTION_KINDS.has(input.kind)) return null;
      if (input.projectId !== undefined && input.projectId !== scope.projectId) return null;
      if (input.projectIds !== undefined) {
        if (!Array.isArray(input.projectIds) || input.projectIds.length === 0 ||
            input.projectIds.some((id) => id !== scope.projectId)) return null;
      }
      const out: StockRecord = { kind: input.kind, projectId: scope.projectId, projectIds: [scope.projectId] };
      if (input.host !== undefined) {
        const host = safePrHost(input.host);
        if (!host) return null;
        out.host = host;
      }
      if (input.query !== undefined) {
        if (typeof input.query !== "string" || input.query.length > 100 || /[\x00-\x1f\x7f]/.test(input.query)) return null;
        if (input.query.trim()) out.query = input.query.trim();
      }
      if (input.sigil !== undefined) {
        if (typeof input.sigil !== "string" || !PR_SIGILS.has(input.sigil)) return null;
        out.sigil = input.sigil;
      }
      return out;
    }
    case "pullRequests.summary":
    case "pullRequests.detail":
    case "pullRequests.preview":
    case "pullRequests.checks":
    case "pullRequests.activity":
    case "pullRequests.stack":
    case "pullRequests.linkedThreads":
    case "pullRequests.filesViewed":
    case "pullRequests.changeBreakdown":
    case "pullRequests.routing":
      return scopedPullRequestRef(input, scope);
    case "pullRequests.threadComments": {
      const ref = scopedPullRequestRef(input, scope);
      if (!ref || typeof input.threadId !== "string" || !input.threadId.trim() || input.threadId.length > 256 ||
          /[\x00-\x1f\x7f]/.test(input.threadId) || typeof input.cursor !== "string" || !input.cursor.trim() ||
          input.cursor.length > 4096 || /[\x00-\x1f\x7f]/.test(input.cursor)) return null;
      return { ...ref, threadId: input.threadId.trim(), cursor: input.cursor.trim() };
    }
    case "pullRequests.diffFileContents": {
      const ref = scopedPullRequestRef(input, scope);
      const oldPath = safeRelPath(input.oldPath, false);
      const newPath = safeRelPath(input.newPath, false);
      if (!ref || !oldPath || !newPath || typeof input.changeType !== "string" || !REVIEW_CHANGE_TYPES.has(input.changeType)) {
        return null;
      }
      const out: StockRecord = { ...ref, changeType: input.changeType, oldPath, newPath };
      if (input.commit !== undefined) {
        if (typeof input.commit !== "string" || !/^[0-9a-f]{7,64}$/.test(input.commit)) return null;
        out.commit = input.commit;
      }
      return out;
    }
    case "pullRequests.reviewGuide":
    case "pullRequests.labelCandidates":
      return scopedPullRequestWriteRef(input, scope);
    case "pullRequests.generateReviewGuide":
      // Writing a guide runs a model the engine picks, and the provider allowlist cannot be enforced at that
      // execution, so generation stays unavailable.
      return null;
    case "pullRequests.reviewerCandidates": {
      const ref = scopedPullRequestWriteRef(input, scope, ["query"]);
      if (!ref) return null;
      if (input.query === undefined) return ref;
      const query = safeTrimmedText(input.query, 100);
      return query ? { ...ref, query } : null;
    }
    case "pullRequests.routingIdentity": {
      if (!isLocalOwnerStockScope(scope) || !onlyKeys(input, ["host"])) return null;
      const host = safePrHost(input.host);
      return host ? { host } : null;
    }
    case "pullRequests.invalidate": {
      if (!isLocalOwnerStockScope(scope) || !onlyKeys(input, ["reference", "filesViewedOnly"])) return null;
      const out: StockRecord = {};
      if (input.reference !== undefined) {
        const reference = stockRecord(input.reference);
        const ref = reference ? scopedPullRequestWriteRef(reference, scope) : null;
        if (!ref) return null;
        out.reference = ref;
      }
      if (input.filesViewedOnly !== undefined) {
        if (typeof input.filesViewedOnly !== "boolean") return null;
        out.filesViewedOnly = input.filesViewedOnly;
      }
      return out;
    }
    case "pullRequests.reportState": {
      if (!isLocalOwnerStockScope(scope) || !onlyKeys(input, ["reference", "state", "isDraft"])) return null;
      const reference = stockRecord(input.reference);
      const ref = reference ? scopedPullRequestWriteRef(reference, scope) : null;
      const state = safeEnum(input.state, PR_STATES);
      if (!ref || !state || (input.isDraft !== undefined && typeof input.isDraft !== "boolean")) return null;
      return { reference: ref, state, ...(typeof input.isDraft === "boolean" ? { isDraft: input.isDraft } : {}) };
    }
    case "pullRequests.setFilesViewed": {
      if (!isWritable(scope)) return null;
      const ref = scopedPullRequestWriteRef(input, scope, ["files"]);
      if (!ref || !Array.isArray(input.files) || input.files.length > PR_MAX_FILES_VIEWED) return null;
      const files: StockRecord[] = [];
      for (const entry of input.files) {
        const file = stockRecord(entry);
        if (!file || !onlyKeys(file, ["path", "viewed", "revision"]) || typeof file.viewed !== "boolean") return null;
        const path = safeRelPath(file.path);
        if (!path) return null;
        const out: StockRecord = { path, viewed: file.viewed };
        if (file.revision !== undefined) {
          const revision = safeTrimmedText(file.revision, 256);
          if (!revision) return null;
          out.revision = revision;
        }
        files.push(out);
      }
      return { ...ref, files };
    }
    case "pullRequests.runAction": {
      if (!isWritable(scope)) return null;
      const ref = scopedPullRequestWriteRef(input, scope, [
        "stackNumber", "expectedStackHeads", "expectedHeadSha", "action", "mergeMethod", "updateMethod", "replyWithSummary",
      ]);
      const action = safeEnum(input.action, PR_ACTIONS);
      if (!ref || !action) return null;
      const out: StockRecord = { ...ref, action };
      if (input.stackNumber !== undefined) {
        const stackNumber = safeBoundInt(input.stackNumber, 1, 2_147_483_647);
        if (stackNumber === null) return null;
        out.stackNumber = stackNumber;
      }
      if (input.expectedStackHeads !== undefined) {
        if (!Array.isArray(input.expectedStackHeads) || input.expectedStackHeads.length > PR_MAX_STACK_HEADS) return null;
        const heads: StockRecord[] = [];
        for (const entry of input.expectedStackHeads) {
          const head = stockRecord(entry);
          const number = safeBoundInt(head?.number, 1, 2_147_483_647);
          const headSha = safeTrimmedText(head?.headSha, 256);
          if (!head || !onlyKeys(head, ["number", "headSha"]) || number === null || !headSha) return null;
          heads.push({ number, headSha });
        }
        out.expectedStackHeads = heads;
      }
      if (input.expectedHeadSha !== undefined) {
        const expectedHeadSha = safeTrimmedText(input.expectedHeadSha, 256);
        if (!expectedHeadSha) return null;
        out.expectedHeadSha = expectedHeadSha;
      }
      if (input.mergeMethod !== undefined) {
        const mergeMethod = safeEnum(input.mergeMethod, PR_MERGE_METHODS);
        if (!mergeMethod) return null;
        out.mergeMethod = mergeMethod;
      }
      if (input.updateMethod !== undefined) {
        const updateMethod = safeEnum(input.updateMethod, PR_UPDATE_METHODS);
        if (!updateMethod) return null;
        out.updateMethod = updateMethod;
      }
      if (input.replyWithSummary !== undefined) {
        if (input.replyWithSummary !== true) return null;
        out.replyWithSummary = true;
      }
      return out;
    }
    case "pullRequests.update": {
      if (!isWritable(scope)) return null;
      const ref = scopedPullRequestWriteRef(input, scope, ["title", "body", "maintainerCanModify"]);
      if (!ref) return null;
      const out: StockRecord = { ...ref };
      if (input.title !== undefined) {
        const title = safeTrimmedText(input.title, 1024);
        if (!title) return null;
        out.title = title;
      }
      if (input.body !== undefined) {
        const body = safeMarkdownBody(input.body, true);
        if (body === null) return null;
        out.body = body;
      }
      if (input.maintainerCanModify !== undefined) {
        if (typeof input.maintainerCanModify !== "boolean") return null;
        out.maintainerCanModify = input.maintainerCanModify;
      }
      return out;
    }
    case "pullRequests.comment": {
      if (!isWritable(scope)) return null;
      const ref = scopedPullRequestWriteRef(input, scope, ["body"]);
      const body = safeMarkdownBody(input.body, false);
      return ref && body !== null ? { ...ref, body } : null;
    }
    case "pullRequests.updateComment": {
      if (!isWritable(scope)) return null;
      const ref = scopedPullRequestWriteRef(input, scope, ["commentId", "kind", "body"]);
      const commentId = safeTrimmedText(input.commentId, 256);
      const kind = safeEnum(input.kind, PR_COMMENT_KINDS);
      const body = safeMarkdownBody(input.body, false);
      return ref && commentId && kind && body !== null ? { ...ref, commentId, kind, body } : null;
    }
    case "pullRequests.submitReview": {
      if (!isWritable(scope)) return null;
      const ref = scopedPullRequestWriteRef(input, scope, ["expectedHeadSha", "verdict", "body", "comments"]);
      const verdict = safeEnum(input.verdict, PR_VERDICTS);
      const body = safeMarkdownBody(input.body, true);
      if (!ref || !verdict || body === null || !Array.isArray(input.comments) ||
          input.comments.length > PR_MAX_REVIEW_COMMENTS) return null;
      const comments: StockRecord[] = [];
      for (const entry of input.comments) {
        const draft = safeReviewCommentDraft(entry);
        if (!draft) return null;
        comments.push(draft);
      }
      const out: StockRecord = { ...ref, verdict, body, comments };
      if (input.expectedHeadSha !== undefined) {
        const expectedHeadSha = safeTrimmedText(input.expectedHeadSha, 256);
        if (!expectedHeadSha) return null;
        out.expectedHeadSha = expectedHeadSha;
      }
      return out;
    }
    case "pullRequests.replyToThread": {
      if (!isWritable(scope)) return null;
      const ref = scopedPullRequestWriteRef(input, scope, ["threadId", "body"]);
      const threadId = safeTrimmedText(input.threadId, 256);
      const body = safeMarkdownBody(input.body, false);
      return ref && threadId && body !== null ? { ...ref, threadId, body } : null;
    }
    case "pullRequests.setThreadResolution": {
      if (!isWritable(scope)) return null;
      const ref = scopedPullRequestWriteRef(input, scope, ["threadId", "resolved"]);
      const threadId = safeTrimmedText(input.threadId, 256);
      return ref && threadId && typeof input.resolved === "boolean" ? { ...ref, threadId, resolved: input.resolved } : null;
    }
    case "pullRequests.setReaction": {
      if (!isWritable(scope)) return null;
      const ref = scopedPullRequestWriteRef(input, scope, ["subjectId", "content", "reacted"]);
      const content = safeEnum(input.content, PR_REACTIONS);
      if (!ref || !content || typeof input.reacted !== "boolean") return null;
      const out: StockRecord = { ...ref, content, reacted: input.reacted };
      if (input.subjectId !== undefined) {
        const subjectId = safeTrimmedText(input.subjectId, 256);
        if (!subjectId) return null;
        out.subjectId = subjectId;
      }
      return out;
    }
    case "pullRequests.requestReviewers": {
      if (!isWritable(scope)) return null;
      const ref = scopedPullRequestWriteRef(input, scope, ["reviewers", "requested"]);
      if (!ref || typeof input.requested !== "boolean" || !Array.isArray(input.reviewers) ||
          input.reviewers.length < 1 || input.reviewers.length > PR_CHANGE_BATCH_LIMIT) return null;
      const reviewers: StockRecord[] = [];
      for (const entry of input.reviewers) {
        const reviewer = stockRecord(entry);
        const reviewerId = safeTrimmedText(reviewer?.id, 256);
        const kind = safeEnum(reviewer?.kind, PR_REVIEWER_KINDS);
        if (!reviewer || !onlyKeys(reviewer, ["id", "kind"]) || !reviewerId || !kind) return null;
        reviewers.push({ id: reviewerId, kind });
      }
      return { ...ref, reviewers, requested: input.requested };
    }
    case "pullRequests.setLabels": {
      if (!isWritable(scope)) return null;
      const ref = scopedPullRequestWriteRef(input, scope, ["labels", "applied"]);
      const labels = safeTextList(input.labels, PR_CHANGE_BATCH_LIMIT, 256, 1);
      return ref && labels && typeof input.applied === "boolean" ? { ...ref, labels, applied: input.applied } : null;
    }
    case "git.resolvePullRequest": {
      if (!isLocalOwnerStockScope(scope) || !onlyKeys(input, ["cwd", "reference"])) return null;
      const cwd = cwdFor(input.cwd);
      const reference = safeTrimmedText(input.reference, 2048);
      return cwd && reference ? { cwd, reference } : null;
    }
    case "git.preparePullRequestThread": {
      // Only the bound checkout: a worktree lands outside the bound root, as `vcs.createWorktree` would.
      // The engine always gets the bound thread; an omitted thread would prepare for no bound thread.
      if (!isLocalOwnerStockScope(scope) || !isWritable(scope) || isHostScopedStockBinding(scope) || !scope.threadId ||
          !onlyKeys(input, ["cwd", "reference", "mode", "threadId"])) return null;
      const cwd = cwdFor(input.cwd);
      const reference = safeTrimmedText(input.reference, 2048);
      const mode = safeEnum(input.mode, GIT_PREPARE_PR_MODES);
      if (!cwd || !reference || !mode) return null;
      if (input.threadId !== undefined && input.threadId !== scope.threadId) return null;
      return { cwd, reference, mode, threadId: scope.threadId };
    }
    case "issueTrackers.list":
    case "server.discoverSourceControl":
      return isLocalOwnerStockScope(scope) && Object.keys(input).length === 0 ? {} : null;
    case "issues.list": {
      if (!isLocalOwnerStockScope(scope) || !onlyKeys(input, [
        "state", "involvement", "projectId", "excludeProjectIds", "host", "limit", "cursors", "refresh", "query",
        "labels", "assignee", "sort",
      ])) return null;
      const state = safeEnum(input.state, ISSUE_LIST_STATES);
      if (!state || (input.projectId !== undefined && input.projectId !== scope.projectId)) return null;
      // Paging is not admitted: a continuation names tracker scopes, which a forged one could widen.
      if (input.cursors !== undefined) return null;
      const out: StockRecord = { state, projectId: scope.projectId };
      if (input.involvement !== undefined) {
        const involvement = safeEnum(input.involvement, ISSUE_INVOLVEMENTS);
        if (!involvement) return null;
        out.involvement = involvement;
      }
      if (input.excludeProjectIds !== undefined) {
        if (!Array.isArray(input.excludeProjectIds) || input.excludeProjectIds.length > ISSUE_MAX_EXCLUDED_PROJECTS ||
            !input.excludeProjectIds.every((entry) => typeof entry === "string" && entry.length > 0 && entry.length <= 256)) {
          return null;
        }
        if (input.excludeProjectIds.includes(scope.projectId)) out.excludeProjectIds = [scope.projectId];
      }
      if (input.host !== undefined) {
        const host = safePrHost(input.host);
        if (!host) return null;
        out.host = host;
      }
      if (input.limit !== undefined) {
        const limit = safeBoundInt(input.limit, 1, 200);
        if (limit === null) return null;
        out.limit = limit;
      }
      if (input.refresh !== undefined) {
        if (typeof input.refresh !== "boolean") return null;
        out.refresh = input.refresh;
      }
      if (input.query !== undefined) {
        const query = safeTrimmedText(input.query, 200);
        if (!query) return null;
        out.query = query;
      }
      if (input.labels !== undefined) {
        const labels = safeTextList(input.labels, 20, 200);
        if (!labels) return null;
        out.labels = labels;
      }
      if (input.assignee !== undefined) {
        const assignee = safeTrimmedText(input.assignee, 320);
        if (!assignee) return null;
        out.assignee = assignee;
      }
      if (input.sort !== undefined) {
        const sort = safeEnum(input.sort, ISSUE_LIST_SORTS);
        if (!sort) return null;
        out.sort = sort;
      }
      return out;
    }
    case "issues.detail": {
      const ref = scopedIssueRef(input, scope, true, ["refresh"]);
      if (!ref || (input.refresh !== undefined && typeof input.refresh !== "boolean")) return null;
      return { ...ref, ...(typeof input.refresh === "boolean" ? { refresh: input.refresh } : {}) };
    }
    case "issues.comments": {
      const ref = scopedIssueRef(input, scope, true, ["cursor"]);
      const cursor = safeTrimmedText(input.cursor, 4096);
      return ref && cursor ? { ...ref, cursor } : null;
    }
    case "issues.templates":
      return scopedIssueRef(input, scope, false);
    case "issues.candidates": {
      const ref = scopedIssueRef(input, scope, false, ["query"]);
      if (!ref) return null;
      if (input.query === undefined) return ref;
      if (typeof input.query !== "string" || input.query.length > 320 || /[\x00-\x1f\x7f]/.test(input.query)) return null;
      return { ...ref, query: input.query };
    }
    case "issues.linkedThreads": {
      if (!isLocalOwnerStockScope(scope) || !onlyKeys(input, ["tracker", "host", "scope", "key"])) return null;
      const tracker = safeTrackerKind(input.tracker);
      const host = safePrHost(input.host);
      const issueScope = safeTrimmedText(input.scope, 256);
      const key = safeTrimmedText(input.key, 256);
      return tracker && host && issueScope && key ? { tracker, host, scope: issueScope, key } : null;
    }
    case "issues.create": {
      if (!isWritable(scope)) return null;
      const ref = scopedIssueRef(input, scope, false, ["title", "body", "labels", "assignees"]);
      const title = safeTrimmedText(input.title, 1024);
      const body = safeMarkdownBody(input.body, true);
      const labels = safeTextList(input.labels, 50, 256);
      const assignees = safeTextList(input.assignees, 25, 320);
      return ref && title && body !== null && labels && assignees ? { ...ref, title, body, labels, assignees } : null;
    }
    case "issues.comment": {
      if (!isWritable(scope)) return null;
      const ref = scopedIssueRef(input, scope, true, ["body", "audience"]);
      const body = safeMarkdownBody(input.body, false);
      if (!ref || body === null) return null;
      if (input.audience === undefined) return { ...ref, body };
      const audience = safeEnum(input.audience, ISSUE_COMMENT_AUDIENCES);
      return audience ? { ...ref, body, audience } : null;
    }
    case "issues.update": {
      if (!isWritable(scope)) return null;
      const ref = scopedIssueRef(input, scope, true, ["title", "body", "labels", "assignees"]);
      if (!ref) return null;
      const out: StockRecord = { ...ref };
      if (input.title !== undefined) {
        const title = safeTrimmedText(input.title, 1024);
        if (!title) return null;
        out.title = title;
      }
      if (input.body !== undefined) {
        const body = safeMarkdownBody(input.body, true);
        if (body === null) return null;
        out.body = body;
      }
      if (input.labels !== undefined) {
        const labels = safeTextList(input.labels, 50, 256);
        if (!labels) return null;
        out.labels = labels;
      }
      if (input.assignees !== undefined) {
        const assignees = safeTextList(input.assignees, 25, 320);
        if (!assignees) return null;
        out.assignees = assignees;
      }
      return out;
    }
    case "issues.setState": {
      if (!isWritable(scope)) return null;
      const ref = scopedIssueRef(input, scope, true, ["state"]);
      const state = safeTrimmedText(input.state, 256);
      return ref && state ? { ...ref, state } : null;
    }
    case "issues.react": {
      if (!isWritable(scope)) return null;
      const ref = scopedIssueRef(input, scope, true, ["subjectId", "content", "reacted"]);
      const content = safeEnum(input.content, PR_REACTIONS);
      if (!ref || !content || typeof input.reacted !== "boolean") return null;
      const out: StockRecord = { ...ref, content, reacted: input.reacted };
      if (input.subjectId !== undefined) {
        const subjectId = safeTrimmedText(input.subjectId, 256);
        if (!subjectId) return null;
        out.subjectId = subjectId;
      }
      return out;
    }
    case "sourceControl.lookupRepository": {
      if (!isLocalOwnerStockScope(scope) || !onlyKeys(input, ["provider", "repository", "cwd"])) return null;
      const provider = safeTrackerKind(input.provider);
      const repository = safePrRepo(input.repository);
      if (!provider || !repository) return null;
      if (input.cwd === undefined) return { provider, repository };
      const cwd = cwdFor(input.cwd);
      return cwd ? { provider, repository, cwd } : null;
    }
    case "sourceControl.appAccess":
    case "sourceControl.starred":
      return sourceControlRepositoryInput(input, scope);
    case "sourceControl.star":
      return isWritable(scope) ? sourceControlRepositoryInput(input, scope) : null;
    case "pullRequests.subscribeRefreshes":
      return isLocalOwnerStockScope(scope) ? { scoped: true } : null;
    case "pullRequests.subscribeLinkedThreadRefreshes":
      return isLocalOwnerStockScope(scope) ? {} : null;
    default:
      return STOCK_DEVICE_PEER_METHODS.has(method) ? scopedDevicePeerInput(method, input, scope) : null;
  }
}

const sensitive = /^(?:authorization|cookie|set-cookie|password|secret|token|access[_-]?token|refresh[_-]?token|session[_-]?(?:token|secret)|api[_-]?key|credential|clientSecret|signedUrl|bootstrapToken)$/i;
const threadRef = /^(?:(?:parent|root|source|target|child|forkedFrom|owner|linked|sender|spawned|origin|destination|app|engine|anchor|home|remote)?ThreadId|thread_id)$/i;
const projectRef = /^(?:(?:source|target|engine|app|destination)?ProjectId|project_id)$/i;
const unsupportedMetadata = new Set([
  "guestShare", "handoff", "linkOrigin", "historyOrigin", "delegatedFrom", "workflowRun",
  "pullRequests", "linkedPullRequest", "branchPullRequest", "issues", "toolOverrides",
  "repositoryIdentity", "trackedFolders", "pendingBackgroundTasks", "runningSubagentCount",
  "worktreePath", "workspaceRoot", "cwd", "rawEventId", "idTable", "compactShell",
]);

// Scoping is independent of protocol shape decoding. Explicit object ownership is required at
// each envelope, and cross-thread records inside an owned object are discarded as whole records.
export function cleanStockValue(
  value: unknown, scope: StockBinding, hasSecret: (text: string) => boolean, depth = 0,
): unknown {
  if (depth > 32) return undefined;
  if (typeof value === "string") {
    return hasSecret(value) || /(?:https?|wss?):\/\/(?:localhost|127\.|\[::1\])|[?&](?:wsTicket|access_token|token)=/i.test(value)
      ? undefined : value;
  }
  if (Array.isArray(value)) return value.flatMap((entry) => {
    const result = cleanStockValue(entry, scope, hasSecret, depth + 1);
    return result === undefined ? [] : [result];
  });
  const object = stockRecord(value);
  if (!object) return value;
  for (const [key, field] of Object.entries(object)) {
    if (field === null || field === undefined) continue;
    if ((threadRef.test(key) && field !== scope.threadId) || (projectRef.test(key) && field !== scope.projectId)) return undefined;
    if (/^(?:threadIds|projectIds|workspaceIds|seatIds)$/i.test(key)) return undefined;
    if (/^(?:workspaceId|workspace_id)$/i.test(key) && field !== scope.workspaceId) return undefined;
    if (/^(?:principalId|seatId|principal_id)$/i.test(key) && field !== scope.seatId) return undefined;
  }
  return Object.fromEntries(Object.entries(object).flatMap(([key, field]) => {
    if (sensitive.test(key) || unsupportedMetadata.has(key) || hasSecret(key) ||
        key === "__proto__" || key === "constructor" || key === "prototype") return [];
    const result = cleanStockValue(field, scope, hasSecret, depth + 1);
    return result === undefined ? [] : [[key, result]];
  }));
}

export type StockClean = (value: unknown) => unknown;

export interface StockScopeContext {
  readonly environmentId?: string;
  readonly engineEnvironmentId?: string;
  readonly admittedFamilyIds?: ReadonlySet<string>;
  /**
   * Side chats the broker recorded for this seat binding. A side chat row is admitted only when
   * its id is listed here; absent, none is.
   */
  readonly sideChatIds?: ReadonlySet<string>;
  /**
   * The admitted side chat one read names. Item, message, run and event filters then key on this id
   * where they key on the bound thread today; the side chat row itself stays a non-primary row.
   */
  readonly viewThreadId?: string;
  readonly canonicalizePath?: (path: string) => string | null;
  /**
   * Set for a registration that holds provider setup. Upstream then offers a connector sign-in on the
   * notice, and that sign-in stays denied here, so the notice is projected as a plain row.
   */
  readonly withholdConnectorSignIn?: boolean;
  /**
   * Set for the local owner's project binding when the owner port can run connector sign-in: the
   * notice then names the provider session that asked, which the sign-in call must repeat.
   */
  readonly ownerConnectorSignIn?: boolean;
}

/** The thread a read's items must belong to: the named side chat, or the bound thread. */
function viewThreadOf(scope: StockBinding, ctx?: StockScopeContext): string {
  return ctx?.viewThreadId ?? scope.threadId;
}

/** True when a read names a side chat rather than the bound thread. */
function isSideChatView(scope: StockBinding, ctx?: StockScopeContext): boolean {
  return ctx?.viewThreadId !== undefined && ctx.viewThreadId !== scope.threadId;
}

const MCP_SIGN_IN_PROVIDER_THREAD = /^[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,255}$/;

/**
 * The provider session a connector sign-in notice names, when the raw engine row is a sign-in
 * notice with a well-formed server and session id. Anything else names nothing.
 */
export function stockMcpSignInProviderThread(row: StockRecord): string | null {
  if (row.type !== "system_notice") return null;
  const signIn = stockRecord(row.mcpSignIn);
  if (!signIn || typeof signIn.server !== "string" || !STOCK_ID.test(signIn.server)) return null;
  const id = row.providerThreadId;
  return typeof id === "string" && MCP_SIGN_IN_PROVIDER_THREAD.test(id) ? id : null;
}

const MAX_FAMILY_THREADS = 128;
const MAX_BACKGROUND_TASKS = 64;
const MAX_THREAD_PRS = 256;
const MAX_THREAD_TAGS = 50;
const MAX_THREAD_ISSUES = 256;
const BACKGROUND_TASK_KINDS = new Set(["subagent", "command", "monitor", "background_task"]);
const GOAL_STATUSES = new Set(["active", "paused", "blocked", "usage_limited", "budget_limited", "complete"]);
const STRICT_ISO_TIMESTAMP =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;
const PIN_ORDER_KEY = /^[A-Za-z0-9_-]{1,128}$/;
const TRIAGE_TIMESTAMP_KEYS = [
  "unsettledAt",
  "snoozedUntil",
  "snoozedAt",
  "pinnedAt",
  "autoSettleDisabledAt",
  "activeOrderAt",
] as const;

function selectFields(row: StockRecord, keys: string): StockRecord {
  return Object.fromEntries(keys.split(" ").filter((key) => Object.hasOwn(row, key)).map((key) => [key, row[key]]));
}

function safeIsoTimestamp(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length > 40 || !STRICT_ISO_TIMESTAMP.test(raw)) return null;
  return Number.isFinite(Date.parse(raw)) ? raw : null;
}

function safePinOrderKey(raw: unknown): string | null {
  return typeof raw === "string" && PIN_ORDER_KEY.test(raw) ? raw : null;
}

function applyScopedTriageFields(source: StockRecord, target: StockRecord, clean: StockClean): void {
  for (const key of TRIAGE_TIMESTAMP_KEYS) {
    if (!Object.hasOwn(source, key)) continue;
    const raw = source[key];
    if (raw === null) {
      target[key] = null;
      continue;
    }
    const valid = safeIsoTimestamp(raw);
    if (valid === null) continue;
    const cleaned = clean(valid);
    if (typeof cleaned === "string" && safeIsoTimestamp(cleaned) === cleaned) {
      target[key] = cleaned;
    }
  }
  for (const key of ["pinOrderKey", "activeOrderKey"] as const) {
    if (!Object.hasOwn(source, key)) continue;
    const raw = source[key];
    if (raw === null) {
      target[key] = null;
    } else {
      const valid = safePinOrderKey(raw);
      if (valid !== null) {
        const cleaned = clean(valid);
        if (typeof cleaned === "string" && safePinOrderKey(cleaned) === cleaned) {
          target[key] = cleaned;
        }
      }
    }
  }
  if (Array.isArray(source.tags)) {
    const tags: string[] = [];
    for (const raw of source.tags) {
      if (tags.length >= MAX_THREAD_TAGS) break;
      const tag = safeThreadTag(raw);
      const cleaned = tag === null ? undefined : clean(tag);
      if (typeof cleaned === "string" && cleaned === tag && !tags.includes(tag)) tags.push(tag);
    }
    target.tags = tags;
  }
  if (Object.hasOwn(source, "group")) {
    if (source.group === null) {
      target.group = null;
    } else {
      const group = safeThreadGroup(source.group);
      const cleaned = group ? stockRecord(clean(group)) : null;
      if (group && cleaned?.id === group.id && cleaned.name === group.name) target.group = group;
    }
  }
}

function scopedThreadGoal(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || typeof row.objective !== "string" || !row.objective.trim() ||
      typeof row.status !== "string" || !GOAL_STATUSES.has(row.status)) {
    return null;
  }
  const cleanedObjective = clean(row.objective);
  if (typeof cleanedObjective !== "string" || !cleanedObjective.trim()) {
    return null;
  }
  const out: StockRecord = {
    objective: cleanedObjective,
    status: row.status,
  };
  if (row.resumeOnWake === true) {
    out.resumeOnWake = true;
  }
  const tokensUsed = safeBoundInt(row.tokensUsed, 0, Number.MAX_SAFE_INTEGER);
  if (tokensUsed !== null) {
    out.tokensUsed = tokensUsed;
  }
  if (row.tokenBudget === null) {
    out.tokenBudget = null;
  } else {
    const tokenBudget = safeBoundInt(row.tokenBudget, 0, Number.MAX_SAFE_INTEGER);
    if (tokenBudget !== null) {
      out.tokenBudget = tokenBudget;
    }
  }
  const timeUsedSeconds = safeBoundInt(row.timeUsedSeconds, 0, Number.MAX_SAFE_INTEGER);
  if (timeUsedSeconds !== null) {
    out.timeUsedSeconds = timeUsedSeconds;
  }
  const checks = safeBoundInt(row.checks, 0, Number.MAX_SAFE_INTEGER);
  if (checks !== null) {
    out.checks = checks;
  }
  if (typeof row.lastCheck === "string") {
    const cleanedLastCheck = clean(row.lastCheck);
    if (typeof cleanedLastCheck === "string") {
      out.lastCheck = cleanedLastCheck;
    }
  }
  return out;
}

function scopedLinkedPullRequest(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  if (!isLocalOwnerStockScope(scope)) return null;
  const row = stockRecord(raw);
  if (!row || row.projectId !== scope.projectId) return null;
  const repository = safePrRepo(row.repository);
  const number = safeBoundInt(row.number, 1, 2_147_483_647);
  const url = safeHttpsPrUrl(row.url);
  if (!repository || number === null || !url) return null;
  const safe = stockRecord(clean({ projectId: scope.projectId, repository, number, url }));
  return safe && safe.url === url ? safe : null;
}

export function scopedThreadPullRequestLink(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  if (!isLocalOwnerStockScope(scope)) return null;
  const row = stockRecord(raw);
  if (!row) return null;
  const host = safePrHost(row.host);
  const repository = safePrRepo(row.repository);
  const number = safeBoundInt(row.number, 1, 2_147_483_647);
  const url = safeHttpsPrUrl(row.url, host ?? undefined);
  const source = typeof row.source === "string" && PR_LINK_SOURCES.has(row.source) ? row.source : null;
  if (!host || !repository || number === null || !url || !source || typeof row.linkedAt !== "string") return null;
  const repoUrl = row.repositoryWebUrl === undefined ? undefined : safeHttpsPrUrl(row.repositoryWebUrl, host);
  if (row.repositoryWebUrl !== undefined && !repoUrl) return null;
  const base = stockRecord(clean({
    host,
    repository,
    number,
    url,
    ...(repoUrl ? { repositoryWebUrl: repoUrl } : {}),
    source,
    linkedAt: row.linkedAt,
    snapshot: row.snapshot === null ? null : (stockRecord(row.snapshot) ?? null),
    stack: row.stack === null ? null : (stockRecord(row.stack) ?? null),
    ...(row.watch !== undefined ? { watch: stockRecord(row.watch) ?? undefined } : {}),
    ...(row.endedWatch !== undefined ? { endedWatch: stockRecord(row.endedWatch) ?? undefined } : {}),
  }));
  return base && base.url === url ? base : null;
}

const THREAD_ISSUE_LINK_SOURCES = new Set(["manual", "agent"]);

/**
 * One `ThreadIssueLink`, local owner only: read through the bound project, an https address
 * without userinfo, and bounded display text. Anything else drops the link.
 */
export function scopedThreadIssueLink(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  if (!isLocalOwnerStockScope(scope)) return null;
  const row = stockRecord(raw);
  if (!row || row.projectId !== scope.projectId) return null;
  const tracker = typeof row.tracker === "string" && /^[a-z][a-z0-9-]{0,63}$/.test(row.tracker) ? row.tracker : null;
  const host = safePrHost(row.host);
  const issueScope = boundedLinkText(row.scope, 256);
  const key = boundedLinkText(row.key, 256);
  const url = safeHttpsPrUrl(row.url);
  const source = typeof row.source === "string" && THREAD_ISSUE_LINK_SOURCES.has(row.source) ? row.source : null;
  const linkedAt = safeIsoTimestamp(row.linkedAt);
  const displayKey = boundedLinkText(row.displayKey, 256);
  const title = boundedLinkText(row.title, 1024);
  if (!tracker || !host || !issueScope || !key || !url || !source || !linkedAt || !displayKey || !title) return null;
  const safe = stockRecord(clean({
    tracker, host, scope: issueScope, key, projectId: scope.projectId, url, source, linkedAt, displayKey, title,
  }));
  return safe && safe.url === url && safe.projectId === scope.projectId && safe.title === title &&
    safe.displayKey === displayKey ? safe : null;
}

function boundedLinkText(raw: unknown, max: number): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 && trimmed.length <= max && !/[\x00-\x1f\x7f]/.test(trimmed) ? trimmed : null;
}

function scopedPendingBackgroundTasks(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  admittedFamilyIds?: ReadonlySet<string>,
): StockRecord[] {
  if (!isLocalOwnerStockScope(scope) || !Array.isArray(raw)) return [];
  const out: StockRecord[] = [];
  for (const entry of raw) {
    if (out.length >= MAX_BACKGROUND_TASKS) break;
    const task = stockRecord(entry);
    if (!task) continue;
    const kind = typeof task.kind === "string" && BACKGROUND_TASK_KINDS.has(task.kind) ? task.kind : null;
    const taskId = typeof task.taskId === "string" && task.taskId.trim().length > 0 && task.taskId.length <= 256
      ? task.taskId.trim() : null;
    if (!kind || !taskId) continue;
    let sourceThreadId: string | undefined;
    if (task.sourceThreadId !== undefined) {
      if (typeof task.sourceThreadId !== "string" || !STOCK_THREAD_ID.test(task.sourceThreadId)) continue;
      const inFamily = task.sourceThreadId === scope.threadId || Boolean(admittedFamilyIds?.has(task.sourceThreadId));
      if (!inFamily) continue;
      sourceThreadId = task.sourceThreadId;
    }
    const baseFields = selectFields(
      task,
      "command itemId description parentTaskId nativeItemId runId awaited needsUserAction needsUserActionAt",
    );
    const cleaned = stockRecord(clean({ ...baseFields, taskId, kind }));
    if (!cleaned) continue;
    if (sourceThreadId !== undefined) cleaned.sourceThreadId = sourceThreadId;
    if (kind === "subagent") {
      if (task.providerInstanceId !== undefined) {
        const provider = allowedProvider(task.providerInstanceId, scope);
        if (provider) cleaned.providerInstanceId = provider;
      }
      if (typeof task.childThreadId === "string" && STOCK_THREAD_ID.test(task.childThreadId)) {
        cleaned.childThreadId = task.childThreadId;
      }
    }
    out.push(cleaned);
  }
  return out;
}

function scopedDelegatedFrom(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  ctx?: StockScopeContext,
): StockRecord | null {
  if (!isLocalOwnerStockScope(scope) || !ctx?.environmentId || !ctx.engineEnvironmentId) return null;
  const df = stockRecord(raw);
  if (!df || typeof df.threadId !== "string" || !STOCK_THREAD_ID.test(df.threadId) || typeof df.title !== "string") {
    return null;
  }
  if (df.environmentId !== ctx.engineEnvironmentId) return null;
  const inFamily = df.threadId === scope.threadId || Boolean(ctx.admittedFamilyIds?.has(df.threadId));
  if (!inFamily) return null;
  const title = clean(df.title);
  if (typeof title !== "string") return null;
  return { environmentId: ctx.environmentId, threadId: df.threadId, title };
}

const absent = (value: unknown) => value === undefined || value === null;

/**
 * The engine lineage of a side chat of `boundThreadId`: forked from the bound thread itself as a
 * side chat, in the same project, with no delegation, workflow or peer link. Shared by the bridge
 * and the broker, which each apply it to the row they read.
 */
export function isStockSideChatLineage(raw: unknown, boundThreadId: string, projectId: string): boolean {
  const row = stockRecord(raw);
  if (!row || typeof row.id !== "string" || !STOCK_THREAD_ID.test(row.id) || row.id === boundThreadId ||
      row.projectId !== projectId) return false;
  const lineage = stockRecord(row.lineage);
  if (!lineage || lineage.relationshipToParent !== "fork" || lineage.sideChat !== true ||
      lineage.parentThreadId !== boundThreadId || typeof lineage.rootThreadId !== "string" ||
      !STOCK_THREAD_ID.test(lineage.rootThreadId) ||
      (lineage.workflowStep !== undefined && lineage.workflowStep !== false)) return false;
  return absent(row.delegatedFrom) && absent(row.workflowRun) && absent(row.linkOrigin);
}

/**
 * A side chat of the bound thread for the local owner: the engine lineage above, a root already in
 * the family, and an id the broker recorded for this seat binding.
 */
export function isAdmittedSideChat(
  raw: unknown,
  scope: StockBinding,
  admitted: ReadonlySet<string>,
  sideChatIds?: ReadonlySet<string>,
): boolean {
  if (!isLocalOwnerStockScope(scope) || isHostScopedStockBinding(scope) ||
      !isStockSideChatLineage(raw, scope.threadId, scope.projectId)) return false;
  const row = stockRecord(raw)!;
  const rootId = stockRecord(row.lineage)!.rootThreadId as string;
  return (rootId === scope.threadId || admitted.has(rootId)) && sideChatIds?.has(row.id as string) === true;
}

/**
 * Per-thread reads upstream's side chat pane makes. They may name an admitted side chat of the
 * local owner; every other per-thread read stays the bound thread's.
 */
export const STOCK_SIDE_CHAT_READ_METHODS: ReadonlySet<string> = new Set([
  "orchestration.subscribeThread",
  "orchestration.getThreadProjection",
  "orchestration.getTurnItem",
  "orchestration.subscribeCommandOutput",
  "orchestration.subscribePromptSuggestion",
]);

export function isAdmittedSubagentChild(
  row: StockRecord,
  scope: StockBinding,
  admitted: ReadonlySet<string>,
  engineEnvironmentId?: string,
  sideChatIds?: ReadonlySet<string>,
): boolean {
  if (!isLocalOwnerStockScope(scope)) return false;
  if (typeof row.id !== "string" || !STOCK_THREAD_ID.test(row.id) || row.projectId !== scope.projectId) {
    return false;
  }
  if (row.id === scope.threadId) return true;
  // A fork is admitted only as a side chat of the bound thread itself; any other fork stays out.
  if (stockRecord(row.lineage)?.relationshipToParent === "fork") {
    return isAdmittedSideChat(row, scope, admitted, sideChatIds);
  }
  const hasLineage = row.lineage !== undefined && row.lineage !== null;
  const lineage = stockRecord(row.lineage);
  if (hasLineage && !lineage) return false;
  const hasDelegatedFrom = row.delegatedFrom !== undefined && row.delegatedFrom !== null;
  const delegatedFrom = stockRecord(row.delegatedFrom);
  if (hasDelegatedFrom && !delegatedFrom) return false;

  const rawParentId = lineage?.parentThreadId;
  const rawRootId = lineage?.rootThreadId;
  const rawRel = lineage?.relationshipToParent;
  if (rawParentId !== undefined && rawParentId !== null && typeof rawParentId !== "string") return false;
  if (rawRootId !== undefined && rawRootId !== null && typeof rawRootId !== "string") return false;
  if (rawRel !== undefined && rawRel !== null && typeof rawRel !== "string") return false;
  const parentId = typeof rawParentId === "string" ? rawParentId : null;
  const rootId = typeof rawRootId === "string" ? rawRootId : null;
  const relationship = typeof rawRel === "string" ? rawRel : null;

  const delegatedParent = typeof delegatedFrom?.threadId === "string" ? delegatedFrom.threadId : null;
  const delegatedEnvId = typeof delegatedFrom?.environmentId === "string" ? delegatedFrom.environmentId : null;

  // Any present delegatedFrom must carry authoritative same-engine provenance and point into the admitted family.
  if (hasDelegatedFrom) {
    if (
      typeof engineEnvironmentId !== "string" ||
      !engineEnvironmentId ||
      delegatedEnvId !== engineEnvironmentId ||
      !delegatedParent ||
      !STOCK_THREAD_ID.test(delegatedParent) ||
      !admitted.has(delegatedParent)
    ) {
      return false;
    }
  }

  // Reject any contradictory lineage parent, relationship, or root evidence.
  if (parentId !== null) {
    if (!admitted.has(parentId) || relationship !== "subagent") return false;
    if (delegatedParent !== null && delegatedParent !== parentId) return false;
    if (rootId === null || !admitted.has(rootId)) return false;
    return true;
  }
  if (relationship !== null) return false;
  if (rootId !== null && rootId !== row.id && !admitted.has(rootId)) return false;

  // Delegated-only edge: requires verified same-engine delegatedFrom validated above.
  return hasDelegatedFrom;
}

export function admitLocalOwnerThreadFamily(
  rawThreads: readonly unknown[],
  scope: StockBinding,
  engineEnvironmentId?: string,
  sideChatIds?: ReadonlySet<string>,
): Set<string> {
  const admitted = new Set<string>([scope.threadId]);
  if (!isLocalOwnerStockScope(scope)) return admitted;
  const rows = rawThreads.map(stockRecord).filter((row): row is StockRecord => row !== null);
  let grew = true;
  while (grew && admitted.size < MAX_FAMILY_THREADS) {
    grew = false;
    for (const row of rows) {
      if (admitted.size >= MAX_FAMILY_THREADS) break;
      const id = typeof row.id === "string" ? row.id : "";
      if (!id || admitted.has(id)) continue;
      if (isAdmittedSubagentChild(row, scope, admitted, engineEnvironmentId, sideChatIds)) {
        admitted.add(id);
        grew = true;
      }
    }
  }
  return admitted;
}

const PEER_LINK_ACCESS_LEVELS = new Set(["read-only", "approval-required", "auto-accept-edits", "auto", "full-access"]);

/** A cleaned text field. `null` when cleaning removed or changed it. */
function cleanedText(raw: unknown, clean: StockClean, max: number, allowEmpty = false): string | null {
  if (typeof raw !== "string" || raw.length > max || (!allowEmpty && raw.length === 0)) return null;
  const value = clean(raw);
  return typeof value === "string" ? value : null;
}

/** An identity kept only when it is valid as raw text and cleaning leaves it unchanged. */
function cleanedIdentity(raw: unknown, valid: (value: string) => boolean, clean: StockClean): string | null {
  if (typeof raw !== "string" || !valid(raw)) return null;
  return clean(raw) === raw ? raw : null;
}

const validEnvironmentId = (value: string) => /^[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$/.test(value);

/**
 * The bound thread's move to a linked environment, rebuilt per state. Peer identities (the
 * destination environment, project and thread) are kept only when valid before and unchanged
 * after cleaning; the sent git bundle is never projected.
 */
export function scopedThreadHandoffState(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || typeof row.state !== "string") return null;
  const handoffId = cleanedIdentity(row.handoffId, isOpaqueEngineId, clean);
  const environmentId = cleanedIdentity(row.environmentId, validEnvironmentId, clean);
  const label = cleanedText(row.label, clean, 256, true);
  if (!handoffId || !environmentId || label === null) return null;
  const out: StockRecord = { state: row.state, handoffId, environmentId, label };
  const optionalProject = () => {
    if (row.projectId === undefined) return true;
    const projectId = cleanedIdentity(row.projectId, (value) => STOCK_ID.test(value), clean);
    if (!projectId) return false;
    out.projectId = projectId;
    return true;
  };
  const optionalPrompt = () => {
    if (row.continuationPrompt === undefined) return true;
    const prompt = cleanedText(row.continuationPrompt, clean, MARKDOWN_BODY_MAX, true);
    if (prompt === null) return false;
    out.continuationPrompt = prompt;
    return true;
  };
  switch (row.state) {
    case "pending": {
      if (!optionalProject() || !optionalPrompt()) return null;
      if (row.acceptedAt !== undefined) {
        const acceptedAt = safeIsoTimestamp(row.acceptedAt);
        if (!acceptedAt) return null;
        out.acceptedAt = acceptedAt;
      }
      return out;
    }
    case "departing":
      if (!optionalProject() || !optionalPrompt()) return null;
      if (row.confirmingImport === true) out.confirmingImport = true;
      return out;
    case "departed": {
      const threadId = cleanedIdentity(row.threadId, (value) => STOCK_THREAD_ID.test(value), clean);
      return threadId ? { ...out, threadId } : null;
    }
    case "failed": {
      const lastError = cleanedText(row.lastError, clean, 2_048, true);
      return lastError === null ? null : { ...out, lastError };
    }
    default:
      return null;
  }
}

/**
 * Where the bound thread came from when it was moved here. The peer session id is never
 * forwarded: the client reads only the label and the fencing fields, so a fixed id stands in.
 */
export function scopedThreadLinkOrigin(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  const label = row ? cleanedText(row.label, clean, 256, true) : null;
  if (!row || label === null) return null;
  return {
    sessionId: "link",
    label,
    ...(safeEnum(row.access, PEER_LINK_ACCESS_LEVELS) !== null ? { access: row.access } : {}),
    ...(row.adopted === true ? { adopted: true } : {}),
  };
}

function applyScopedHandoffFields(source: StockRecord, target: StockRecord, clean: StockClean): void {
  // A move or origin that does not project is sent as null, so the client keeps no stale state.
  if (Object.hasOwn(source, "handoff")) {
    target.handoff = source.handoff === null ? null : scopedThreadHandoffState(source.handoff, clean);
  }
  if (Object.hasOwn(source, "linkOrigin")) {
    target.linkOrigin = source.linkOrigin === null ? null : scopedThreadLinkOrigin(source.linkOrigin, clean);
  }
}

export function scopedThread(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  ctx?: StockScopeContext,
): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || row.projectId !== scope.projectId || typeof row.id !== "string") return null;
  const isPrimary = row.id === scope.threadId;
  const localOwner = isLocalOwnerStockScope(scope);
  if (!isPrimary) {
    if (!localOwner || !ctx?.admittedFamilyIds?.has(row.id) || !STOCK_THREAD_ID.test(row.id)) return null;
  }
  const fields = selectFields(row, "id projectId title providerInstanceId modelSelection runtimeMode interactionMode branch " +
    "activeProviderThreadId latestRunId latestRunRequestedAt latestRunStartedAt latestRunCompletedAt latestRunStopRequested " +
    "activeRunId activityRunStartedAt activityRunStatus status lastError lastErrorClass lastErrorCode usageLimitResetAt " +
    "latestUserMessageAt hasActionableProposedPlan providerInstanceHistory itemCount visibleItemCount " +
    "createdAt updatedAt archivedAt settledOverride settledAt lastVisitedAt createdBy creationSource deletedAt");
  const result = stockRecord(clean(fields));
  if (!result) return null;
  const rawPending = stockRecord(row.pendingRuntimeRequest);
  const pendingRuntimeRequest = rawPending
    ? stockRecord(clean(selectFields(rawPending, "id kind createdAt blocking userOnly")))
    : null;
  const rawLatest = stockRecord(row.latestVisibleMessage);
  const latestVisibleMessage = rawLatest
    ? stockRecord(clean(selectFields(rawLatest, "id role text updatedAt")))
    : null;
  const worktreePath = scopedWorktreePath(row.worktreePath, scope, ctx?.canonicalizePath);
  const rawLineage = stockRecord(row.lineage);
  const rawParentId = typeof rawLineage?.parentThreadId === "string" ? rawLineage.parentThreadId : null;
  // A side chat is rebuilt as a side chat of the bound thread, never copied from the engine, with
  // no `forkedFrom`, so a merge back can only target the bound thread.
  const sideChat = !isPrimary && isAdmittedSideChat(row, scope, ctx?.admittedFamilyIds ?? new Set(), ctx?.sideChatIds);
  const lineage = isPrimary
    ? { parentThreadId: null, relationshipToParent: null, rootThreadId: scope.threadId }
    : sideChat
      ? { parentThreadId: scope.threadId, relationshipToParent: "fork" as const, rootThreadId: scope.threadId, sideChat: true }
      : {
          parentThreadId: rawParentId && ctx?.admittedFamilyIds?.has(rawParentId) ? rawParentId : scope.threadId,
          relationshipToParent: "subagent" as const,
          rootThreadId: scope.threadId,
        };
  const out: StockRecord = {
    ...result,
    worktreePath,
    deletedAt: result.deletedAt ?? null,
    lineage,
    forkedFrom: null,
    pendingRuntimeRequest: pendingRuntimeRequest ?? null,
    latestVisibleMessage: latestVisibleMessage ?? null,
  };
  applyScopedTriageFields(row, out, clean);
  if (row.goal !== undefined) {
    out.goal = row.goal === null ? null : scopedThreadGoal(row.goal, clean);
  }
  if (localOwner) {
    const delegatedFrom = scopedDelegatedFrom(row.delegatedFrom, scope, clean, ctx);
    if (delegatedFrom) out.delegatedFrom = delegatedFrom;
    if (Array.isArray(row.pendingBackgroundTasks)) {
      out.pendingBackgroundTasks = scopedPendingBackgroundTasks(
        row.pendingBackgroundTasks,
        scope,
        clean,
        ctx?.admittedFamilyIds,
      );
    }
    const runningCount = safeBoundInt(row.runningSubagentCount, 0, 10_000);
    if (runningCount !== null) out.runningSubagentCount = runningCount;
    if (isPrimary) {
      applyScopedHandoffFields(row, out, clean);
      if (row.linkedPullRequest !== undefined) {
        out.linkedPullRequest = row.linkedPullRequest === null
          ? null
          : scopedLinkedPullRequest(row.linkedPullRequest, scope, clean);
      }
      if (row.branchPullRequest !== undefined) {
        out.branchPullRequest = row.branchPullRequest === null
          ? null
          : scopedLinkedPullRequest(row.branchPullRequest, scope, clean);
      }
      if (Array.isArray(row.pullRequests)) {
        out.pullRequests = row.pullRequests
          .slice(0, MAX_THREAD_PRS)
          .map((link) => scopedThreadPullRequestLink(link, scope, clean))
          .filter((link): link is StockRecord => link !== null);
      }
      if (Array.isArray(row.issues)) {
        out.issues = row.issues
          .slice(0, MAX_THREAD_ISSUES)
          .map((link) => scopedThreadIssueLink(link, scope, clean))
          .filter((link): link is StockRecord => link !== null);
      }
      const toolOverrides = row.toolOverrides === undefined ? null : scopedToolOverrides(row.toolOverrides, clean);
      if (toolOverrides) out.toolOverrides = toolOverrides;
    }
  }
  return out;
}

function scopedProject(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const project = stockRecord(raw);
  if (!project || project.id !== scope.projectId) return null;
  const rawScripts = Array.isArray(project.scripts) ? project.scripts : [];
  const scripts = rawScripts.flatMap((entry) => {
    const script = stockRecord(entry);
    if (!script) return [];
    const safe = stockRecord(clean(selectFields(script,
      "id name command icon runOnWorktreeCreate runOnSettle stopOnSettle async previewUrl autoOpenPreview")));
    return safe ? [safe] : [];
  });
  const sanitized = stockRecord(clean({
    id: project.id, title: project.title, defaultModelSelection: project.defaultModelSelection,
    createdAt: project.createdAt, updatedAt: project.updatedAt, scripts,
  }));
  return sanitized ? { ...sanitized, workspaceRoot: scope.workspaceRoot ?? "/" } : null;
}

export function scopedShell(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  ctx?: StockScopeContext,
): StockRecord | null {
  if (isHostScopedStockBinding(scope)) return null;
  const snapshot = stockRecord(raw);
  if (!snapshot || !Array.isArray(snapshot.projects) || !Array.isArray(snapshot.threads) ||
      !Array.isArray(snapshot.archivedThreads)) return null;
  const admittedFamilyIds = isLocalOwnerStockScope(scope)
    ? admitLocalOwnerThreadFamily(
        [...snapshot.threads, ...snapshot.archivedThreads], scope, ctx?.engineEnvironmentId, ctx?.sideChatIds,
      )
    : undefined;
  const nextCtx: StockScopeContext | undefined = admittedFamilyIds
    ? { ...ctx, admittedFamilyIds }
    : ctx;
  const threads = snapshot.threads.map((row) => scopedThread(row, scope, clean, nextCtx)).filter(Boolean);
  const archivedThreads = snapshot.archivedThreads.map((row) => scopedThread(row, scope, clean, nextCtx)).filter(Boolean);
  return {
    schemaVersion: 2, snapshotSequence: 0,
    projects: threads.length || archivedThreads.length
      ? snapshot.projects.map((row) => scopedProject(row, scope, clean)).filter(Boolean) : [],
    threads, archivedThreads,
  };
}

const SEARCH_SOURCES = new Set(["user", "assistant"]);
const MAX_SEARCH_SNIPPET = 240;

/**
 * `orchestration.searchThreads` runs over the whole engine. Each match is rebuilt field by field and
 * kept only for this binding's project and its own thread or admitted family; nothing else of the
 * engine reply (`threads`, `snapshotSequence`) is forwarded.
 */
export function scopedThreadSearchResult(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  admittedFamilyIds?: ReadonlySet<string>,
): StockRecord | null {
  const result = stockRecord(raw);
  if (isHostScopedStockBinding(scope) || !result || !Array.isArray(result.matches)) return null;
  const localOwner = isLocalOwnerStockScope(scope);
  const matches: StockRecord[] = [];
  for (const entry of result.matches) {
    if (matches.length >= 50) break;
    const match = stockRecord(entry);
    if (!match || match.projectId !== scope.projectId || typeof match.threadId !== "string") continue;
    const own = match.threadId === scope.threadId ||
      (localOwner && STOCK_THREAD_ID.test(match.threadId) && Boolean(admittedFamilyIds?.has(match.threadId)));
    if (!own || typeof match.source !== "string" || !SEARCH_SOURCES.has(match.source) ||
        typeof match.snippet !== "string") continue;
    const threadId = clean(match.threadId);
    const projectId = clean(scope.projectId);
    const source = clean(match.source);
    if (threadId !== match.threadId || projectId !== scope.projectId || source !== match.source) continue;
    const cleaned = clean(match.snippet);
    if (typeof cleaned !== "string") continue;
    const snippet = cleaned.slice(0, MAX_SEARCH_SNIPPET);
    const rawCreatedAt = match.messageCreatedAt === null ? null : safeIsoTimestamp(match.messageCreatedAt);
    if (rawCreatedAt === null && match.messageCreatedAt !== null) continue;
    const messageCreatedAt = rawCreatedAt === null ? null : clean(rawCreatedAt);
    if (rawCreatedAt !== null && messageCreatedAt !== rawCreatedAt) continue;
    const hits = safeBoundInt(match.hits, 0, Number.MAX_SAFE_INTEGER);
    if (typeof match.messageId === "string" && clean(match.messageId) !== match.messageId) continue;
    const validMessageId = safeEngineId(match.messageId);
    const messageId = validMessageId !== null && clean(validMessageId) === validMessageId ? validMessageId : null;
    matches.push({
      threadId, projectId, source, snippet, messageCreatedAt,
      ...(typeof match.quality === "number" && Number.isFinite(match.quality) ? { quality: match.quality } : {}),
      ...(hits !== null ? { hits } : {}),
      ...(messageId ? { messageId } : {}),
    });
  }
  return { matches };
}

/**
 * Archived and older settled pages run over the whole engine. Rows go through `scopedThread`, and
 * counts are recounted from the rows kept, never taken from the engine. The engine is asked for the
 * expanded wire, so a compact or interned reply is refused.
 */
export function scopedThreadShellPage(
  kind: "archived" | "olderSettled",
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  ctx?: StockScopeContext,
): StockRecord | null {
  const page = stockRecord(raw);
  if (isHostScopedStockBinding(scope) || !page || page.compactShell === true || page.ids !== undefined ||
      !Array.isArray(page.threads)) return null;
  const threads = page.threads
    .map((row) => scopedThread(row, scope, clean, ctx))
    .filter((row): row is StockRecord => row !== null);
  if (kind === "olderSettled") {
    return {
      snapshotSequence: 0, threads,
      counts: threads.length ? [{ projectId: scope.projectId, count: threads.length }] : [],
    };
  }
  const projects = threads.length && Array.isArray(page.projects)
    ? page.projects.map((row) => scopedProject(row, scope, clean)).filter((row): row is StockRecord => row !== null)
    : [];
  return { schemaVersion: 2, snapshotSequence: 0, projects, threads };
}

/**
 * Rebuilds `orchestration.getNativeChildWork` strictly against `OrchestrationV2NativeChildWork`,
 * rejecting entries containing foreign thread/project pointers and dropping undeclared fields.
 */
export function scopedNativeChildWork(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
): StockRecord | null {
  const out = stockRecord(raw);
  if (isHostScopedStockBinding(scope) || !out || !Array.isArray(out.children)) return null;
  const children: StockRecord[] = [];
  for (const entry of out.children) {
    const child = stockRecord(clean(entry));
    if (!child) continue;
    const conversationId = typeof child.conversationId === "string" ? child.conversationId.trim() : "";
    if (!conversationId || typeof child.role !== "string" || typeof child.prompt !== "string" ||
        typeof child.truncated !== "boolean") continue;
    let steps: StockRecord[] | null = null;
    if (child.steps !== null) {
      if (!Array.isArray(child.steps)) continue;
      steps = [];
      for (const rawStep of child.steps) {
        const step = stockRecord(rawStep);
        if (!step || typeof step.index !== "number" || !Number.isSafeInteger(step.index) || step.index < 0 ||
            typeof step.type !== "string" ||
            (step.status !== null && typeof step.status !== "string") ||
            (step.text !== null && typeof step.text !== "string") ||
            !Array.isArray(step.toolCalls)) continue;
        const toolCalls: Array<{ name: string; input: string }> = [];
        for (const rawCall of step.toolCalls) {
          const call = stockRecord(rawCall);
          if (!call || typeof call.name !== "string" || typeof call.input !== "string") continue;
          toolCalls.push({ name: call.name, input: call.input });
        }
        steps.push({
          index: step.index,
          type: step.type,
          status: step.status,
          text: step.text,
          toolCalls,
        });
      }
    }
    children.push({
      conversationId,
      role: child.role,
      prompt: child.prompt,
      steps,
      truncated: child.truncated,
    });
  }
  return { children };
}

/**
 * Workflow runs are host-wide and only reach the admitted local owner host scope, whose binding has
 * no thread or project. Thread and project pointers are set to null (the run's agent threads are in
 * no seat), hook addresses are dropped, and the rest is cleaned.
 */
export function scopedWorkflowValue(raw: unknown, scope: StockBinding, clean: StockClean): unknown {
  if (!isAdmittedHostScopedStockBinding(scope)) return undefined;
  const detach = (value: unknown, depth: number): unknown => {
    if (depth > 32) return undefined;
    if (Array.isArray(value)) return value.map((entry) => detach(entry, depth + 1));
    const object = stockRecord(value);
    if (!object) return value;
    const out: StockRecord = {};
    for (const [key, field] of Object.entries(object)) {
      if (key === "hooks" || key === "hook" || key === "__proto__" || key === "constructor" || key === "prototype") continue;
      const pointer = stockRecord(field);
      if ((key === "thread" || key === "address") && pointer &&
          Object.keys(pointer).some((inner) => threadRef.test(inner) || projectRef.test(inner))) {
        out[key] = null;
      } else if (threadRef.test(key) || projectRef.test(key) || key === "environmentId") {
        out[key] = null;
      } else {
        out[key] = detach(field, depth + 1);
      }
    }
    return out;
  };
  return clean(detach(raw, 0));
}

export function scopedThreadFamily(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  ctx?: StockScopeContext,
): { readonly snapshotSequence: 0; readonly threads: StockRecord[]; readonly admittedFamilyIds: Set<string> } {
  const fam = stockRecord(raw);
  const rawThreads = Array.isArray(fam?.threads) ? fam.threads : [];
  const admittedFamilyIds = admitLocalOwnerThreadFamily(rawThreads, scope, ctx?.engineEnvironmentId, ctx?.sideChatIds);
  const nextCtx: StockScopeContext = { ...ctx, admittedFamilyIds };
  const threads = rawThreads
    .map((row) => scopedThread(row, scope, clean, nextCtx))
    .filter((row): row is StockRecord => row !== null);
  return { snapshotSequence: 0, threads, admittedFamilyIds };
}

const messageFields = "id threadId runId nodeId role text streaming createdAt updatedAt createdBy creationSource context";
const baseItemFields = "id threadId runId nodeId type ordinal status title startedAt completedAt updatedAt " +
  "parentItemId providerThreadId providerTurnId nativeItemRef toolNonExecutionKind toolSurface toolIcon toolSource deferredWork";
const runFields = "id threadId ordinal providerInstanceId modelSelection providerThreadId userMessageId rootNodeId " +
  "activeAttemptId status queuePosition queueHeld explicitQueue freshContext requestedAt startedAt completedAt " +
  "checkpointId contextHandoffId failure error";

const itemExtraFieldsByType: Readonly<Record<string, string>> = {
  user_message: "messageId text textOmitted inputIntent freshContext context modelSwitch createdBy creationSource",
  assistant_message: "messageId text textOmitted phase delivery streaming",
  reasoning: "text textOmitted streaming",
  proposed_plan: "planId markdown streaming",
  todo_list: "planId steps explanation",
  user_input_request: "requestId questions questionAnswer responseMode",
  file_change: "fileName additions deletions diffStr oldStr newStr changes",
  command_execution: "input output outputOmitted outputIndicatesFailure exitCode monitor completionWake",
  file_search: "pattern results",
  web_search: "patterns results",
  approval_request: "requestId requestKind prompt reason fullAccessOverride appName pushHooks options",
  checkpoint: "checkpointId scopeId files filesTotal filesOmitted",
  run_interrupt_request: "message unresponsiveAt",
  run_interrupt_result: "message",
  error: "failure retry",
  compaction: "driver summary beforeTokenCount afterTokenCount",
  handoff: "contextHandoffId fromProviderThreadIds toProviderThreadId fromProviderInstanceIds " +
    "toProviderInstanceId fromModelSelections toModel strategy summary",
  secret_request: "label reason url placeholder delivery fields secretStatus",
  feedback_request: "preview conversationTrace feedbackStatus",
  subagent: "subagentId origin driver providerInstanceId prompt progress result promptOmitted resultOmitted",
  dynamic_tool: "toolName viewedImagePath input output outputOmitted",
  // Local owner only. The peer project a move request names is added after its own check.
  handoff_request: "environmentId label continuationPrompt handoffStatus acceptedEnvironmentId acceptedLabel " +
    "acceptedHandoffId failure",
  link_request: "url reason environmentId label hint requestedAccess linkStatus linkedEnvironmentId linkedLabel " +
    "linkedAccess failure",
};
const LOCAL_OWNER_ITEM_TYPES = new Set(["handoff_request", "link_request"]);

function sanitizeAttachmentsField(raw: unknown): StockRecord[] {
  return Array.isArray(raw) ? raw.flatMap((entry) => {
    const attachment = stockRecord(entry);
    return attachment?.type === "file" || attachment?.type === "image"
      ? [selectFields(attachment, "id type name mimeType sizeBytes")] : [];
  }) : [];
}

export function scopedTurnItem(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  ctx?: StockScopeContext,
): StockRecord | null {
  const row = stockRecord(raw);
  if (!row) return null;
  const item = ownedContent(row, scope, clean, "item", ctx);
  return stockRecord(item);
}

function ownedContent(
  row: StockRecord,
  scope: StockBinding,
  clean: StockClean,
  kind: "message" | "item" | "run",
  ctx?: StockScopeContext,
): unknown {
  const viewThreadId = viewThreadOf(scope, ctx);
  if (row.threadId !== viewThreadId || (row.senderThreadId != null && row.senderThreadId !== viewThreadId)) return undefined;
  if (kind === "item") {
    const type = typeof row.type === "string" ? row.type : "";
    if (!type || stockDisposition("event", `orchestrationV2.ts:${type}`) !== "scoped_stream") return undefined;
    if (type === "system_notice") {
      const signIn = stockRecord(row.mcpSignIn);
      if (signIn) {
        if (typeof signIn.server !== "string" || !STOCK_ID.test(signIn.server)) return undefined;
        const item = stockRecord(clean({
          ...selectFields(row, baseItemFields), message: "Connector needs sign-in.",
          ...(row.level ? { level: row.level } : {}),
          mcpSignIn: { server: signIn.server, requested: true },
        }));
        if (!stockRecord(item?.mcpSignIn)?.server) return undefined;
        const ownerProviderThread = ctx?.ownerConnectorSignIn ? stockMcpSignInProviderThread(row) : null;
        const providerThreadId = ctx?.ownerConnectorSignIn
          ? ownerProviderThread !== null && clean(ownerProviderThread) === ownerProviderThread ? ownerProviderThread : null
          : ctx?.withholdConnectorSignIn ? null : viewThreadId;
        return {
          ...item, providerThreadId,
          providerTurnId: null, nativeItemRef: null, parentItemId: null,
        };
      }
      const item = stockRecord(clean(selectFields(row, baseItemFields + " message level")));
      if (!item || typeof item.message !== "string") return undefined;
      return {
        providerThreadId: null, providerTurnId: null, nativeItemRef: null, parentItemId: null,
        ...item,
      };
    }
    if (LOCAL_OWNER_ITEM_TYPES.has(type) && !isLocalOwnerStockScope(scope)) return undefined;
    const extraKeys = itemExtraFieldsByType[type];
    if (!extraKeys) return undefined;
    const fields = selectFields(row, baseItemFields + " " + extraKeys);
    if (type === "user_message" || type === "assistant_message") {
      fields.attachments = sanitizeAttachmentsField(row.attachments);
    }
    const sanitized = stockRecord(clean(fields));
    if (!sanitized) return undefined;
    if (type === "handoff_request" && row.projectId !== undefined) {
      const projectId = cleanedIdentity(row.projectId, (value) => STOCK_ID.test(value), clean);
      if (!projectId) return undefined;
      sanitized.projectId = projectId;
    }
    if (type === "subagent") {
      const localChild =
        isLocalOwnerStockScope(scope) &&
        typeof row.childThreadId === "string" &&
        STOCK_THREAD_ID.test(row.childThreadId)
          ? row.childThreadId
          : null;
      sanitized.childThreadId = localChild;
      if (isLocalOwnerStockScope(scope) && row.worktreePath !== undefined) {
        const wt = scopedWorktreePath(row.worktreePath, scope, ctx?.canonicalizePath);
        if (wt !== null) sanitized.worktreePath = wt;
      }
    }
    const defaults = {
      providerThreadId: null, providerTurnId: null, nativeItemRef: null, parentItemId: null,
    };
    const merged: StockRecord = { ...defaults, ...sanitized };
    if ((type === "user_message" || type === "assistant_message" || type === "reasoning") &&
        typeof merged.text !== "string") {
      merged.text = "";
    }
    return merged;
  }
  const fields = selectFields(row, kind === "message" ? messageFields : runFields);
  if (kind === "message") fields.attachments = sanitizeAttachmentsField(row.attachments);
  const sanitized = stockRecord(clean(fields));
  if (!sanitized) return undefined;
  if (kind === "message" && typeof sanitized.text !== "string") sanitized.text = "";
  return sanitized;
}

function scopedOwnedRecord(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  subagent = false,
  ctx?: StockScopeContext,
): StockRecord | null {
  const row = stockRecord(raw);
  if (!row) return null;
  const viewThreadId = viewThreadOf(scope, ctx);
  if (Object.hasOwn(row, "threadId") && row.threadId !== viewThreadId) return null;
  if (subagent) {
    const { childThreadId: rawChild, remoteChild: _remote, ...rest } = row;
    const safe = stockRecord(clean(rest));
    if (!safe) return null;
    const localChild =
      isLocalOwnerStockScope(scope) &&
      typeof rawChild === "string" &&
      STOCK_THREAD_ID.test(rawChild)
        ? rawChild
        : null;
    const wt = isLocalOwnerStockScope(scope) && row.worktreePath !== undefined
      ? scopedWorktreePath(row.worktreePath, scope, ctx?.canonicalizePath)
      : null;
    return {
      ...safe,
      childThreadId: localChild,
      ...(wt !== null ? { worktreePath: wt } : {}),
    };
  }
  const source: StockRecord = Object.hasOwn(row, "startupPhaseThreadId") && row.startupPhaseThreadId !== viewThreadId
    ? (() => {
        const { startupPhaseThreadId: _foreignStartupThread, ...rest } = row;
        return rest;
      })()
    : row;
  const safe = stockRecord(clean(source));
  if (!safe) return null;
  if (Object.hasOwn(row, "cwd")) {
    safe.cwd = scope.workspaceRoot ?? "/";
  }
  if (Object.hasOwn(row, "repositoryPath") && typeof scope.workspaceRoot === "string" &&
      row.repositoryPath === scope.workspaceRoot) {
    safe.repositoryPath = scope.workspaceRoot;
  }
  if (isLocalOwnerStockScope(scope) && Array.isArray(row.pendingBackgroundTasks)) {
    safe.pendingBackgroundTasks = scopedPendingBackgroundTasks(
      row.pendingBackgroundTasks,
      scope,
      clean,
      ctx?.admittedFamilyIds,
    );
  }
  return safe;
}

export function scopedHistoryItems(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  ctx?: StockScopeContext,
): StockRecord[] {
  if (!Array.isArray(raw)) return [];
  return raw.flatMap((value) => {
    const row = stockRecord(value);
    const item = stockRecord(row?.item);
    if (!row || !item || row.sourceThreadId !== viewThreadOf(scope, ctx) || row.visibility !== "local") return [];
    const content = ownedContent(item, scope, clean, "item", ctx);
    const meta = content ? stockRecord(clean(selectFields(row, "position visibility sourceThreadId sourceItemId"))) : null;
    return meta ? [{ ...meta, item: content }] : [];
  });
}

const genericProjectionKeys = new Set([
  "attempts", "nodes", "providerSessions", "providerThreads", "providerTurns",
  "runtimeRequests", "plans", "checkpointScopes", "checkpoints",
  "contextHandoffs", "contextTransfers",
]);

export function scopedProjection(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  ctx?: StockScopeContext,
): StockRecord | null {
  if (isHostScopedStockBinding(scope)) return null;
  const projection = stockRecord(raw);
  const sideChatView = isSideChatView(scope, ctx);
  if (sideChatView && (stockRecord(projection?.thread)?.id !== ctx!.viewThreadId ||
      !isAdmittedSideChat(projection?.thread, scope, ctx?.admittedFamilyIds ?? new Set(), ctx?.sideChatIds))) {
    return null;
  }
  const thread = scopedThread(projection?.thread, scope, clean, ctx);
  if (!projection || !thread || (sideChatView && stockRecord(thread.lineage)?.sideChat !== true)) return null;
  const result: StockRecord = { thread, updatedAt: clean(projection.updatedAt) };
  for (const key of ["runs", "attempts", "nodes", "subagents", "providerSessions", "providerThreads", "providerTurns",
    "runtimeRequests", "messages", "plans", "turnItems", "checkpointScopes", "checkpoints",
    "contextHandoffs", "contextTransfers", "visibleTurnItems"]) {
    const rows = projection[key];
    if (key === "visibleTurnItems") {
      result[key] = scopedHistoryItems(rows, scope, clean, ctx);
      continue;
    }
    if (!Array.isArray(rows)) {
      result[key] = [];
      continue;
    }
    if (key === "messages" || key === "turnItems" || key === "runs") {
      const kind = key === "messages" ? "message" : key === "turnItems" ? "item" : "run";
      result[key] = rows.flatMap((value) => {
        const row = stockRecord(value);
        const sanitized = row && ownedContent(row, scope, clean, kind, ctx);
        return sanitized ? [sanitized] : [];
      });
    } else if (key === "subagents") {
      result[key] = rows.flatMap((value) => {
        const safe = scopedOwnedRecord(value, scope, clean, true, ctx);
        return safe ? [safe] : [];
      });
    } else if (genericProjectionKeys.has(key)) {
      result[key] = rows.flatMap((value) => {
        const safe = scopedOwnedRecord(value, scope, clean, false, ctx);
        return safe ? [safe] : [];
      });
    } else {
      result[key] = [];
    }
  }
  return result;
}

const threadPatchFields = "title status providerInstanceId modelSelection runtimeMode interactionMode branch " +
  "activeProviderThreadId activeRunId latestRunId latestRunRequestedAt latestRunStartedAt latestRunCompletedAt " +
  "latestRunStopRequested activityRunStartedAt activityRunStatus lastError lastErrorClass lastErrorCode " +
  "usageLimitResetAt pendingRuntimeRequest latestVisibleMessage latestUserMessageAt hasActionableProposedPlan " +
  "providerInstanceHistory itemCount visibleItemCount updatedAt archivedAt settledAt settledOverride lastVisitedAt";

const threadDomainEventTypes = new Set([
  "thread.archived",
  "thread.unarchived",
  "thread.metadata-updated",
  "thread.runtime-mode-updated",
  "thread.interaction-mode-updated",
  "thread.model-selection-updated",
  "thread.provider-switched",
  "thread.visited",
  "thread.settled",
  "thread.unsettled",
  "thread.snoozed",
  "thread.unsnoozed",
  "thread.pinned",
  "thread.unpinned",
  "thread.auto-settle-set",
  "thread.marked-unread",
  "thread.tags-updated",
  "thread.pin-reordered",
  "thread.active-reordered",
]);

const ownedRecordDomainEventTypes = new Set([
  "run-attempt.created",
  "run-attempt.updated",
  "node.updated",
  "provider-session.attached",
  "provider-session.updated",
  "provider-session.detached",
  "provider-thread.updated",
  "provider-turn.updated",
  "runtime-request.updated",
  "plan.updated",
  "checkpoint-scope.created",
  "checkpoint.captured",
  "checkpoint.rollback-requested",
  "context-handoff.updated",
  "context-transfer.created",
  "context-transfer.updated",
  "run.background-work-cancelled",
  "thread.visit-recorded",
]);

export function scopedStreamItem(
  method: string, raw: unknown, scope: StockBinding, clean: StockClean, sequence: number,
  makeCursor?: (raw: unknown) => string | null,
  ctx?: StockScopeContext,
): StockRecord | null {
  const item = stockRecord(raw);
  if (typeof item?.kind !== "string" || stockDisposition("event", `orchestrationV2.ts:${item.kind}`) !== "scoped_stream") return null;
  if (item.kind === "synchronized") return { kind: "synchronized" };
  const localOwner = isLocalOwnerStockScope(scope);
  if (method === "orchestration.subscribeShell") {
    if (item.kind === "snapshot") {
      // Enrichment snapshots carry partial repository-identity refreshes (often with empty threads)
      // and must never overwrite the authoritative scoped shell snapshot.
      if (item.resolvedRepositoryIdentityRoots !== undefined) return null;
      const snapshot = scopedShell(item.snapshot, scope, clean, ctx);
      return snapshot ? { kind: "snapshot", snapshot: { ...snapshot, snapshotSequence: sequence } } : null;
    }
    if (item.kind === "thread.updated") {
      const incoming = stockRecord(item.thread);
      let nextCtx = ctx;
      if (localOwner && incoming && typeof incoming.id === "string" && incoming.id !== scope.threadId) {
        const baseAdmitted = new Set<string>(ctx?.admittedFamilyIds ?? [scope.threadId]);
        baseAdmitted.delete(incoming.id);
        if (!isAdmittedSubagentChild(incoming, scope, baseAdmitted, ctx?.engineEnvironmentId, ctx?.sideChatIds)) {
          return null;
        }
        baseAdmitted.add(incoming.id);
        nextCtx = { ...ctx, admittedFamilyIds: baseAdmitted };
      }
      const thread = scopedThread(item.thread, scope, clean, nextCtx);
      return thread ? { kind: item.kind, sequence, location: item.location === "archive" ? "archive" : "active", thread } : null;
    }
    if (item.kind === "thread.patched" && typeof item.threadId === "string" &&
        (item.threadId === scope.threadId || (localOwner && Boolean(ctx?.admittedFamilyIds?.has(item.threadId))))) {
      const patch = stockRecord(item.patch);
      const safe = patch && stockRecord(clean(selectFields(patch, threadPatchFields)));
      if (!safe) return null;
      if (patch) {
        applyScopedTriageFields(patch, safe, clean);
      }
      if (patch && patch.goal !== undefined) {
        safe.goal = patch.goal === null ? null : scopedThreadGoal(patch.goal, clean);
      }
      if (localOwner && patch) {
        if (Object.hasOwn(patch, "worktreePath")) {
          safe.worktreePath = patch.worktreePath === null ? null : scopedWorktreePath(patch.worktreePath, scope, ctx?.canonicalizePath);
        }
        if (Array.isArray(patch.pendingBackgroundTasks)) {
          safe.pendingBackgroundTasks = scopedPendingBackgroundTasks(
            patch.pendingBackgroundTasks,
            scope,
            clean,
            ctx?.admittedFamilyIds,
          );
        }
        const runningCount = safeBoundInt(patch.runningSubagentCount, 0, 10_000);
        if (runningCount !== null) safe.runningSubagentCount = runningCount;
        if (item.threadId === scope.threadId) {
          applyScopedHandoffFields(patch, safe, clean);
          if (Object.hasOwn(patch, "linkedPullRequest")) {
            safe.linkedPullRequest = patch.linkedPullRequest === null
              ? null
              : scopedLinkedPullRequest(patch.linkedPullRequest, scope, clean);
          }
          if (Object.hasOwn(patch, "branchPullRequest")) {
            safe.branchPullRequest = patch.branchPullRequest === null
              ? null
              : scopedLinkedPullRequest(patch.branchPullRequest, scope, clean);
          }
          if (Array.isArray(patch.pullRequests)) {
            safe.pullRequests = patch.pullRequests
              .slice(0, MAX_THREAD_PRS)
              .map((link) => scopedThreadPullRequestLink(link, scope, clean))
              .filter((link): link is StockRecord => link !== null);
          }
          const toolOverrides = patch.toolOverrides === undefined ? null : scopedToolOverrides(patch.toolOverrides, clean);
          if (toolOverrides) safe.toolOverrides = toolOverrides;
        }
      }
      return {
        kind: item.kind, sequence, threadId: item.threadId,
        location: item.location === "archive" ? "archive" : "active", patch: safe,
      };
    }
    if (item.kind === "project.updated") {
      const project = scopedProject(item.project, scope, clean);
      return project ? { kind: item.kind, sequence, project } : null;
    }
    if (item.kind === "thread.removed" && typeof item.threadId === "string" &&
        (item.threadId === scope.threadId || (localOwner && Boolean(ctx?.admittedFamilyIds?.has(item.threadId))))) {
      return { kind: item.kind, sequence, threadId: item.threadId, location: item.location === "archive" ? "archive" : "active" };
    }
    if (item.kind === "project.removed" && item.projectId === scope.projectId) {
      return { kind: item.kind, sequence, projectId: scope.projectId };
    }
    return null;
  }
  if (item.kind === "snapshot") {
    const projection = scopedProjection(item.projection, scope, clean, ctx);
    if (!projection) return null;
    const historyCursor = makeCursor ? makeCursor(item.historyCursor) : null;
    return {
      kind: "snapshot",
      snapshotSequence: sequence,
      projection,
      ...(historyCursor ? { historyCursor } : {}),
      hasMoreHistory: historyCursor ? item.hasMoreHistory === true : false,
    };
  }
  if (item.kind === "text-delta") {
    if ((item.target !== "message" && item.target !== "turn-item" && item.target !== "plan") ||
        typeof item.id !== "string" || typeof item.offset !== "number" ||
        typeof item.chunk !== "string" || typeof item.occurredAt !== "string") return null;
    const safe = stockRecord(clean(selectFields(item,
      "kind target id mirrorItemId offset chunk occurredAt updatedAt mirrorUpdatedAt done")));
    return safe && typeof safe.chunk === "string" ? { ...safe, sequence } : null;
  }
  const event = stockRecord(item.event);
  const viewThreadId = viewThreadOf(scope, ctx);
  const primaryView = !isSideChatView(scope, ctx);
  if (item.kind !== "event" || event?.threadId !== viewThreadId || typeof event.type !== "string" ||
      stockDisposition("event", `orchestrationV2.ts:${event.type}`) !== "scoped_stream") return null;
  const row = stockRecord(event.payload);
  if (!row) return null;
  let payload: unknown = null;
  if (event.type === "message.updated") payload = ownedContent(row, scope, clean, "message", ctx);
  else if (event.type === "turn-item.updated") payload = ownedContent(row, scope, clean, "item", ctx);
  else if (event.type === "run.created" || event.type === "run.updated") payload = ownedContent(row, scope, clean, "run", ctx);
  else if (threadDomainEventTypes.has(event.type)) {
    payload = row.id === viewThreadId && (primaryView || isAdmittedSideChat(row, scope, ctx?.admittedFamilyIds ?? new Set(), ctx?.sideChatIds))
      ? scopedThread(row, scope, clean, ctx) : null;
  }
  // Pull request, issue and tool switch events stay the bound thread's own.
  else if (event.type === "thread.pull-request-synced" || event.type === "thread.issue-synced") {
    payload = localOwner && primaryView && row.id === scope.threadId ? scopedThread(row, scope, clean, ctx) : null;
  }
  else if (event.type === "thread.tool-overrides-updated") {
    payload = localOwner && primaryView && row.id === scope.threadId ? scopedThread(row, scope, clean, ctx) : null;
  }
  else if (event.type === "thread.pull-request-link-updated") payload = localOwner && primaryView ? scopedThreadPullRequestLink(row, scope, clean) : null;
  else if (event.type === "subagent.updated") payload = scopedOwnedRecord(row, scope, clean, true, ctx);
  else if (ownedRecordDomainEventTypes.has(event.type)) payload = scopedOwnedRecord(row, scope, clean, false, ctx);
  if (!payload) return null;
  const sanitized = stockRecord(clean({
    id: event.id, threadId: viewThreadId, runId: event.runId, nodeId: event.nodeId,
    driver: event.driver, providerInstanceId: event.providerInstanceId,
    occurredAt: event.occurredAt, type: event.type,
  }));
  return sanitized ? { kind: "event", sequence, event: { ...sanitized, payload } } : null;
}

export function scopedCommandOutputFrame(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || (row.kind !== "replace" && row.kind !== "append") ||
      stockDisposition("event", `orchestrationV2.ts:${row.kind}`) !== "scoped_stream" ||
      typeof row.text !== "string" || typeof row.truncated !== "boolean" || typeof row.running !== "boolean") {
    return null;
  }
  const text = clean(row.text);
  return typeof text === "string" ? { kind: row.kind, text, truncated: row.truncated, running: row.running } : null;
}

export function scopedPromptSuggestion(raw: unknown, clean: StockClean): StockRecord | null {
  if (raw === null) return null;
  const row = stockRecord(raw);
  if (!row || typeof row.runId !== "string" || typeof row.text !== "string") return null;
  const safe = stockRecord(clean({ runId: row.runId, text: row.text }));
  return safe && typeof safe.runId === "string" && typeof safe.text === "string" ? safe : null;
}

function scopedVcsLocal(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const local = stockRecord(raw);
  if (!local) return null;
  const safe = stockRecord(clean(local));
  if (!safe) return null;
  const wt = stockRecord(safe.workingTree);
  if (wt && scope.workspaceRoot) {
    safe.workingTree = { ...wt, rootPath: scope.workspaceRoot };
  }
  return safe;
}

export function scopedVcsStatusValue(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row) return null;
  if (row.omitted === true) return stockRecord(clean(row));
  return scopedVcsLocal(row, scope, clean);
}

export function scopedVcsStatusStreamEvent(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  const tag = typeof row?._tag === "string" ? row._tag : "";
  if (!row || !tag || stockDisposition("event", `git.ts:${tag}`) !== "scoped_stream") return null;
  if (tag === "snapshot") {
    const local = scopedVcsLocal(row.local, scope, clean);
    const remote = row.remote === null ? null : stockRecord(clean(row.remote));
    return local ? { _tag: "snapshot", local, remote: remote ?? null } : null;
  }
  if (tag === "localUpdated") {
    const local = scopedVcsLocal(row.local, scope, clean);
    return local ? { _tag: "localUpdated", local } : null;
  }
  if (tag === "remoteUpdated") {
    const remote = row.remote === null ? null : stockRecord(clean(row.remote));
    return { _tag: "remoteUpdated", remote: remote ?? null };
  }
  return null;
}

export function scopedVcsListRefs(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || !Array.isArray(row.refs)) return null;
  const refs = row.refs.flatMap((entry) => {
    const ref = stockRecord(entry);
    if (!ref) return [];
    const safe = stockRecord(clean(ref));
    if (!safe) return [];
    const wt = typeof scope.workspaceRoot === "string" && ref.worktreePath === scope.workspaceRoot
      ? scope.workspaceRoot : null;
    return [{ ...safe, worktreePath: wt }];
  });
  const base = stockRecord(clean(selectFields(row, "isAtRepositoryRoot isRepo hasPrimaryRemote nextCursor totalCount")));
  return base ? { ...base, refs } : null;
}

export function scopedGitActionEvent(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  const kind = typeof row?.kind === "string" ? row.kind : "";
  if (!row || !kind || stockDisposition("event", `git.ts:${kind}`) !== "scoped_stream" || !scope.workspaceRoot) return null;
  const safe = stockRecord(clean(row));
  return safe ? { ...safe, cwd: scope.workspaceRoot } : null;
}

export function scopedWorktreeSetupEvent(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  canonicalizePath?: (path: string) => string | null,
): StockRecord | null {
  if (raw === null) return null;
  const row = stockRecord(raw);
  if (!row || row.threadId !== scope.threadId) return null;
  const safe = stockRecord(clean(row));
  if (!safe) return null;
  return {
    ...safe,
    worktreePath: scopedWorktreePath(row.worktreePath, scope, canonicalizePath),
  };
}

export function scopedTerminalSnapshot(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const snap = stockRecord(raw);
  if (!snap || snap.threadId !== scope.threadId || !scope.workspaceRoot) return null;
  const safe = stockRecord(clean(snap));
  if (!safe) return null;
  return {
    ...safe,
    cwd: scope.workspaceRoot,
    worktreePath: snap.worktreePath === scope.workspaceRoot ? scope.workspaceRoot : null,
  };
}

export function scopedTerminalSummary(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const summary = stockRecord(raw);
  if (!summary || summary.threadId !== scope.threadId || !scope.workspaceRoot) return null;
  const safe = stockRecord(clean(summary));
  if (!safe) return null;
  return {
    ...safe,
    cwd: scope.workspaceRoot,
    worktreePath: summary.worktreePath === scope.workspaceRoot ? scope.workspaceRoot : null,
  };
}

export function scopedTerminalMetadataEvent(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  const type = typeof row?.type === "string" ? row.type : "";
  if (!row || !type || stockDisposition("event", `terminal.ts:${type}`) !== "scoped_stream") return null;
  if (type === "snapshot") {
    const list = Array.isArray(row.terminals) ? row.terminals : [];
    const terminals = list.map((t) => scopedTerminalSummary(t, scope, clean)).filter(Boolean);
    const managerId = typeof row.managerId === "string" ? clean(row.managerId) : undefined;
    return { type: "snapshot", terminals, ...(typeof managerId === "string" ? { managerId } : {}) };
  }
  if (type === "upsert") {
    const terminal = scopedTerminalSummary(row.terminal, scope, clean);
    return terminal ? { type: "upsert", terminal } : null;
  }
  if (type === "remove") {
    if (row.threadId !== scope.threadId || typeof row.terminalId !== "string") return null;
    const safe = stockRecord(clean({ type: "remove", threadId: scope.threadId, terminalId: row.terminalId }));
    return safe;
  }
  return null;
}

export function scopedTerminalAttachEvent(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  const type = typeof row?.type === "string" ? row.type : "";
  if (!row || !type || stockDisposition("event", `terminal.ts:${type}`) !== "scoped_stream") return null;
  if (type === "snapshot") {
    const snapshot = scopedTerminalSnapshot(row.snapshot, scope, clean);
    return snapshot ? { type: "snapshot", snapshot } : null;
  }
  if (row.threadId !== scope.threadId) return null;
  if (type === "started" || type === "restarted") {
    const snapshot = scopedTerminalSnapshot(row.snapshot, scope, clean);
    if (!snapshot) return null;
    const base = stockRecord(clean(selectFields(row, "type threadId terminalId sequence")));
    return base ? { ...base, snapshot } : null;
  }
  return stockRecord(clean(row));
}

export type ScopedPullRequestOutcome =
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false };

const PR_REFRESH_REASONS = new Set(["turn", "turn-pushed", "mutation", "checks-rerun", "invalidate"]);

function readOnlyPullRequestCapabilities(raw: unknown): StockRecord {
  const caps = stockRecord(raw);
  return {
    diff: false,
    comment: false,
    actions: [],
    mergeMethods: [],
    deleteBranch: false,
    updateMethods: [],
    search: caps?.search === true,
    reactions: false,
    review: {
      inlineComment: false,
      rangeComment: false,
      reply: false,
      resolve: false,
      verdicts: [],
    },
    reviewers: {
      request: false,
      listCandidates: false,
      searchCandidates: false,
    },
    edit: {
      changeRequest: false,
      comment: false,
      maintainerEdits: false,
    },
    stacks: caps?.stacks === true,
    stackActions: false,
    stackAutoMerge: false,
    labels: false,
    mentions: false,
    ...(caps?.checksAlwaysReport === true ? { checksAlwaysReport: true } : {}),
    withheldFileDiff: false,
  };
}

function contractEnumList(raw: unknown, allowed: ReadonlySet<string>): string[] {
  if (!Array.isArray(raw)) return [];
  return [...new Set(raw.filter((entry): entry is string => typeof entry === "string" && allowed.has(entry)))];
}

/**
 * The engine's own capabilities for the writable local owner, each boolean and enum array filtered
 * against the pinned contract. The diff stays off on every path: `POST /api/pull-requests/diff`
 * is not admitted, so offering it would only fail.
 */
function writablePullRequestCapabilities(raw: unknown): StockRecord {
  const caps = stockRecord(raw) ?? {};
  const review = stockRecord(caps.review) ?? {};
  const reviewers = stockRecord(caps.reviewers) ?? {};
  const edit = stockRecord(caps.edit) ?? {};
  const out: StockRecord = {
    diff: false,
    comment: caps.comment === true,
    actions: contractEnumList(caps.actions, PR_ACTIONS),
    mergeMethods: contractEnumList(caps.mergeMethods, PR_MERGE_METHODS),
    deleteBranch: caps.deleteBranch === true,
    updateMethods: contractEnumList(caps.updateMethods, PR_UPDATE_METHODS),
    search: caps.search === true,
    reactions: caps.reactions === true,
    review: {
      inlineComment: review.inlineComment === true,
      rangeComment: review.rangeComment === true,
      reply: review.reply === true,
      resolve: review.resolve === true,
      verdicts: contractEnumList(review.verdicts, PR_VERDICTS),
    },
    reviewers: {
      request: reviewers.request === true,
      listCandidates: reviewers.listCandidates === true,
      searchCandidates: reviewers.searchCandidates === true,
    },
    edit: {
      changeRequest: edit.changeRequest === true,
      comment: edit.comment === true,
      maintainerEdits: edit.maintainerEdits === true,
    },
    stacks: caps.stacks === true,
    stackActions: caps.stackActions === true,
    stackAutoMerge: caps.stackAutoMerge === true,
    labels: caps.labels === true,
    mentions: caps.mentions === true,
    withheldFileDiff: false,
  };
  if (typeof caps.viewedFiles === "string" && PR_VIEWED_FILE_STORES.has(caps.viewedFiles)) out.viewedFiles = caps.viewedFiles;
  if (Array.isArray(caps.referenceSigils)) out.referenceSigils = contractEnumList(caps.referenceSigils, PR_SIGILS);
  if (caps.checksAlwaysReport === true) out.checksAlwaysReport = true;
  return out;
}

/**
 * The engine's viewer permissions for the writable local owner. Upstream grants an unreported
 * optional permission, so an absent optional field stays absent instead of becoming false.
 */
function writablePullRequestViewerPermissions(raw: unknown): StockRecord {
  const perms = stockRecord(raw) ?? {};
  const out: StockRecord = {
    actions: contractEnumList(perms.actions, PR_ACTIONS),
    comment: perms.comment === true,
    resolve: perms.resolve === true,
    verdicts: contractEnumList(perms.verdicts, PR_VERDICTS),
    requestReviewers: perms.requestReviewers === true,
  };
  for (const key of ["stackRebase", "labels", "editChangeRequest", "maintainerEdits"] as const) {
    if (typeof perms[key] === "boolean") out[key] = perms[key];
  }
  if (Array.isArray(perms.updateMethods)) out.updateMethods = contractEnumList(perms.updateMethods, PR_UPDATE_METHODS);
  return out;
}

function pullRequestCapabilities(raw: unknown, writable: boolean): StockRecord {
  return writable ? writablePullRequestCapabilities(raw) : readOnlyPullRequestCapabilities(raw);
}

function pullRequestViewerPermissions(raw: unknown, writable: boolean): StockRecord {
  return writable ? writablePullRequestViewerPermissions(raw) : readOnlyPullRequestViewerPermissions();
}

function readOnlyPullRequestViewerPermissions(): StockRecord {
  return {
    stackRebase: false,
    actions: [],
    comment: false,
    resolve: false,
    verdicts: [],
    requestReviewers: false,
    updateMethods: [],
    labels: false,
    editChangeRequest: false,
    maintainerEdits: false,
  };
}

function sanitizePrComment(raw: unknown, clean: StockClean, writable: boolean): StockRecord | null {
  const safe = stockRecord(clean(raw));
  if (!safe || typeof safe.id !== "string" || typeof safe.body !== "string") return null;
  return { ...safe, canEdit: writable && stockRecord(raw)?.canEdit === true };
}

function sanitizePrThread(raw: unknown, clean: StockClean, writable: boolean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || !Array.isArray(row.comments)) return null;
  const safe = stockRecord(clean(row));
  if (!safe || typeof safe.id !== "string") return null;
  const comments = row.comments
    .map((entry) => sanitizePrComment(entry, clean, writable))
    .filter((entry): entry is StockRecord => entry !== null);
  return { ...safe, comments, canResolve: writable && row.canResolve === true };
}

function cleanRecordList(raw: unknown, clean: StockClean): StockRecord[] {
  return Array.isArray(raw)
    ? raw.map((item) => stockRecord(clean(item))).filter((item): item is StockRecord => item !== null)
    : [];
}

function isProjectBoundPrCursorKey(
  key: string,
  projectId: string,
  admittedRepos: ReadonlyArray<{ readonly host: string; readonly repository: string }>,
): boolean {
  if (!key || key.length > 256 || key in Object.prototype || /[\x00-\x1f\x7f]/.test(key)) return false;
  if (key === projectId) return true;
  if (key.startsWith(projectId)) {
    const next = key[projectId.length];
    if (next === " " || next === ":" || next === "/" || next === "|") return true;
  }
  const keyLower = key.toLowerCase();
  for (const { host, repository } of admittedRepos) {
    const hostLower = host.toLowerCase();
    const repoLower = repository.toLowerCase();
    for (const sep of [" ", ":", "/"]) {
      const exact = `${hostLower}${sep}${repoLower}`;
      if (keyLower === exact) return true;
      if (keyLower.startsWith(exact)) {
        const next = keyLower[exact.length];
        if (next === " " || next === ":" || next === "|" || next === "?" || next === "#") return true;
      }
    }
  }
  return false;
}

export function scopedPullRequestResult(
  method: string,
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  admittedFamilyIds?: ReadonlySet<string>,
  mintPrCursor?: (rawKey: string, rawValue: string) => { readonly key: string; readonly value: string } | null,
): ScopedPullRequestOutcome {
  const disposition = stockDisposition("rpc", method);
  const writable = isWritable(scope);
  if (!isLocalOwnerStockScope(scope) ||
      (disposition !== "scoped_read" && !(disposition === "scoped_write" && writable))) {
    return { ok: false };
  }
  switch (method) {
    // Void on the contract: whatever the engine returned stays on the host.
    case "pullRequests.invalidate":
    case "pullRequests.reportState":
    case "pullRequests.setFilesViewed":
    case "pullRequests.update":
    case "pullRequests.comment":
    case "pullRequests.updateComment":
    case "pullRequests.submitReview":
    case "pullRequests.replyToThread":
    case "pullRequests.setThreadResolution":
    case "pullRequests.setReaction":
    case "pullRequests.requestReviewers":
    case "pullRequests.setLabels":
      return { ok: true, value: undefined };
    case "pullRequests.runAction": {
      if (raw === undefined || raw === null) return { ok: true, value: undefined };
      const row = stockRecord(raw);
      if (!row || row.projectId !== scope.projectId) return { ok: false };
      const safe = stockRecord(clean(row));
      if (!safe || safe.projectId !== scope.projectId || typeof safe.url !== "string") return { ok: false };
      return { ok: true, value: safe };
    }
    case "pullRequests.reviewGuide":
    case "pullRequests.generateReviewGuide": {
      const row = stockRecord(raw);
      if (!row) return { ok: false };
      const safe = stockRecord(clean(row));
      if (!safe) return { ok: false };
      return {
        ok: true,
        value: {
          guide: row.guide === null ? null : (stockRecord(safe.guide) ?? null),
          run: row.run === null ? null : (stockRecord(safe.run) ?? null),
          currentHeadSha: typeof safe.currentHeadSha === "string" ? safe.currentHeadSha : null,
        },
      };
    }
    case "pullRequests.reviewerCandidates":
    case "pullRequests.labelCandidates": {
      const row = stockRecord(raw);
      if (!row || !Array.isArray(row.candidates)) return { ok: false };
      return { ok: true, value: { candidates: cleanRecordList(row.candidates, clean), truncated: row.truncated === true } };
    }
    case "pullRequests.routingIdentity": {
      const safe = stockRecord(clean(raw));
      if (!safe || typeof safe.accountId !== "string" || typeof safe.host !== "string" ||
          typeof safe.provider !== "string" || typeof safe.viewer !== "string") return { ok: false };
      return {
        ok: true,
        value: { accountId: safe.accountId, host: safe.host, provider: safe.provider, viewer: safe.viewer },
      };
    }
    case "pullRequests.list": {
      const row = stockRecord(raw);
      if (!row) return { ok: false };
      const rawProviders = Array.isArray(row.providers) ? row.providers : [];
      const providers: StockRecord[] = rawProviders.flatMap((entry) => {
        const provider = stockRecord(entry);
        if (!provider) return [];
        const rawProjectIds = provider.projectIds;
        if (
          !Array.isArray(rawProjectIds) ||
          rawProjectIds.length === 0 ||
          !rawProjectIds.every((id) => typeof id === "string" && id.trim().length > 0) ||
          !rawProjectIds.includes(scope.projectId)
        ) {
          return [];
        }
        const { projectIds: _pids, actions: rawActions, ...rest } = provider;
        const safe = stockRecord(clean(rest));
        if (!safe || typeof safe.host !== "string") return [];
        // The list's quick actions follow the engine only for the writable owner. An unreported
        // list stays unreported, so the client falls back to the provider's own defaults.
        if (isWritable(scope)) {
          return [{
            ...safe, projectCount: 1, projectIds: [scope.projectId],
            ...(Array.isArray(rawActions) ? { actions: contractEnumList(rawActions, PR_ACTIONS) } : {}),
          }];
        }
        return [{ ...safe, projectCount: 1, projectIds: [scope.projectId], actions: [] }];
      });
      const rawEntries = Array.isArray(row.entries) ? row.entries : [];
      const entries = rawEntries.flatMap((entry) => {
        const pr = stockRecord(entry);
        if (!pr || pr.projectId !== scope.projectId) return [];
        const safe = stockRecord(clean(pr));
        if (!safe || safe.projectId !== scope.projectId || typeof safe.url !== "string") return [];
        return [safe];
      });
      const rawErrors = Array.isArray(row.errors) ? row.errors : [];
      const errors = rawErrors.flatMap((entry) => {
        const err = stockRecord(entry);
        if (!err || err.projectId !== scope.projectId) return [];
        const safe = stockRecord(clean(err));
        return safe && safe.projectId === scope.projectId ? [safe] : [];
      });
      const allowedHosts = new Set<string>();
      for (const p of providers) {
        if (typeof p.host === "string") allowedHosts.add(p.host);
      }
      const admittedRepos: Array<{ readonly host: string; readonly repository: string }> = [];
      for (const e of entries) {
        if (typeof e.host === "string") {
          allowedHosts.add(e.host);
          if (typeof e.repository === "string") {
            admittedRepos.push({ host: e.host, repository: e.repository });
          }
        }
      }
      const viewers: Record<string, string> = {};
      const rawViewers = stockRecord(row.viewers);
      if (rawViewers) {
        for (const [host, viewer] of Object.entries(rawViewers)) {
          if (!allowedHosts.has(host)) continue;
          const safeViewer = clean(viewer);
          if (typeof safeViewer === "string" && safeViewer.trim().length > 0) {
            viewers[host] = safeViewer;
          }
        }
      }
      const nextCursors: Record<string, string> = {};
      const rawCursors = stockRecord(row.nextCursors);
      if (rawCursors) {
        for (const [key, cursor] of Object.entries(rawCursors)) {
          if (!isProjectBoundPrCursorKey(key, scope.projectId, admittedRepos)) continue;
          const safeCursor = clean(cursor);
          if (typeof safeCursor !== "string" || safeCursor.trim().length === 0) continue;
          if (mintPrCursor) {
            const minted = mintPrCursor(key, safeCursor.trim());
            if (minted && minted.key && !(minted.key in Object.prototype) && minted.value) {
              nextCursors[minted.key] = minted.value;
            }
          } else {
            nextCursors[key] = safeCursor.trim();
          }
        }
      }
      return {
        ok: true,
        value: {
          viewers,
          providers,
          entries,
          errors,
          truncated: row.truncated === true,
          nextCursors,
        },
      };
    }
    case "pullRequests.listStats": {
      const row = stockRecord(raw);
      if (!row || !Array.isArray(row.stats)) return { ok: false };
      const stats = row.stats.flatMap((entry) => {
        const stat = stockRecord(entry);
        if (!stat || stat.projectId !== scope.projectId) return [];
        const safe = stockRecord(clean(stat));
        return safe && safe.projectId === scope.projectId ? [safe] : [];
      });
      return { ok: true, value: { stats } };
    }
    case "pullRequests.filterOptions": {
      const row = stockRecord(raw);
      if (!row) return { ok: false };
      const labels = Array.isArray(row.labels)
        ? row.labels.map((item) => stockRecord(clean(item))).filter((item): item is StockRecord => item !== null)
        : [];
      const authors = Array.isArray(row.authors)
        ? row.authors.map((item) => stockRecord(clean(item))).filter((item): item is StockRecord => item !== null)
        : [];
      const references = Array.isArray(row.references)
        ? row.references.map((item) => stockRecord(clean(item))).filter((item): item is StockRecord => item !== null)
        : [];
      return {
        ok: true,
        value: {
          labels,
          authors,
          references,
          truncated: row.truncated === true,
        },
      };
    }
    case "pullRequests.routing": {
      const row = stockRecord(raw);
      if (!row) return { ok: false };
      const safe = stockRecord(clean(row));
      if (!safe || typeof safe.accountId !== "string" || typeof safe.host !== "string" ||
          typeof safe.provider !== "string" || typeof safe.viewer !== "string" ||
          typeof safe.projectTitle !== "string") {
        return { ok: false };
      }
      return { ok: true, value: { ...safe, workspaceRoot: scope.workspaceRoot ?? "/" } };
    }
    case "pullRequests.summary":
    case "pullRequests.preview": {
      const row = stockRecord(raw);
      if (!row || row.projectId !== scope.projectId) return { ok: false };
      const safe = stockRecord(clean(row));
      if (!safe || safe.projectId !== scope.projectId || typeof safe.url !== "string") return { ok: false };
      return { ok: true, value: safe };
    }
    case "pullRequests.detail": {
      const row = stockRecord(raw);
      if (!row || row.projectId !== scope.projectId) return { ok: false };
      const safe = stockRecord(clean(row));
      if (!safe || safe.projectId !== scope.projectId || typeof safe.url !== "string") return { ok: false };
      return {
        ok: true,
        value: {
          ...safe,
          workspaceRoot: scope.workspaceRoot ?? "/",
          capabilities: pullRequestCapabilities(row.capabilities, writable),
          viewerPermissions: pullRequestViewerPermissions(row.viewerPermissions, writable),
        },
      };
    }
    case "pullRequests.checks": {
      if (raw === null) return { ok: true, value: null };
      const row = stockRecord(raw);
      if (!row) return { ok: false };
      const safe = stockRecord(clean(row));
      if (!safe || !Array.isArray(safe.checks)) return { ok: false };
      return { ok: true, value: safe };
    }
    case "pullRequests.stack": {
      if (raw === null) return { ok: true, value: null };
      const row = stockRecord(raw);
      if (!row) return { ok: false };
      const safe = stockRecord(clean(row));
      if (!safe || !Array.isArray(safe.layers) || typeof safe.url !== "string") return { ok: false };
      return { ok: true, value: safe };
    }
    case "pullRequests.changeBreakdown": {
      if (raw === null) return { ok: true, value: null };
      const row = stockRecord(raw);
      if (!row) return { ok: false };
      const safe = stockRecord(clean(row));
      return safe ? { ok: true, value: safe } : { ok: false };
    }
    case "pullRequests.activity": {
      const row = stockRecord(raw);
      if (!row) return { ok: false };
      const safe = stockRecord(clean(row));
      if (!safe) return { ok: false };
      const comments = Array.isArray(row.comments)
        ? row.comments
          .map((entry) => sanitizePrComment(entry, clean, writable))
          .filter((entry): entry is StockRecord => entry !== null)
        : [];
      const reviewThreads = Array.isArray(row.reviewThreads)
        ? row.reviewThreads
          .map((entry) => sanitizePrThread(entry, clean, writable))
          .filter((entry): entry is StockRecord => entry !== null)
        : [];
      const overviewThreads = Array.isArray(row.overviewThreads)
        ? row.overviewThreads
          .map((entry) => sanitizePrThread(entry, clean, writable))
          .filter((entry): entry is StockRecord => entry !== null)
        : undefined;
      return {
        ok: true,
        value: {
          ...safe,
          comments,
          reviewThreads,
          ...(overviewThreads !== undefined ? { overviewThreads } : {}),
        },
      };
    }
    case "pullRequests.threadComments": {
      const row = stockRecord(raw);
      if (!row || !Array.isArray(row.comments)) return { ok: false };
      const comments = row.comments
        .map((entry) => sanitizePrComment(entry, clean, writable))
        .filter((entry): entry is StockRecord => entry !== null);
      const nextCursor = row.nextCursor === null
        ? null
        : (typeof clean(row.nextCursor) === "string" ? clean(row.nextCursor) as string : null);
      const hiddenCount = safeBoundInt(row.hiddenCount, 0, Number.MAX_SAFE_INTEGER);
      return {
        ok: true,
        value: {
          comments,
          nextCursor,
          ...(hiddenCount !== null ? { hiddenCount } : {}),
        },
      };
    }
    case "pullRequests.linkedThreads": {
      const row = stockRecord(raw);
      if (!row || !Array.isArray(row.threads)) return { ok: false };
      const threads = row.threads.flatMap((entry) => {
        const thread = stockRecord(entry);
        if (!thread || thread.projectId !== scope.projectId || typeof thread.id !== "string") return [];
        const admitted = thread.id === scope.threadId || Boolean(admittedFamilyIds?.has(thread.id));
        if (!admitted) return [];
        const safe = stockRecord(clean(selectFields(thread, "id projectId title archivedAt settled")));
        return safe && safe.id === thread.id && safe.projectId === scope.projectId ? [safe] : [];
      });
      return { ok: true, value: { threads } };
    }
    case "pullRequests.diffFileContents": {
      const row = stockRecord(raw);
      if (!row || typeof row.oldContents !== "string" || typeof row.newContents !== "string") {
        return { ok: false };
      }
      const oldContents = clean(row.oldContents);
      const newContents = clean(row.newContents);
      if (typeof oldContents !== "string" || typeof newContents !== "string") return { ok: false };
      return { ok: true, value: { oldContents, newContents } };
    }
    case "pullRequests.filesViewed": {
      const row = stockRecord(raw);
      if (!row || !Array.isArray(row.files)) return { ok: false };
      const safe = stockRecord(clean(row));
      if (!safe || !Array.isArray(safe.files)) return { ok: false };
      return { ok: true, value: { files: safe.files, truncated: safe.truncated === true } };
    }
    default:
      return { ok: false };
  }
}

export function scopedPullRequestRefreshEvent(
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
): StockRecord | number | null {
  if (!isLocalOwnerStockScope(scope)) return null;
  if (typeof raw === "number") {
    return safeBoundInt(raw, 0, Number.MAX_SAFE_INTEGER);
  }
  const row = stockRecord(raw);
  const revision = safeBoundInt(row?.revision, 0, Number.MAX_SAFE_INTEGER);
  if (!row || revision === null) return null;
  const out: StockRecord = { revision };
  if (typeof row.streamId === "string") {
    const streamId = clean(row.streamId);
    if (typeof streamId === "string" && streamId.trim().length > 0) out.streamId = streamId;
  }
  if (typeof row.reason === "string" && PR_REFRESH_REASONS.has(row.reason)) {
    out.reason = row.reason;
  }
  if (row.scope !== undefined) {
    const refreshScope = stockRecord(row.scope);
    if (!refreshScope) return null;
    const hasProjectFilter =
      refreshScope.projectId !== undefined ||
      refreshScope.projectIds !== undefined ||
      refreshScope.reference !== undefined;
    if (hasProjectFilter) {
      const refObj = stockRecord(refreshScope.reference);
      const matchesProject =
        refreshScope.projectId === scope.projectId ||
        (Array.isArray(refreshScope.projectIds) && refreshScope.projectIds.includes(scope.projectId)) ||
        refObj?.projectId === scope.projectId;
      if (!matchesProject) return null;
      const outScope: StockRecord = { projectId: scope.projectId };
      if (Array.isArray(refreshScope.projectIds)) {
        outScope.projectIds = [scope.projectId];
      }
      if (Array.isArray(refreshScope.repositories)) {
        const repositories = refreshScope.repositories.flatMap((entry) => {
          const repo = stockRecord(entry);
          const host = safePrHost(repo?.host);
          const repository = safePrRepo(repo?.repository);
          if (!host || !repository) return [];
          const safe = stockRecord(clean({ host, repository }));
          return safe && typeof safe.host === "string" && typeof safe.repository === "string" ? [safe] : [];
        });
        if (repositories.length > 0) outScope.repositories = repositories;
      }
      if (refObj && refObj.projectId === scope.projectId) {
        const safeRef = scopedPullRequestRef(refObj, scope);
        if (safeRef) outScope.reference = safeRef;
      }
      out.scope = outScope;
    }
    // If refreshScope had only repositories and no project identity, drop scope so foreign
    // repository names cannot leak across projects while keeping the revision wake signal.
  }
  return out;
}

export function scopedPullRequestLinkedThreadRefreshEvent(raw: unknown, scope: StockBinding): number | null {
  if (!isLocalOwnerStockScope(scope)) return null;
  return safeBoundInt(raw, 0, Number.MAX_SAFE_INTEGER);
}

function admittedLinkedThreads(
  raw: unknown, scope: StockBinding, clean: StockClean, admittedFamilyIds?: ReadonlySet<string>,
): StockRecord[] | null {
  const row = stockRecord(raw);
  if (!row || !Array.isArray(row.threads)) return null;
  return row.threads.flatMap((entry) => {
    const thread = stockRecord(entry);
    if (!thread || thread.projectId !== scope.projectId || typeof thread.id !== "string") return [];
    const admitted = thread.id === scope.threadId || Boolean(admittedFamilyIds?.has(thread.id));
    if (!admitted) return [];
    const safe = stockRecord(clean(selectFields(thread, "id projectId title archivedAt settled")));
    return safe && safe.id === thread.id && safe.projectId === scope.projectId ? [safe] : [];
  });
}

const ISSUE_VIEWER_PERMISSIONS_READ_ONLY = Object.freeze({
  setState: false, comment: false, edit: false, labels: false, assignees: false,
});

/**
 * Issue reads and writes for the local owner. Every row that names a project must name the bound
 * one; a row of another project drops out, never the whole answer. Paging is not admitted, so a
 * listing never offers a continuation.
 */
export function scopedIssueResult(
  method: string,
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  admittedFamilyIds?: ReadonlySet<string>,
): ScopedPullRequestOutcome {
  const disposition = stockDisposition("rpc", method);
  const writable = isWritable(scope);
  if (!isLocalOwnerStockScope(scope) ||
      (disposition !== "scoped_read" && !(disposition === "scoped_write" && writable))) {
    return { ok: false };
  }
  switch (method) {
    case "issues.comment":
    case "issues.update":
    case "issues.setState":
    case "issues.react":
      return { ok: true, value: undefined };
    case "issues.list": {
      const row = stockRecord(raw);
      if (!row) return { ok: false };
      const entries = (Array.isArray(row.entries) ? row.entries : []).flatMap((entry) => {
        const issue = stockRecord(entry);
        if (!issue || issue.projectId !== scope.projectId) return [];
        const safe = stockRecord(clean(issue));
        return safe && safe.projectId === scope.projectId && typeof safe.url === "string" ? [safe] : [];
      });
      const errors = (Array.isArray(row.errors) ? row.errors : []).flatMap((entry) => {
        const error = stockRecord(entry);
        if (!error || error.projectId !== scope.projectId) return [];
        const safe = stockRecord(clean(error));
        return safe && safe.projectId === scope.projectId ? [safe] : [];
      });
      const scopes = Array.isArray(row.scopes)
        ? row.scopes.flatMap((entry) => {
            const issueScope = stockRecord(entry);
            if (!issueScope || issueScope.projectId !== scope.projectId) return [];
            const safe = stockRecord(clean(selectFields(issueScope, "projectId tracker host scope")));
            return safe && safe.projectId === scope.projectId ? [safe] : [];
          })
        : undefined;
      const reached = new Set<string>();
      for (const entry of [...entries, ...(scopes ?? [])]) {
        if (typeof entry.tracker === "string" && typeof entry.host === "string") reached.add(`${entry.tracker}\n${entry.host}`);
      }
      const trackers = (Array.isArray(row.trackers) ? row.trackers : []).flatMap((entry) => {
        const tracker = stockRecord(entry);
        if (!tracker || typeof tracker.tracker !== "string" || typeof tracker.host !== "string" ||
            !reached.has(`${tracker.tracker}\n${tracker.host}`)) return [];
        const safe = stockRecord(clean(tracker));
        return safe && typeof safe.host === "string" ? [{ ...safe, host: safe.host, projectCount: 1 }] : [];
      });
      const hosts = new Set(trackers.map((tracker) => tracker.host as string));
      const viewers: Record<string, string> = {};
      for (const [host, viewer] of Object.entries(stockRecord(row.viewers) ?? {})) {
        if (!hosts.has(host) || host in Object.prototype) continue;
        const safeViewer = clean(viewer);
        if (typeof safeViewer === "string" && safeViewer.trim()) viewers[host] = safeViewer;
      }
      return {
        ok: true,
        value: { viewers, trackers, entries, errors, nextCursors: {}, ...(scopes !== undefined ? { scopes } : {}) },
      };
    }
    case "issues.detail": {
      const row = stockRecord(raw);
      if (!row || row.projectId !== scope.projectId) return { ok: false };
      const safe = stockRecord(clean(row));
      if (!safe || safe.projectId !== scope.projectId || typeof safe.url !== "string") return { ok: false };
      if (writable) return { ok: true, value: safe };
      return {
        ok: true,
        value: { ...safe, writable: false, states: [], viewerPermissions: { ...ISSUE_VIEWER_PERMISSIONS_READ_ONLY } },
      };
    }
    case "issues.comments": {
      const row = stockRecord(raw);
      if (!row || !Array.isArray(row.comments)) return { ok: false };
      const nextCursor = typeof row.nextCursor === "string" ? clean(row.nextCursor) : null;
      return {
        ok: true,
        value: { comments: cleanRecordList(row.comments, clean), nextCursor: typeof nextCursor === "string" ? nextCursor : null },
      };
    }
    case "issues.templates": {
      const safe = stockRecord(clean(raw));
      if (!safe || !Array.isArray(safe.templates)) return { ok: false };
      return { ok: true, value: { ...safe, blankIssuesEnabled: safe.blankIssuesEnabled === true } };
    }
    case "issues.candidates": {
      const row = stockRecord(raw);
      if (!row) return { ok: false };
      return {
        ok: true,
        value: {
          labels: cleanRecordList(row.labels, clean),
          assignees: cleanRecordList(row.assignees, clean),
          ...(typeof row.assigneeSearch === "boolean" ? { assigneeSearch: row.assigneeSearch } : {}),
          truncated: row.truncated === true,
        },
      };
    }
    case "issues.create": {
      const safe = stockRecord(clean(raw));
      if (!safe || typeof safe.key !== "string" || typeof safe.displayKey !== "string" || typeof safe.url !== "string") {
        return { ok: false };
      }
      return { ok: true, value: { key: safe.key, displayKey: safe.displayKey, url: safe.url } };
    }
    case "issues.linkedThreads": {
      const threads = admittedLinkedThreads(raw, scope, clean, admittedFamilyIds);
      return threads ? { ok: true, value: { threads } } : { ok: false };
    }
    case "issueTrackers.list": {
      const value = scopedIssueTrackerConnectionList(raw, scope, clean);
      return value ? { ok: true, value } : { ok: false };
    }
    default:
      return { ok: false };
  }
}

function scopedTrackerCredential(raw: unknown, clean: StockClean): StockRecord | null {
  const credential = stockRecord(raw);
  const label = typeof credential?.label === "string" ? clean(credential.label) : undefined;
  if (!credential || typeof label !== "string" || !label.trim()) return null;
  const helpUrl = credential.helpUrl === null ? null : safeHttpsPrUrl(credential.helpUrl);
  const out: StockRecord = { label, helpUrl };
  if (Array.isArray(credential.fields)) {
    out.fields = credential.fields.slice(0, 16).flatMap((entry) => {
      const field = stockRecord(entry);
      const safe = field ? stockRecord(clean(selectFields(field, "key label placeholder"))) : null;
      if (!safe || typeof safe.key !== "string" || typeof safe.label !== "string") return [];
      return [{ key: safe.key, label: safe.label, placeholder: typeof safe.placeholder === "string" ? safe.placeholder : null }];
    });
  }
  return out;
}

/**
 * One `IssueTrackerConnection`. `credential` describes the form, never a secret, but its key name
 * is one `clean` strips, so it is rebuilt field by field. A connection whose rebuilt form is
 * unusable drops out.
 */
export function scopedIssueTrackerConnection(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  if (!isLocalOwnerStockScope(scope)) return null;
  const row = stockRecord(raw);
  if (!row) return null;
  const { credential: rawCredential, ...rest } = row;
  const safe = stockRecord(clean(rest));
  const credential = scopedTrackerCredential(rawCredential, clean);
  if (!safe || !credential || typeof safe.tracker !== "string" || typeof safe.host !== "string" ||
      typeof safe.displayName !== "string" || typeof safe.scopeNoun !== "string") return null;
  return {
    ...safe,
    credential,
    connected: safe.connected === true,
    account: typeof safe.account === "string" ? safe.account : null,
    detail: typeof safe.detail === "string" ? safe.detail : null,
    scopes: Array.isArray(safe.scopes) ? safe.scopes : [],
  };
}

function scopedTrackerBindings(raw: unknown, scope: StockBinding, clean: StockClean): Record<string, StockRecord> {
  const binding = stockRecord(stockRecord(raw)?.[scope.projectId]);
  const safe = binding ? stockRecord(clean(selectFields(binding, "tracker accountId scope additionalScopes"))) : null;
  return safe && typeof safe.tracker === "string" && typeof safe.scope === "string" ? { [scope.projectId]: safe } : {};
}

const TRACKER_ACCOUNT_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;

/**
 * A tracker account's identity, read from the engine's raw row before any cleaning: its kind, and
 * for an added account its explicit id. A first account carries no id; an added one must carry a
 * valid one. Anything else has no identity and discloses nothing.
 */
function trackerAccountKey(tracker: unknown, accountId: unknown, added: boolean): string | null {
  if (typeof tracker !== "string" || !TRACKER_KIND.test(tracker)) return null;
  if (!added) return accountId === undefined ? `${tracker}\n` : null;
  return typeof accountId === "string" && TRACKER_ACCOUNT_ID.test(accountId) ? `${tracker}\n${accountId}` : null;
}

/**
 * Which tracker accounts and scopes the bound project's own bindings name. Only these carry
 * account-specific detail out; membership is affirmative, so an empty or missing map discloses
 * nothing.
 */
function trackerProjectUse(row: StockRecord, scope: StockBinding) {
  const ours = { accounts: new Set<string>(), scopes: new Set<string>() };
  for (const field of ["bindings", "accountBindings"] as const) {
    const map = stockRecord(row[field]);
    if (!map || !Object.hasOwn(map, scope.projectId)) continue;
    const binding = stockRecord(map[scope.projectId]);
    const key = binding ? trackerAccountKey(binding.tracker, binding.accountId, field === "accountBindings") : null;
    if (!binding || !key) continue;
    ours.accounts.add(key);
    for (const entry of [binding.scope, ...(Array.isArray(binding.additionalScopes) ? binding.additionalScopes : [])]) {
      if (typeof entry === "string") ours.scopes.add(`${key}\n${entry}`);
    }
  }
  return ours;
}

/**
 * The tracker list, filtered to the bound project. Only an account the project's own binding names
 * keeps its account detail, and then only the scopes that binding names. Any other first account
 * becomes its static descriptor, rebuilt field by field so the connect form still works, and any
 * other added account drops out.
 */
function scopedIssueTrackerConnectionList(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || !Array.isArray(row.trackers)) return null;
  const ours = trackerProjectUse(row, scope);
  const project = (entry: unknown, first: boolean): StockRecord | null => {
    const rawRow = stockRecord(entry);
    const key = rawRow ? trackerAccountKey(rawRow.tracker, rawRow.accountId, !first) : null;
    const safe = key ? scopedIssueTrackerConnection(entry, scope, clean) : null;
    // Cleaning must leave the identity exactly as validated; a row whose id it removed or changed drops out.
    if (!rawRow || !key || !safe || safe.tracker !== rawRow.tracker ||
        (first ? Object.hasOwn(safe, "accountId") : safe.accountId !== rawRow.accountId)) return null;
    if (!ours.accounts.has(key)) {
      if (!first) return null;
      return {
        tracker: safe.tracker, displayName: safe.displayName, host: safe.host, scopeNoun: safe.scopeNoun,
        credential: safe.credential, connected: false, account: null, detail: null, scopes: [],
      };
    }
    const scopes = (Array.isArray(safe.scopes) ? safe.scopes : []).filter((item) => {
      const scopeKey = stockRecord(item)?.key;
      return typeof scopeKey === "string" && ours.scopes.has(`${key}\n${scopeKey}`);
    });
    return { ...safe, scopes };
  };
  const connections = (list: readonly unknown[], first: boolean) =>
    list.map((entry) => project(entry, first)).filter((entry): entry is StockRecord => entry !== null);
  return {
    trackers: connections(row.trackers, true),
    ...(Array.isArray(row.accounts) ? { accounts: connections(row.accounts, false) } : {}),
    bindings: scopedTrackerBindings(row.bindings, scope, clean),
    ...(row.accountBindings !== undefined ? { accountBindings: scopedTrackerBindings(row.accountBindings, scope, clean) } : {}),
  };
}

/** Source control discovery and repository reads, plus the two PR thread helpers on `git.*`. */
export function scopedSourceControlResult(
  method: string,
  raw: unknown,
  scope: StockBinding,
  clean: StockClean,
  canonicalizePath?: (path: string) => string | null,
): ScopedPullRequestOutcome {
  const disposition = stockDisposition("rpc", method);
  if (!isLocalOwnerStockScope(scope) ||
      (disposition !== "scoped_read" && !(disposition === "scoped_write" && isWritable(scope)))) {
    return { ok: false };
  }
  switch (method) {
    case "server.discoverSourceControl": {
      const row = stockRecord(raw);
      if (!row || !Array.isArray(row.versionControlSystems) || !Array.isArray(row.sourceControlProviders)) {
        return { ok: false };
      }
      // An executable's location is a host path; the client only shows the label and status.
      const items = (list: readonly unknown[]) => list.flatMap((entry) => {
        const item = stockRecord(entry);
        if (!item) return [];
        const { executable: _executable, ...rest } = item;
        const safe = stockRecord(clean(rest));
        return safe && typeof safe.kind === "string" && typeof safe.label === "string" ? [safe] : [];
      });
      return {
        ok: true,
        value: {
          versionControlSystems: items(row.versionControlSystems),
          sourceControlProviders: items(row.sourceControlProviders),
        },
      };
    }
    case "sourceControl.lookupRepository": {
      const safe = stockRecord(clean(raw));
      if (!safe || typeof safe.provider !== "string" || typeof safe.nameWithOwner !== "string" ||
          typeof safe.url !== "string" || typeof safe.sshUrl !== "string") return { ok: false };
      return {
        ok: true,
        value: { provider: safe.provider, nameWithOwner: safe.nameWithOwner, url: safe.url, sshUrl: safe.sshUrl },
      };
    }
    case "sourceControl.appAccess": {
      const status = stockRecord(raw)?.status;
      return status === "covered" || status === "not-covered" || status === "signed-out"
        ? { ok: true, value: { status } } : { ok: false };
    }
    case "sourceControl.starred":
    case "sourceControl.star":
      return typeof raw === "boolean" ? { ok: true, value: raw } : { ok: false };
    case "git.resolvePullRequest": {
      const row = stockRecord(raw);
      const pullRequest = stockRecord(clean(row?.pullRequest));
      if (!pullRequest || typeof pullRequest.url !== "string" || typeof pullRequest.headBranch !== "string") {
        return { ok: false };
      }
      return { ok: true, value: { pullRequest } };
    }
    case "git.preparePullRequestThread": {
      const row = stockRecord(raw);
      const pullRequest = stockRecord(clean(row?.pullRequest));
      const branch = typeof row?.branch === "string" ? clean(row.branch) : undefined;
      if (!row || !pullRequest || typeof pullRequest.url !== "string" || typeof branch !== "string") return { ok: false };
      let worktreePath: string | null = null;
      if (row.worktreePath !== null && row.worktreePath !== undefined) {
        worktreePath = scopedWorktreePath(row.worktreePath, scope, canonicalizePath);
        if (!worktreePath) return { ok: false };
      }
      return {
        ok: true,
        value: { pullRequest, branch, worktreePath, isOnPullRequestHead: row.isOnPullRequestHead !== false },
      };
    }
    default:
      return { ok: false };
  }
}

// ---- Item 6: MCP Apps, tools, the MCP gateway and the ACP registry ----

export type StockScopedOutcome = { readonly ok: true; readonly value: unknown } | { readonly ok: false };

const MCP_GATEWAY_SERVER_NAME = /^[a-z][a-z0-9_-]{0,47}$/;
const MCP_SERVER_ROW_NAME = /^[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,255}$/;
const MAX_MCP_ROWS = 256;
const MCP_SIGN_IN_STATES = new Set(["signed-in", "signed-out", "no-sign-in", "unreachable"]);
const MCP_UNAVAILABLE_REASONS = new Set(["turned-off", "labs-off", "runs-locally", "insecure-address"]);

/**
 * The engine's one-line summary of a server's command or address, reduced to what may show: an
 * https origin, or the command's own name. Arguments and paths may carry keys, so they never do.
 */
export function stockMcpSummaryText(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const text = raw.trim();
  if (/^https:\/\//i.test(text)) return stockMcpTransportSummary({ type: "http", url: text.split(/\s/)[0] }) ?? "";
  // Plain HTTP or any other address scheme shows nothing.
  if (/^[a-z][a-z0-9+.-]*:/i.test(text)) return "";
  const command = text.split(/\s+/)[0] ?? "";
  return stockMcpTransportSummary({ type: "stdio", command }) ?? "";
}

const MAX_MCP_SERVERS = 256;
const MCP_SERVER_NAME = /^[a-z][a-z0-9_-]{0,47}$/;

/**
 * The owner's environment-wide `mcpServers` setting as the host binding sees it: each row keeps
 * its name, whether it is enabled, and an https origin or a command name. Headers, environment,
 * arguments, paths and variables never leave; a row whose name the cleaner would change, or whose
 * address is not https, is dropped.
 */
export function stockMcpServersSetting(raw: unknown, clean: StockClean): StockRecord {
  const servers = stockRecord(raw);
  const out: StockRecord = {};
  if (!servers) return out;
  for (const [name, rawConfig] of Object.entries(servers).slice(0, MAX_MCP_SERVERS)) {
    const config = stockRecord(rawConfig);
    const transport = stockRecord(config?.transport);
    if (!config || !transport || cleanName(name, MCP_SERVER_NAME, clean) === null) continue;
    if (transport.type !== "http" && transport.type !== "stdio") continue;
    const summary = stockMcpSummaryText(transport.type === "http" ? transport.url : transport.command);
    if (!summary || (transport.type === "http" && !summary.startsWith("https://")) || clean(summary) !== summary) continue;
    out[name] = {
      enabled: config.enabled !== false,
      transport: transport.type === "http"
        ? { type: "http", url: summary, headers: [] }
        : { type: "stdio", command: summary, args: [], env: [] },
    };
  }
  return out;
}

/** A row's own name, checked raw and unchanged by the seat's cleaner, or null. */
function cleanName(raw: unknown, pattern: RegExp, clean: StockClean): string | null {
  return typeof raw === "string" && pattern.test(raw) && !(raw in Object.prototype) && clean(raw) === raw ? raw : null;
}

function cleanText(raw: unknown, max: number, clean: StockClean): string | undefined {
  if (typeof raw !== "string") return undefined;
  const text = raw.replace(/[\x00-\x1f\x7f]+/g, " ").trim().slice(0, max);
  const cleaned = clean(text);
  return typeof cleaned === "string" && cleaned ? cleaned : undefined;
}

/**
 * A thread's own tool switches: at most 64 names per map, each checked raw, with boolean values.
 * Returns null when the value is not a switch map, so the caller leaves the field out.
 */
export function scopedToolOverrides(raw: unknown, clean: StockClean): StockRecord | null {
  const overrides = stockRecord(raw);
  if (!overrides || !Object.keys(overrides).every((key) => key === "mcpServers" || key === "skills")) return null;
  const out: StockRecord = {};
  for (const key of ["mcpServers", "skills"] as const) {
    if (overrides[key] === undefined) continue;
    const map = stockRecord(overrides[key]);
    if (!map) return null;
    const entries = Object.entries(map);
    if (entries.length > MAX_TOOL_OVERRIDES) return null;
    const safe: Record<string, boolean> = {};
    for (const [name, enabled] of entries) {
      const id = cleanName(name, TOOL_OVERRIDE_NAME, clean);
      if (!id || typeof enabled !== "boolean") return null;
      safe[id] = enabled;
    }
    out[key] = safe;
  }
  return out;
}

/** MCP App replies, field by field through the seat's cleaner. */
export function scopedMcpAppResult(method: string, raw: unknown, clean: StockClean): StockScopedOutcome {
  if (method === "mcpApps.updateModelContext") {
    return raw === undefined || raw === null ? { ok: true, value: undefined } : { ok: false };
  }
  const result = stockRecord(raw);
  if (!result) return { ok: false };
  if (method === "mcpApps.callTool") {
    if (!Array.isArray(result.content)) return { ok: false };
    const content = clean(result.content);
    const structured = result.structuredContent === undefined ? undefined : clean(result.structuredContent);
    return {
      ok: true,
      value: {
        content: Array.isArray(content) ? content : [],
        ...(structured !== undefined ? { structuredContent: structured } : {}),
        ...(typeof result.isError === "boolean" ? { isError: result.isError } : {}),
      },
    };
  }
  if (method === "mcpApps.readResource") {
    if (!Array.isArray(result.contents)) return { ok: false };
    const contents = clean(result.contents);
    return { ok: true, value: { contents: Array.isArray(contents) ? contents : [] } };
  }
  if (method === "mcpApps.toolInfo") {
    if (typeof result.callable !== "boolean" || typeof result.readOnly !== "boolean") return { ok: false };
    const title = cleanText(result.title, 256, clean);
    const tool = result.tool === undefined ? undefined : clean(result.tool);
    return {
      ok: true,
      value: {
        callable: result.callable, readOnly: result.readOnly,
        ...(title !== undefined ? { title } : {}),
        ...(tool !== undefined ? { tool } : {}),
      },
    };
  }
  return { ok: false };
}

/**
 * What the bound thread's sessions get. A server row shows its name and an origin or command
 * name; a skill lists only providers on the binding's allowlist.
 */
export function scopedToolsResult(raw: unknown, scope: StockBinding, clean: StockClean): StockScopedOutcome {
  const result = stockRecord(raw);
  if (!result || !Array.isArray(result.mcpServers) || !Array.isArray(result.skills)) return { ok: false };
  const allowed = scope.allowedProviders ?? [];
  const mcpServers = result.mcpServers.slice(0, MAX_MCP_ROWS).flatMap((entry) => {
    const row = stockRecord(entry);
    const name = row ? cleanName(row.name, MCP_GATEWAY_SERVER_NAME, clean) : null;
    if (!row || !name || (row.definedBy !== "settings" && row.definedBy !== "project") ||
        typeof row.settingsEnabled !== "boolean" || typeof row.enabled !== "boolean") return [];
    return [{
      name, summary: stockMcpSummaryText(row.summary), definedBy: row.definedBy,
      settingsEnabled: row.settingsEnabled, enabled: row.enabled,
    }];
  });
  const skills = result.skills.slice(0, MAX_MCP_ROWS).flatMap((entry) => {
    const row = stockRecord(entry);
    const name = row ? cleanName(row.name, TOOL_OVERRIDE_NAME, clean) : null;
    if (!row || !name || typeof row.settingsEnabled !== "boolean" || typeof row.enabled !== "boolean" ||
        !Array.isArray(row.providers)) return [];
    const providers = row.providers.filter((id): id is string => typeof id === "string" && allowed.includes(id));
    if (providers.length === 0) return [];
    const description = cleanText(row.description, 1_024, clean);
    return [{
      name, ...(description !== undefined ? { description } : {}), providers,
      settingsEnabled: row.settingsEnabled, enabled: row.enabled,
    }];
  });
  return { ok: true, value: { mcpServers, skills } };
}

/**
 * The environment's MCP servers as the gateway sees them, for the admitted local owner host
 * binding only. Rows keep a name, an origin or command name, a raster icon and sign-in state.
 */
export function scopedMcpGatewayResult(method: string, raw: unknown, clean: StockClean): StockScopedOutcome {
  const result = stockRecord(raw);
  if (!result) return { ok: false };
  if (method === "mcpGateway.serverIcons") {
    const icons = stockRecord(result.icons);
    if (!icons) return { ok: false };
    const out: Record<string, string> = {};
    for (const [rawName, rawIcon] of Object.entries(icons).slice(0, MAX_MCP_ROWS)) {
      const name = cleanName(rawName, MCP_SERVER_ROW_NAME, clean);
      const icon = stockMcpServerIcon(rawIcon);
      if (name && icon) out[name] = icon;
    }
    return { ok: true, value: { icons: out } };
  }
  if (method !== "mcpGateway.servers" || typeof result.enabled !== "boolean" || !Array.isArray(result.servers)) {
    return { ok: false };
  }
  const servers = result.servers.slice(0, MAX_MCP_ROWS).flatMap((entry) => {
    const row = stockRecord(entry);
    const name = row ? cleanName(row.name, MCP_SERVER_ROW_NAME, clean) : null;
    if (!row || !name || typeof row.signIn !== "string" || !MCP_SIGN_IN_STATES.has(row.signIn)) return [];
    const icon = stockMcpServerIcon(row.icon);
    return [{
      name, summary: stockMcpSummaryText(row.summary), signIn: row.signIn,
      ...(typeof row.unavailable === "string" && MCP_UNAVAILABLE_REASONS.has(row.unavailable)
        ? { unavailable: row.unavailable } : {}),
      ...(icon ? { icon } : {}),
    }];
  });
  return { ok: true, value: { enabled: result.enabled, servers } };
}

const ACP_AGENT_ROW_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const ACP_DISTRIBUTIONS = new Set(["binary", "npx", "uvx"]);
const ACP_INTEGRITY = new Set(["sha256", "registry"]);
const ACP_ICON_ORIGIN = "https://cdn.agentclientprotocol.com";

function acpHttpsOrNull(raw: unknown): string | null {
  return stockHttpsUrl(raw);
}

/** A provider endpoint without a query or fragment, where a key could ride, or null. */
function acpBaseUrl(raw: unknown, clean: StockClean): string | null {
  const url = stockHttpsUrl(raw);
  if (!url) return null;
  const parsed = new URL(url);
  return parsed.search || parsed.hash || clean(url) !== url ? null : url;
}

/**
 * ACP registry reads for the local owner's project binding. The catalog is public registry
 * data. A native session shows only when its folder is the bound workspace root, and an imported
 * thread id only when it is the bound thread or one of its admitted family.
 */
export function scopedAcpResult(
  method: string, raw: unknown, scope: StockBinding, clean: StockClean,
  canonicalizePath?: (path: string) => string | null, familyHas?: (threadId: string) => boolean,
): StockScopedOutcome {
  const result = stockRecord(raw);
  if (!result || !isLocalOwnerStockScope(scope) || isHostScopedStockBinding(scope)) return { ok: false };
  if (method === "server.searchAcpRegistry") {
    if (!Array.isArray(result.agents)) return { ok: false };
    const agents = result.agents.slice(0, 512).flatMap((entry) => {
      const agent = stockRecord(entry);
      const id = agent ? cleanName(agent.id, ACP_AGENT_ROW_ID, clean) : null;
      const name = agent ? cleanText(agent.name, 160, clean) : undefined;
      const version = agent ? cleanText(agent.version, 128, clean) : undefined;
      if (!agent || !id || !name || !version || !ACP_DISTRIBUTIONS.has(agent.distribution as string) ||
          !ACP_INTEGRITY.has(agent.integrity as string)) return [];
      const icon = acpHttpsOrNull(agent.icon);
      return [{
        id, name, version,
        description: cleanText(agent.description, 1_024, clean) ?? "",
        authors: Array.isArray(agent.authors)
          ? agent.authors.slice(0, 16).flatMap((author) => cleanText(author, 256, clean) ?? []) : [],
        license: cleanText(agent.license, 128, clean) ?? null,
        website: acpHttpsOrNull(agent.website),
        repository: acpHttpsOrNull(agent.repository),
        icon: icon && new URL(icon).origin === ACP_ICON_ORIGIN ? icon : null,
        distribution: agent.distribution, integrity: agent.integrity,
      }];
    });
    return { ok: true, value: { agents } };
  }
  if (method === "server.listAcpRegistryProviders") {
    if (!Array.isArray(result.providers)) return { ok: false };
    const providers = result.providers.slice(0, 64).flatMap((entry) => {
      const provider = stockRecord(entry);
      const providerId = provider ? cleanText(provider.providerId, 256, clean) : undefined;
      if (!provider || !providerId || typeof provider.required !== "boolean" || !Array.isArray(provider.supported)) return [];
      const current = stockRecord(provider.current);
      const baseUrl = current ? acpBaseUrl(current.baseUrl, clean) : null;
      const apiType = current ? cleanText(current.apiType, 64, clean) : undefined;
      return [{
        providerId,
        supported: provider.supported.slice(0, 16).flatMap((protocol) => cleanText(protocol, 64, clean) ?? []),
        required: provider.required,
        // An address with a key in it never shows; the provider then reads as not configured.
        current: baseUrl && apiType ? { apiType, baseUrl } : null,
      }];
    });
    return { ok: true, value: { providers } };
  }
  if (method === "server.listAcpRegistrySessions") {
    if (!Array.isArray(result.sessions) || typeof result.canLoad !== "boolean" ||
        typeof result.canResume !== "boolean" || typeof result.canDelete !== "boolean") return { ok: false };
    const root = scope.workspaceRoot;
    const sessions = result.sessions.slice(0, 256).flatMap((entry) => {
      const session = stockRecord(entry);
      if (!session || !root || typeof session.sessionId !== "string" || session.sessionId.length > 1_024 ||
          clean(session.sessionId) !== session.sessionId) return [];
      if (!scopedWorkspaceCwd(session.cwd, scope, canonicalizePath)) return [];
      const imported = typeof session.importedThreadId === "string" &&
        (session.importedThreadId === scope.threadId ||
          (STOCK_THREAD_ID.test(session.importedThreadId) && familyHas?.(session.importedThreadId) === true))
        ? session.importedThreadId : null;
      return [{
        sessionId: session.sessionId,
        cwd: root,
        additionalDirectories: [],
        title: cleanText(session.title, 1_024, clean) ?? null,
        updatedAt: cleanText(session.updatedAt, 128, clean) ?? null,
        importedThreadId: imported,
        ...(session.nativeHistoryPending === true && imported ? { nativeHistoryPending: true } : {}),
      }];
    });
    const cursor = (value: unknown, max: number) =>
      typeof value === "string" && value.length <= max && clean(value) === value ? value : null;
    const nextCursor = cursor(result.nextCursor, 2_048);
    const longNextCursor = cursor(result.longNextCursor, 65_536);
    return {
      ok: true,
      value: {
        sessions, nextCursor,
        ...(longNextCursor ? { longNextCursor } : {}),
        // Import and delete stay unavailable on this tunnel, so their controls are never offered.
        canLoad: false, canResume: false, canDelete: false,
      },
    };
  }
  return { ok: false };
}
