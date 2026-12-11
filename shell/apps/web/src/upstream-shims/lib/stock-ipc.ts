import type * as Socket from "effect/socket/Socket";
import {
  isRemoteStockCurrent, openRemoteStock, rememberStockAsset, remoteStockEnvironments,
  type RemoteConnection, type RemoteStockEnvironment,
} from "./stock-remote";
import {
  STOCK_RESOURCE_CHUNK_BYTES, STOCK_RESOURCE_MAX_BYTES, STOCK_RESOURCE_PREFIX, STOCK_UPLOAD_PREFIX, stockRecord,
} from "../../../../../packages/contracts/src/stock-scope.ts";
import { decodeBase64, encodeBase64 } from "../../../../../packages/session-client/src/crypto.ts";

const APP_ORIGIN = "app://commonswarm";
const FALLBACK_HTTP_ORIGIN = "https://stock.invalid";
export const STOCK_SOCKET_ORIGIN = "wss://stock.invalid";
export const PRIMARY_BEARER_MARKER = "commonswarm-host-managed";
const MAX_LOCAL_POOLED_SEATS = 16;
const HOST_KEY = "__host__";
const PREFETCH_HTTP_TTL_MS = 5_000;
const PREOPEN_WS_IDLE_MS = 30_000;
const UNCLAIMED_PREWARM_INTERRUPT_MS = 5_000;
const MAX_PREWARMED_SLOT_FRAMES = 64;
const MAX_PREOPEN_QUEUED_FRAMES = 32;
export const REMOTE_SOCKET_MAX_OUTBOUND_QUEUED = 128;
export const REMOTE_SOCKET_MAX_INBOUND_QUEUED = 128;
export const REMOTE_SOCKET_MAX_QUEUED_BYTES = 4 * 1024 * 1024;
export const REMOTE_SOCKET_MAX_INFLIGHT_SENDS = 16;
const REMOTE_SOCKET_MAX_FRAME_BYTES = 384 * 1024;

const REMOTE_PIPELINED_READ_RPC_TAGS = new Set<string>([
  "server.getConfig",
  "server.getSettings",
  "server.probe",
  "server.getProviderRuntimeModeLimits",
  "subscribeServerConfig",
  "subscribeServerLifecycle",
  "subscribeAuthAccess",
  "orchestration.subscribeShell",
  "orchestration.subscribeThread",
  "orchestration.getThreadProjection",
  "orchestration.getThreadFamily",
  "orchestration.getFullThreadDiff",
  "orchestration.getTurnDiff",
  "orchestration.getTurnItem",
  "orchestration.searchThread",
  "scheduledTasks.subscribe",
  "subscribeTerminalMetadata",
  "subscribeVcsBranch",
  "subscribeVcsStatus",
  "subscribeWorktreeSetup",
  "git.status",
  "vcs.listRefs",
  "vcs.refreshStatus",
  "pullRequests.subscribeRefreshes",
  "pullRequests.subscribeLinkedThreadRefreshes",
  "pullRequests.list",
  "pullRequests.listStats",
  "pullRequests.filterOptions",
  "pullRequests.routing",
  "pullRequests.summary",
  "pullRequests.preview",
  "pullRequests.detail",
  "pullRequests.checks",
  "pullRequests.stack",
  "pullRequests.changeBreakdown",
  "pullRequests.activity",
  "pullRequests.threadComments",
  "pullRequests.linkedThreads",
  "pullRequests.diffFileContents",
  "pullRequests.filesViewed",
  "projects.listEntries",
  "projects.searchEntries",
  "projects.readFile",
  "projects.searchContents",
  "projects.listIgnoredFiles",
  "review.getBranchCommits",
  "review.getDiffFileContents",
  "review.getDiffPreview",
]);

const PIPELINED_READ_RPC_TAGS = new Set<string>([
  "server.getConfig",
  "server.getSettings",
  "server.probe",
  "subscribeServerConfig",
  "subscribeServerLifecycle",
  "subscribeAuthAccess",
  "orchestration.subscribeShell",
  "orchestration.subscribeThread",
  "orchestration.getThreadProjection",
  "orchestration.getFullThreadDiff",
  "orchestration.getTurnDiff",
  "git.status",
  "pullRequests.linkedThreads",
]);

interface PrefetchedHttpEntry {
  readonly id: string;
  readonly reference: string;
  readonly scopeKey: string;
  readonly environmentId: string;
  readonly generation: number;
  readonly createdAtMs: number;
  readonly bridge: StockIpc;
  readonly promise: Promise<Reply<{ status: number; headers: [string, string][]; body: string }>>;
}

interface PrewarmedRpcSlot {
  readonly key: string;
  readonly wireId: number;
  readonly frames: string[];
  sendPromise: Promise<void>;
  failed: boolean;
  bound: boolean;
  flushing: boolean;
}

interface PreopenedSocketEntry {
  readonly id: string;
  readonly reference: string;
  readonly scopeKey: string;
  readonly environmentId: string;
  readonly threadId: string;
  readonly generation: number;
  readonly bridge: StockIpc;
  readyState: number;
  nextWireId: number;
  prewarmed: boolean;
  adopted: boolean;
  readonly prewarmedByKey: Map<string, PrewarmedRpcSlot>;
  readonly prewarmedByWireId: Map<string, PrewarmedRpcSlot>;
  readonly queuedFrames: string[];
  readonly idleTimer: ReturnType<typeof setTimeout>;
}

interface Registration {
  readonly reference: string;
  readonly environmentId: string;
}

export interface StockSeatRegistration {
  readonly environmentId: string;
  readonly seatId: string;
  readonly threadId: string;
  readonly scopeKey: string;
}

export interface LocalStockEnvironment {
  readonly kind: "seat" | "host";
  readonly seatId: string;
  readonly threadId: string;
  readonly scopeKey: string;
  readonly auto?: boolean;
  readonly reference: string;
  readonly environmentId: string;
  readonly label: string;
  readonly httpOrigin: string;
  readonly socketUrl: string;
  readonly marker: string;
  readonly foreground: boolean;
}

type DesiredEntry =
  | {
      readonly kind: "seat";
      readonly key: string;
      readonly seatId: string;
      readonly threadId: string;
      readonly scopeKey: string;
      label: string;
      foreground: boolean;
    }
  | {
      readonly kind: "host";
      readonly key: typeof HOST_KEY;
      readonly scopeKey: string;
      label: string;
      foreground: boolean;
      auto: boolean;
    };

type Reply<T> = { ok: true; data: T } | { ok: false };
type StockEvent = { id: string; kind: "open" | "close" | "message" | "reset"; frame?: string; reconnect?: boolean };
interface StockIpc {
  register(input: { seatId: string; threadId: string; foreground?: boolean } | { scope: "host" }): Promise<Reply<Registration>>;
  release(input: { reference: string }): Promise<Reply<void>>;
  http(input: unknown): Promise<Reply<{ status: number; headers: [string, string][]; body: string }>>;
  cancel(input: unknown): Promise<Reply<void>>;
  open(input: unknown): Promise<Reply<{ id: string }>>;
  send(input: unknown): Promise<Reply<void>>;
  close(input: unknown): Promise<Reply<void>>;
  onEvent(listener: (event: StockEvent) => void): () => void;
}

const COMPANY_SETTINGS_ROUTES = new Set<string>([
  "/settings/workspace",
  "/settings/accounts",
  "/settings/hosts",
  "/settings/control-keys",
  "/settings/debug",
  "/settings/local-providers",
]);

function currentStockRoutePath(): string {
  if (typeof window === "undefined" || !window.location) return "";
  const hash = typeof window.location.hash === "string" ? window.location.hash : "";
  if (hash.startsWith("#/")) {
    return hash.slice(1).split(/[?#]/, 1)[0] ?? "";
  }
  const pathname = typeof window.location.pathname === "string" ? window.location.pathname : "";
  return pathname.split(/[?#]/, 1)[0] ?? "";
}

export function isStockSettingsRoutePath(pathname: string): boolean {
  if (!pathname.startsWith("/settings/")) return false;
  const normalized = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  return !COMPANY_SETTINGS_ROUTES.has(normalized);
}

function ipc(): StockIpc | undefined {
  return (window as Window & { commonswarmStock?: StockIpc }).commonswarmStock;
}

export function stockHttpOrigin(): string {
  return window.location.protocol === "app:" && window.location.host === "commonswarm" ? APP_ORIGIN : FALLBACK_HTTP_ORIGIN;
}

function seatKey(seatId: string, threadId: string): string {
  return JSON.stringify([seatId, threadId]);
}

function entryKey(entry: Pick<LocalStockEnvironment, "kind" | "seatId" | "threadId">): string {
  return entry.kind === "host" ? HOST_KEY : seatKey(entry.seatId, entry.threadId);
}

let activeScopeKey = "";
let prewarmGeneration = 0;
const desiredEntries = new Map<string, DesiredEntry>();
const byKey = new Map<string, LocalStockEnvironment>();
const byReference = new Map<string, LocalStockEnvironment>();
const byEnvironmentId = new Map<string, LocalStockEnvironment>();
const byHttpOrigin = new Map<string, LocalStockEnvironment>();
const bySocketUrl = new Map<string, LocalStockEnvironment>();
const pendingByKey = new Map<string, Promise<LocalStockEnvironment | null>>();
const prefetchedHttp = new Map<string, Map<string, PrefetchedHttpEntry>>();
const preopenedSockets = new Map<string, PreopenedSocketEntry>();
const socketListeners = new Map<
  string,
  { readonly reference: string; readonly closeRemote: () => void; readonly onEvent: (event: StockEvent) => void }
>();

let foregroundKey: string | undefined;
let localSnapshot: readonly LocalStockEnvironment[] = [];
let eventSource: StockIpc | undefined;
let onEventCleanup: (() => void) | undefined;
const changes = new Set<() => void>();
const routeObservers = new Set<() => void>();
let historyPatchTarget: History | undefined;
let originalPushState: History["pushState"] | undefined;
let originalReplaceState: History["replaceState"] | undefined;

function publish(): void {
  localSnapshot = Object.freeze([...byKey.values()]);
  for (const notify of changes) notify();
}

function isDesiredEligible(desired: DesiredEntry | undefined): desired is DesiredEntry {
  if (!desired) return false;
  if (desired.scopeKey !== activeScopeKey) return false;
  if (desired.kind === "host") {
    if (!activeScopeKey) return false;
    if (desired.auto && !isStockSettingsRoutePath(currentStockRoutePath())) return false;
  }
  return true;
}

function isEntryLive(entry: LocalStockEnvironment | undefined): entry is LocalStockEnvironment {
  if (!entry) return false;
  if (entry.scopeKey !== activeScopeKey) return false;
  if (entry.kind === "host") {
    if (!activeScopeKey) return false;
    if (entry.auto && !isStockSettingsRoutePath(currentStockRoutePath())) return false;
  }
  return true;
}

function closeSocketsForReference(reference: string, sendRemoteClose: boolean, reconnect = false): void {
  for (const listener of [...socketListeners.values()]) {
    if (listener.reference === reference) {
      if (sendRemoteClose) listener.closeRemote();
      listener.onEvent({ id: reference, kind: "reset", reconnect });
    }
  }
}

function prewarmPayloadKey(tag: string, payload: unknown): string | null {
  if (
    tag !== "orchestration.subscribeShell" &&
    tag !== "orchestration.subscribeThread" &&
    tag !== "subscribeServerConfig" &&
    tag !== "server.getConfig" &&
    tag !== "server.getSettings"
  ) {
    return null;
  }
  const rec = stockRecord(payload);
  if (!rec) return null;
  const keys = Object.keys(rec);
  if (tag === "orchestration.subscribeThread") {
    if (keys.length !== 1 || typeof rec.threadId !== "string") return null;
    return `${tag}\0${rec.threadId}`;
  }
  if (keys.length !== 0) return null;
  return `${tag}\0`;
}

function callerIdKey(id: unknown): string | null {
  if (typeof id === "number" && Number.isSafeInteger(id) && id >= 0 && !Object.is(id, -0)) {
    return `n:${id}`;
  }
  if (typeof id === "string" && /^\d{1,20}$/.test(id)) {
    return `s:${id}`;
  }
  return null;
}

function clearPrefetchForReference(reference: string): void {
  const httpMap = prefetchedHttp.get(reference);
  if (httpMap) {
    prefetchedHttp.delete(reference);
    for (const entry of httpMap.values()) {
      void entry.bridge.cancel({ id: entry.id, reference }).catch(() => {});
    }
  }
  const ws = preopenedSockets.get(reference);
  if (ws) {
    preopenedSockets.delete(reference);
    clearTimeout(ws.idleTimer);
    if (!ws.adopted) {
      ws.readyState = 3;
      socketListeners.delete(ws.id);
      ws.queuedFrames.length = 0;
      ws.prewarmedByKey.clear();
      ws.prewarmedByWireId.clear();
      void ws.bridge.close({ id: ws.id, reference }).catch(() => {});
    }
  }
}

function clearAllPrefetches(): void {
  prewarmGeneration += 1;
  for (const reference of [...prefetchedHttp.keys()]) {
    clearPrefetchForReference(reference);
  }
  for (const reference of [...preopenedSockets.keys()]) {
    clearPrefetchForReference(reference);
  }
}

function startPreopenedWsRpcPrewarm(wsEntry: PreopenedSocketEntry): void {
  if (
    wsEntry.prewarmed ||
    wsEntry.adopted ||
    wsEntry.readyState !== 1 ||
    wsEntry.generation !== prewarmGeneration ||
    wsEntry.scopeKey !== activeScopeKey
  ) {
    return;
  }
  const live = byReference.get(wsEntry.reference);
  if (!isEntryLive(live) || live.environmentId !== wsEntry.environmentId) return;
  wsEntry.prewarmed = true;
  const specs: ReadonlyArray<{ readonly tag: string; readonly payload: Record<string, unknown> }> = [
    { tag: "orchestration.subscribeShell", payload: {} },
    { tag: "orchestration.subscribeThread", payload: { threadId: wsEntry.threadId } },
    { tag: "subscribeServerConfig", payload: {} },
    { tag: "server.getConfig", payload: {} },
    { tag: "server.getSettings", payload: {} },
  ];
  for (const spec of specs) {
    const key = prewarmPayloadKey(spec.tag, spec.payload);
    if (!key) continue;
    const wireId = wsEntry.nextWireId++;
    const slot: PrewarmedRpcSlot = {
      key,
      wireId,
      frames: [],
      sendPromise: Promise.resolve(),
      failed: false,
      bound: false,
      flushing: false,
    };
    wsEntry.prewarmedByKey.set(key, slot);
    wsEntry.prewarmedByWireId.set(String(wireId), slot);
    const frame = JSON.stringify({
      _tag: "Request",
      id: wireId,
      tag: spec.tag,
      payload: spec.payload,
      headers: [],
    });
    slot.sendPromise = wsEntry.bridge
      .send({ id: wsEntry.id, reference: wsEntry.reference, frame })
      .then((res) => {
        if (!res.ok) slot.failed = true;
      })
      .catch(() => {
        slot.failed = true;
      });
  }
}

function warmRegistrationResources(bridge: StockIpc, entry: LocalStockEnvironment): void {
  if (entry.kind !== "seat" || !entry.threadId || entry.scopeKey !== activeScopeKey) return;
  if (prefetchedHttp.has(entry.reference) || preopenedSockets.has(entry.reference)) return;
  const generation = prewarmGeneration;
  const socketId = crypto.randomUUID();
  const wsEntry: PreopenedSocketEntry = {
    id: socketId,
    reference: entry.reference,
    scopeKey: entry.scopeKey,
    environmentId: entry.environmentId,
    threadId: entry.threadId,
    generation,
    bridge,
    readyState: 0,
    nextWireId: 1,
    prewarmed: false,
    adopted: false,
    prewarmedByKey: new Map(),
    prewarmedByWireId: new Map(),
    queuedFrames: [],
    idleTimer: setTimeout(() => {
      if (preopenedSockets.get(entry.reference) === wsEntry && !wsEntry.adopted) {
        clearPrefetchForReference(entry.reference);
      }
    }, PREOPEN_WS_IDLE_MS),
  };
  if (typeof wsEntry.idleTimer === "object" && typeof (wsEntry.idleTimer as { unref?: () => void }).unref === "function") {
    (wsEntry.idleTimer as { unref: () => void }).unref();
  }
  preopenedSockets.set(entry.reference, wsEntry);
  socketListeners.set(socketId, {
    reference: entry.reference,
    closeRemote: () => {
      void bridge.close({ id: socketId, reference: entry.reference }).catch(() => {});
    },
    onEvent: (event) => {
      if (wsEntry.adopted) return;
      if (event.kind === "reset" && (event.id === "*" || event.id === entry.reference)) {
        clearPrefetchForReference(entry.reference);
        return;
      }
      if (
        event.id !== socketId ||
        wsEntry.generation !== prewarmGeneration ||
        wsEntry.scopeKey !== activeScopeKey
      ) {
        return;
      }
      if (event.kind === "open") {
        wsEntry.readyState = 1;
        startPreopenedWsRpcPrewarm(wsEntry);
      } else if (event.kind === "message" && typeof event.frame === "string") {
        try {
          const parsed = stockRecord(JSON.parse(event.frame));
          const reqKey = parsed && parsed.requestId !== undefined ? String(parsed.requestId) : null;
          const slot = reqKey ? wsEntry.prewarmedByWireId.get(reqKey) : undefined;
          if (slot) {
            if (slot.failed) return;
            if (parsed?._tag === "Exit" && stockRecord(parsed.exit)?._tag !== "Success") {
              slot.failed = true;
              slot.frames.length = 0;
            } else if (slot.frames.length >= MAX_PREWARMED_SLOT_FRAMES) {
              slot.failed = true;
              slot.frames.length = 0;
              void bridge
                .send({
                  id: socketId,
                  reference: entry.reference,
                  frame: JSON.stringify({ _tag: "Interrupt", requestId: slot.wireId }),
                })
                .catch(() => {});
            } else {
              slot.frames.push(event.frame);
            }
            return;
          }
        } catch {
          // Ignore unparseable prewarm frames.
        }
        if (wsEntry.queuedFrames.length < MAX_PREOPEN_QUEUED_FRAMES) {
          wsEntry.queuedFrames.push(event.frame);
        }
      } else if (event.kind === "close") {
        clearPrefetchForReference(entry.reference);
      }
    },
  });
  void bridge
    .open({ id: socketId, reference: entry.reference, path: "ws" })
    .then((response) => {
      if (!response.ok) {
        clearPrefetchForReference(entry.reference);
      } else if (wsEntry.readyState === 3 && !wsEntry.adopted) {
        void bridge.close({ id: socketId, reference: entry.reference }).catch(() => {});
      }
    })
    .catch(() => {
      clearPrefetchForReference(entry.reference);
    });

  const httpMap = new Map<string, PrefetchedHttpEntry>();
  const createdAtMs = Date.now();
  const paths = [
    "/.well-known/t3/environment",
    "/api/auth/session",
    "/api/orchestration/shell",
    `/api/orchestration/threads/${encodeURIComponent(entry.threadId)}/bounded`,
  ];
  for (const pathname of paths) {
    const id = crypto.randomUUID();
    const promise = bridge
      .http({ id, reference: entry.reference, method: "GET", segments: pathname.slice(1).split("/"), query: [] })
      .catch((): Reply<{ status: number; headers: [string, string][]; body: string }> => ({ ok: false }));
    httpMap.set(pathname, {
      id,
      reference: entry.reference,
      scopeKey: entry.scopeKey,
      environmentId: entry.environmentId,
      generation,
      createdAtMs,
      bridge,
      promise,
    });
  }
  prefetchedHttp.set(entry.reference, httpMap);
}

function removeIndexed(entry: LocalStockEnvironment): void {
  const key = entryKey(entry);
  if (byKey.get(key) === entry) byKey.delete(key);
  if (byReference.get(entry.reference) === entry) byReference.delete(entry.reference);
  if (byEnvironmentId.get(entry.environmentId) === entry) byEnvironmentId.delete(entry.environmentId);
  if (byHttpOrigin.get(entry.httpOrigin) === entry) byHttpOrigin.delete(entry.httpOrigin);
  if (bySocketUrl.get(entry.socketUrl) === entry) bySocketUrl.delete(entry.socketUrl);
}

function putIndexed(entry: LocalStockEnvironment): void {
  const key = entryKey(entry);
  const previous = byKey.get(key);
  if (previous) {
    if (previous.reference !== entry.reference) {
      clearPrefetchForReference(previous.reference);
    }
    removeIndexed(previous);
  }
  byKey.set(key, entry);
  byReference.set(entry.reference, entry);
  byEnvironmentId.set(entry.environmentId, entry);
  byHttpOrigin.set(entry.httpOrigin, entry);
  bySocketUrl.set(entry.socketUrl, entry);
}

function releaseEntryByKey(key: string, notify = true): boolean {
  const hadDesired = desiredEntries.delete(key);
  const hadPending = pendingByKey.delete(key);
  const existing = byKey.get(key);
  const wasForeground = foregroundKey === key;
  if (wasForeground) foregroundKey = undefined;
  if (existing) {
    clearPrefetchForReference(existing.reference);
    closeSocketsForReference(existing.reference, true, false);
    removeIndexed(existing);
    void ipc()?.release({ reference: existing.reference }).catch(() => {});
  }
  const changed = hadDesired || hadPending || Boolean(existing) || wasForeground;
  if (changed && notify) publish();
  return changed;
}

function pruneStaleRegistrations(): boolean {
  let changed = false;
  for (const [key, desired] of [...desiredEntries.entries()]) {
    if (!isDesiredEligible(desired)) {
      if (releaseEntryByKey(key, false)) changed = true;
    }
  }
  for (const [key, entry] of [...byKey.entries()]) {
    if (!isEntryLive(entry)) {
      if (releaseEntryByKey(key, false)) changed = true;
    }
  }
  if (changed) publish();
  return changed;
}

function updateForegroundFlags(nextForegroundKey: string | undefined): void {
  foregroundKey = nextForegroundKey;
  for (const desired of desiredEntries.values()) {
    desired.foreground = desired.key === nextForegroundKey;
  }
  for (const [key, entry] of [...byKey.entries()]) {
    const shouldBeForeground = key === nextForegroundKey;
    if (entry.foreground !== shouldBeForeground) {
      putIndexed({ ...entry, foreground: shouldBeForeground });
    }
  }
}

function clearAllRegistrations(clearDesired: boolean, sendRemoteClose = false): void {
  clearAllPrefetches();
  for (const listener of [...socketListeners.values()]) {
    if (sendRemoteClose) listener.closeRemote();
    listener.onEvent({ id: "*", kind: "reset", reconnect: !clearDesired });
  }
  byKey.clear();
  byReference.clear();
  byEnvironmentId.clear();
  byHttpOrigin.clear();
  bySocketUrl.clear();
  pendingByKey.clear();
  if (clearDesired) {
    desiredEntries.clear();
    foregroundKey = undefined;
  }
}

function handleBridgeEvent(event: StockEvent): void {
  if (event.kind === "reset") {
    if (event.id === "*") {
      clearAllRegistrations(!event.reconnect);
      publish();
      return;
    }
    clearPrefetchForReference(event.id);
    closeSocketsForReference(event.id, false, event.reconnect === true);
    const existing = byReference.get(event.id);
    if (existing) {
      const key = entryKey(existing);
      removeIndexed(existing);
      pendingByKey.delete(key);
      if (!event.reconnect) {
        desiredEntries.delete(key);
        if (foregroundKey === key) foregroundKey = undefined;
      }
      publish();
    }
    return;
  }

  const listener = socketListeners.get(event.id);
  const live = listener ? byReference.get(listener.reference) : undefined;
  if (!listener || !isEntryLive(live)) return;
  listener.onEvent(event);
}

function ensureEventBridge(bridge: StockIpc): void {
  if (eventSource === bridge) return;
  onEventCleanup?.();
  clearAllRegistrations(true);
  eventSource = bridge;
  onEventCleanup = bridge.onEvent(handleBridgeEvent);
}

function foregroundRegistration(): LocalStockEnvironment | undefined {
  pruneStaleRegistrations();
  if (!foregroundKey) return undefined;
  const entry = byKey.get(foregroundKey);
  return isEntryLive(entry) ? entry : undefined;
}

function hasForegroundSeatActiveOrPending(): boolean {
  for (const entry of byKey.values()) {
    if (entry.kind === "seat" && entry.foreground && isEntryLive(entry)) return true;
  }
  for (const desired of desiredEntries.values()) {
    if (desired.kind === "seat" && desired.foreground && pendingByKey.has(desired.key)) return true;
  }
  return false;
}

function installHistoryRoutePatch(): void {
  if (typeof window === "undefined" || !window.history) return;
  const hist = window.history;
  if (historyPatchTarget === hist) return;
  if (historyPatchTarget) restoreHistoryRoutePatch();
  if (typeof hist.pushState !== "function" && typeof hist.replaceState !== "function") return;
  historyPatchTarget = hist;
  originalPushState = typeof hist.pushState === "function" ? hist.pushState : undefined;
  originalReplaceState = typeof hist.replaceState === "function" ? hist.replaceState : undefined;
  const notifyAll = () => {
    for (const observer of [...routeObservers]) observer();
  };
  if (originalPushState) {
    const basePush = originalPushState;
    hist.pushState = function patchedPushState(...args: Parameters<History["pushState"]>) {
      const result = basePush.apply(this, args);
      notifyAll();
      return result;
    };
  }
  if (originalReplaceState) {
    const baseReplace = originalReplaceState;
    hist.replaceState = function patchedReplaceState(...args: Parameters<History["replaceState"]>) {
      const result = baseReplace.apply(this, args);
      notifyAll();
      return result;
    };
  }
}

function restoreHistoryRoutePatch(): void {
  if (!historyPatchTarget) return;
  if (originalPushState) historyPatchTarget.pushState = originalPushState;
  if (originalReplaceState) historyPatchTarget.replaceState = originalReplaceState;
  historyPatchTarget = undefined;
  originalPushState = undefined;
  originalReplaceState = undefined;
}

/**
 * Synchronously binds all local stock selections, pooled registrations, host-scoped registrations,
 * and cache visibility to the active `(loginId, workspaceId, viewGeneration)` scope. Any prior
 * scope's registrations are immediately released so delayed replies or sockets can never cross scopes.
 */
export function setStockContextScopeKey(nextScopeKey: string): void {
  if (activeScopeKey === nextScopeKey) return;
  activeScopeKey = nextScopeKey;
  clearAllPrefetches();
  if (!activeScopeKey) {
    releaseAllLocalStockSeats();
    return;
  }
  pruneStaleRegistrations();
  if (routeObservers.size > 0) {
    syncStockHostFallback();
  }
}

export function readStockContextScopeKey(): string {
  return activeScopeKey;
}

function registerDesired(desired: DesiredEntry, force = false): Promise<LocalStockEnvironment | null> {
  const bridge = ipc();
  if (!bridge || !isDesiredEligible(desired)) return Promise.resolve(null);
  ensureEventBridge(bridge);
  const existing = byKey.get(desired.key);
  if (existing && isEntryLive(existing) && !force && existing.foreground === desired.foreground) {
    return Promise.resolve(existing);
  }
  const activePending = pendingByKey.get(desired.key);
  if (activePending && !force) return activePending;

  const payload: { seatId: string; threadId: string; foreground?: boolean } | { scope: "host" } =
    desired.kind === "host"
      ? { scope: "host" }
      : desired.foreground
        ? { seatId: desired.seatId, threadId: desired.threadId }
        : { seatId: desired.seatId, threadId: desired.threadId, foreground: false };

  const request = bridge.register(payload).then((response): LocalStockEnvironment | null => {
    if (!response.ok) return null;
    if (
      eventSource !== bridge ||
      desiredEntries.get(desired.key) !== desired ||
      !isDesiredEligible(desired)
    ) {
      void bridge.release({ reference: response.data.reference }).catch(() => {});
      return null;
    }
    const environmentId = response.data.environmentId;
    const reference = response.data.reference;
    const authority = `${environmentId}.stock.invalid`;
    const entry: LocalStockEnvironment = desired.kind === "host"
      ? {
          kind: "host",
          seatId: "",
          threadId: "",
          scopeKey: desired.scopeKey,
          auto: desired.auto,
          reference,
          environmentId,
          label: desired.label,
          httpOrigin: stockHttpOrigin(),
          socketUrl: `${STOCK_SOCKET_ORIGIN}/ws/${environmentId}/${reference}`,
          marker: `${PRIMARY_BEARER_MARKER}:${reference}`,
          foreground: foregroundKey === HOST_KEY,
        }
      : {
          kind: "seat",
          seatId: desired.seatId,
          threadId: desired.threadId,
          scopeKey: desired.scopeKey,
          reference,
          environmentId,
          label: desired.label,
          httpOrigin: `https://${authority}`,
          socketUrl: `wss://${authority}/ws/${reference}`,
          marker: `${PRIMARY_BEARER_MARKER}:${reference}`,
          foreground: foregroundKey === desired.key,
        };
    putIndexed(entry);
    if (desired.foreground) {
      updateForegroundFlags(desired.key);
    }
    const publishedEntry = byKey.get(desired.key) ?? entry;
    if (publishedEntry.kind === "seat" && isEntryLive(publishedEntry)) {
      warmRegistrationResources(bridge, publishedEntry);
    }
    publish();
    return publishedEntry;
  }).catch(() => null);

  pendingByKey.set(desired.key, request);
  void request.finally(() => {
    if (pendingByKey.get(desired.key) === request) {
      pendingByKey.delete(desired.key);
    }
  });
  return request;
}

function retryMissingDesired(): void {
  const bridge = ipc();
  if (!bridge) return;
  pruneStaleRegistrations();
  for (const desired of [...desiredEntries.values()]) {
    if (isDesiredEligible(desired) && !byKey.has(desired.key)) {
      void registerDesired(desired);
    }
  }
}

export function readStockEnvironment(): string | undefined {
  return foregroundRegistration()?.environmentId;
}

export function readStockRegistration(): StockSeatRegistration | undefined {
  const current = foregroundRegistration();
  return current?.kind === "seat" ? current : undefined;
}

export function readStockEnvironmentKind(): "seat" | "host" | undefined {
  return foregroundRegistration()?.kind;
}

export function readLocalStockEnvironments(): readonly LocalStockEnvironment[] {
  pruneStaleRegistrations();
  return localSnapshot;
}

export function readStockEnvironmentForSeat(seatId: string, threadId: string): string | undefined {
  pruneStaleRegistrations();
  const entry = byKey.get(seatKey(seatId, threadId));
  return isEntryLive(entry) ? entry.environmentId : undefined;
}

export function readStockMarkerForEnvironment(environmentId: string): string | null {
  pruneStaleRegistrations();
  const entry = byEnvironmentId.get(environmentId);
  return isEntryLive(entry) ? entry.marker : null;
}

export function subscribeStockEnvironment(notify: () => void) {
  changes.add(notify);
  return () => { changes.delete(notify); };
}

export function releaseStockSeat(target?: string): void {
  if (target === undefined) {
    if (foregroundKey) {
      releaseEntryByKey(foregroundKey, true);
    } else {
      publish();
    }
    return;
  }

  const matched =
    byReference.get(target) ??
    byEnvironmentId.get(target) ??
    [...byKey.values()].find((entry) =>
      entry.kind === "seat" && (entry.seatId === target || seatKey(entry.seatId, entry.threadId) === target));

  if (matched) {
    releaseEntryByKey(entryKey(matched), true);
    return;
  }

  let changed = false;
  for (const [key, desired] of [...desiredEntries.entries()]) {
    if (desired.kind === "seat" && (desired.seatId === target || desired.key === target)) {
      if (releaseEntryByKey(key, false)) changed = true;
    }
  }
  if (changed) publish();
}

export function releaseAllLocalStockSeats(): void {
  const bridge = ipc();
  const active = [...byReference.values()];
  clearAllRegistrations(true, true);
  for (const entry of active) {
    void bridge?.release({ reference: entry.reference }).catch(() => {});
  }
  publish();
}

export async function registerLocalStockSeat(
  seatId: string,
  threadId: string,
  options?: { readonly label?: string; readonly foreground?: boolean; readonly scopeKey?: string },
): Promise<LocalStockEnvironment | null> {
  const scopeKey = options?.scopeKey ?? activeScopeKey;
  if (scopeKey !== activeScopeKey && activeScopeKey) return null;
  const bridge = ipc();
  if (!bridge) return null;
  ensureEventBridge(bridge);
  pruneStaleRegistrations();

  if (options?.foreground === true && (desiredEntries.has(HOST_KEY) || byKey.has(HOST_KEY))) {
    releaseEntryByKey(HOST_KEY, false);
  }

  const key = seatKey(seatId, threadId);
  const foreground = options?.foreground === true;
  const existingDesired = desiredEntries.get(key);
  const wasForeground = Boolean(byKey.get(key)?.foreground);
  const label = options?.label ?? existingDesired?.label ?? "Local";

  if (foreground) {
    updateForegroundFlags(key);
  }
  const desired: DesiredEntry =
    existingDesired?.kind === "seat" && existingDesired.scopeKey === scopeKey
      ? Object.assign(existingDesired, {
          label,
          foreground: foreground || existingDesired.foreground,
        })
      : { kind: "seat", key, seatId, threadId, scopeKey, label, foreground };
  desiredEntries.set(key, desired);

  const needsPromotion = foreground && !wasForeground;
  if (foreground) publish();
  return await registerDesired(desired, needsPromotion);
}

export async function syncLocalStockSeats(
  seats: readonly { readonly seatId: string; readonly threadId: string; readonly label?: string }[],
  scopeKey = activeScopeKey,
): Promise<void> {
  if (scopeKey !== activeScopeKey && activeScopeKey) return;
  const bridge = ipc();
  if (!bridge) return;
  ensureEventBridge(bridge);
  pruneStaleRegistrations();

  const bounded = seats.slice(0, MAX_LOCAL_POOLED_SEATS);
  const nextKeys = new Set(bounded.map((seat) => seatKey(seat.seatId, seat.threadId)));

  for (const [key, desired] of [...desiredEntries.entries()]) {
    if (desired.kind === "seat" && !nextKeys.has(key) && key !== foregroundKey) {
      releaseEntryByKey(key, false);
    }
  }
  publish();

  await Promise.all(
    bounded.map((seat) =>
      registerLocalStockSeat(seat.seatId, seat.threadId, {
        ...(seat.label !== undefined ? { label: seat.label } : {}),
        foreground: seatKey(seat.seatId, seat.threadId) === foregroundKey,
        scopeKey,
      }),
    ),
  );
}

// Company navigation supplies intent; all entitlement and generation checks live in Desktop.
export async function selectStockSeat(
  seatId: string,
  threadId: string,
  scopeKey = activeScopeKey,
): Promise<boolean> {
  if (scopeKey !== activeScopeKey && activeScopeKey) return false;
  const result = await registerLocalStockSeat(seatId, threadId, { foreground: true, scopeKey });
  const key = seatKey(seatId, threadId);
  return foregroundKey === key && Boolean(result && isEntryLive(byKey.get(key)));
}

/** Explicitly registers the narrowed local-owner host-scoped binding (no thread selected). */
export async function selectStockHost(scopeKey = activeScopeKey): Promise<boolean> {
  if (!scopeKey || scopeKey !== activeScopeKey) {
    if (desiredEntries.has(HOST_KEY) || byKey.has(HOST_KEY)) releaseEntryByKey(HOST_KEY, true);
    return false;
  }
  const bridge = ipc();
  if (!bridge) return false;
  ensureEventBridge(bridge);
  pruneStaleRegistrations();

  const existingDesired = desiredEntries.get(HOST_KEY);
  let desired: DesiredEntry;
  if (existingDesired?.kind === "host" && existingDesired.scopeKey === scopeKey) {
    existingDesired.auto = false;
    existingDesired.foreground = true;
    const active = byKey.get(HOST_KEY);
    if (active && active.kind === "host") {
      putIndexed({ ...active, auto: false, foreground: true });
    }
    desired = existingDesired;
  } else {
    releaseEntryByKey(HOST_KEY, false);
    desired = {
      kind: "host",
      key: HOST_KEY,
      scopeKey,
      label: "Local",
      foreground: true,
      auto: false,
    };
    desiredEntries.set(HOST_KEY, desired);
  }
  updateForegroundFlags(HOST_KEY);
  publish();
  const result = await registerDesired(desired);
  return desiredEntries.get(HOST_KEY) === desired && Boolean(result && isEntryLive(byKey.get(HOST_KEY)));
}

/**
 * Registers the narrowed host-scoped binding when the Desktop renderer visits a stock settings
 * route with no seat selected under a live scoped context, and releases it synchronously upon
 * leaving the route or changing scope.
 */
export function syncStockHostFallback(): void {
  const bridge = ipc();
  if (!bridge) return;
  ensureEventBridge(bridge);
  pruneStaleRegistrations();
  const existingHost = desiredEntries.get(HOST_KEY);
  if (hasForegroundSeatActiveOrPending()) {
    if (existingHost?.kind === "host" && existingHost.auto) {
      releaseEntryByKey(HOST_KEY, true);
    }
    return;
  }
  if (activeScopeKey && isStockSettingsRoutePath(currentStockRoutePath())) {
    if (!existingHost) {
      const desired: DesiredEntry = {
        kind: "host",
        key: HOST_KEY,
        scopeKey: activeScopeKey,
        label: "Local",
        foreground: true,
        auto: true,
      };
      desiredEntries.set(HOST_KEY, desired);
      updateForegroundFlags(HOST_KEY);
      void registerDesired(desired);
    } else if (existingHost.kind === "host" && existingHost.scopeKey !== activeScopeKey) {
      releaseEntryByKey(HOST_KEY, false);
      const desired: DesiredEntry = {
        kind: "host",
        key: HOST_KEY,
        scopeKey: activeScopeKey,
        label: "Local",
        foreground: true,
        auto: true,
      };
      desiredEntries.set(HOST_KEY, desired);
      updateForegroundFlags(HOST_KEY);
      void registerDesired(desired);
    } else if (existingHost.kind === "host" && !isEntryLive(byKey.get(HOST_KEY))) {
      updateForegroundFlags(HOST_KEY);
      void registerDesired(existingHost);
    }
  } else if (existingHost?.kind === "host" && (existingHost.auto || existingHost.scopeKey !== activeScopeKey)) {
    releaseEntryByKey(HOST_KEY, true);
  }
}

function attachStockObserver(
  onChange: () => void,
  allowHostFallback: boolean,
): () => void {
  const onRoute = () => {
    if (allowHostFallback) syncStockHostFallback();
  };
  changes.add(onChange);
  if (allowHostFallback) {
    routeObservers.add(onRoute);
    installHistoryRoutePatch();
  }
  onChange();
  onRoute();
  const hasEvents =
    typeof window !== "undefined" &&
    typeof window.addEventListener === "function" &&
    typeof window.removeEventListener === "function";
  if (allowHostFallback && hasEvents) {
    window.addEventListener("hashchange", onRoute);
    window.addEventListener("popstate", onRoute);
  }
  const hasTimers = typeof window !== "undefined" && typeof window.setInterval === "function";
  const retry = hasTimers
    ? window.setInterval(() => {
        if (allowHostFallback) syncStockHostFallback();
        retryMissingDesired();
      }, 1500)
    : undefined;
  return () => {
    if (retry !== undefined) clearInterval(retry);
    if (allowHostFallback) {
      routeObservers.delete(onRoute);
      if (routeObservers.size === 0) restoreHistoryRoutePatch();
    }
    if (allowHostFallback && typeof window !== "undefined" && typeof window.removeEventListener === "function") {
      window.removeEventListener("hashchange", onRoute);
      window.removeEventListener("popstate", onRoute);
    }
    changes.delete(onChange);
  };
}

export function observeStockEnvironment(
  listener: (id: string | undefined) => void,
  options?: { readonly allowHostFallback?: boolean },
): () => void {
  return attachStockObserver(() => listener(readStockEnvironment()), options?.allowHostFallback === true);
}

export function observeLocalStockEnvironments(
  listener: (entries: readonly LocalStockEnvironment[]) => void,
  options?: { readonly allowHostFallback?: boolean },
): () => void {
  return attachStockObserver(() => listener(readLocalStockEnvironments()), options?.allowHostFallback === true);
}

export function readStockSocketUrl(id: string): string {
  const current = foregroundRegistration();
  if (current && current.environmentId === id) {
    return `${STOCK_SOCKET_ORIGIN}/ws/${id}/${current.reference}`;
  }
  const pooled = byEnvironmentId.get(id);
  if (isEntryLive(pooled)) return pooled.socketUrl;
  return `${STOCK_SOCKET_ORIGIN}/ws/${id}/${current?.reference ?? ""}`;
}

export function readStockMarker(): string | null {
  return foregroundRegistration()?.marker ?? null;
}

function unavailable(): Error {
  return new Error("The scoped local engine is unavailable.");
}

async function localHttpFetch(
  bridge: StockIpc,
  current: LocalStockEnvironment,
  request: Request,
  url: URL,
): Promise<Response> {
  const bearer = request.headers.get("authorization");
  if (bearer ? bearer !== `Bearer ${current.marker}` :
      url.pathname.startsWith("/api/orchestration/")) throw unavailable();
  request.signal.throwIfAborted();

  if (url.search === "") {
    const httpMap = prefetchedHttp.get(current.reference);
    const prefetched = httpMap?.get(url.pathname);
    if (prefetched) {
      httpMap!.delete(url.pathname);
      if (httpMap!.size === 0) prefetchedHttp.delete(current.reference);
      const validPrefetch =
        prefetched.reference === current.reference &&
        prefetched.scopeKey === activeScopeKey &&
        prefetched.environmentId === current.environmentId &&
        prefetched.generation === prewarmGeneration &&
        prefetched.bridge === bridge &&
        Date.now() - prefetched.createdAtMs <= PREFETCH_HTTP_TTL_MS;
      if (validPrefetch) {
        let onAbort: (() => void) | undefined;
        try {
          const response = await new Promise<Reply<{ status: number; headers: [string, string][]; body: string }>>(
            (resolvePromise, rejectPromise) => {
              onAbort = () => {
                void prefetched.bridge.cancel({ id: prefetched.id, reference: current.reference }).catch(() => {});
                rejectPromise(request.signal.reason ?? new DOMException("Aborted", "AbortError"));
              };
              request.signal.addEventListener("abort", onAbort, { once: true });
              prefetched.promise.then(resolvePromise, rejectPromise);
            },
          );
          request.signal.throwIfAborted();
          pruneStaleRegistrations();
          const stillCurrent = byReference.get(current.reference);
          if (
            !isEntryLive(stillCurrent) ||
            stillCurrent.environmentId !== current.environmentId ||
            prefetched.generation !== prewarmGeneration ||
            prefetched.scopeKey !== activeScopeKey ||
            eventSource !== bridge
          ) {
            throw unavailable();
          }
          if (response.ok) {
            return new Response(response.data.body, {
              status: response.data.status,
              headers: response.data.headers,
            });
          }
        } finally {
          if (onAbort) request.signal.removeEventListener("abort", onAbort);
        }
      } else {
        void prefetched.bridge.cancel({ id: prefetched.id, reference: prefetched.reference }).catch(() => {});
      }
    }
  }

  const id = crypto.randomUUID();
  const address = { id, reference: current.reference };
  const cancel = () => { void bridge.cancel(address).catch(() => {}); };
  request.signal.addEventListener("abort", cancel, { once: true });
  try {
    const response = await bridge.http({
      ...address, method: request.method, segments: url.pathname.slice(1).split("/"),
      query: [...url.searchParams],
    });
    request.signal.throwIfAborted();
    pruneStaleRegistrations();
    const stillCurrent = byReference.get(current.reference);
    if (!isEntryLive(stillCurrent) || stillCurrent.environmentId !== current.environmentId || !response.ok) {
      throw unavailable();
    }
    return new Response(response.data.body, { status: response.data.status, headers: response.data.headers });
  } finally {
    request.signal.removeEventListener("abort", cancel);
  }
}

export const stockFetch: typeof globalThis.fetch = async (input, init) => {
  const request = new Request(input, init);
  const url = new URL(request.url);
  const remote = remoteStockEnvironments().find(entry => entry.httpOrigin === url.origin);
  if (remote) return remoteFetch(remote, request, url);
  if (url.username || url.password || url.hash || request.method !== "GET" || request.body) throw unavailable();
  const bridge = ipc();
  pruneStaleRegistrations();

  const pooled = byHttpOrigin.get(url.origin);
  if (pooled && pooled.kind === "seat" && isEntryLive(pooled)) {
    if (!bridge) throw unavailable();
    ensureEventBridge(bridge);
    return localHttpFetch(bridge, pooled, request, url);
  }

  if (`${url.protocol}//${url.host}` !== stockHttpOrigin()) throw unavailable();
  const current = foregroundRegistration();
  if (!bridge || !current) {
    if (url.pathname === "/api/auth/session" && !url.search) {
      return Response.json({
        authenticated: false,
        auth: { policy: "desktop-managed-local", bootstrapMethods: [], sessionMethods: [], sessionCookieName: "unused" },
      });
    }
    throw unavailable();
  }
  ensureEventBridge(bridge);
  return localHttpFetch(bridge, current, request, url);
};

export function uploadScopedStockAsset(input: {
  readonly url: string;
  readonly file: File;
  readonly mimeType: string;
  readonly signal: AbortSignal;
  readonly onProgress: (progress: number) => void;
  readonly onTransportFailure: () => void;
}): Promise<void> | undefined {
  const url = new URL(input.url);
  if (!url.hostname.endsWith(".stock.invalid")) return undefined;
  return stockFetch(input.url, {
    method: "POST", body: input.file, signal: input.signal, headers: { "content-type": input.mimeType },
  }).then(response => {
    if (!response.ok) throw unavailable();
    input.onProgress(1);
  }).catch(error => {
    if (!input.signal.aborted) input.onTransportFailure();
    throw error;
  });
}

function openLocalSocket(bridge: StockIpc, current: LocalStockEnvironment): Socket.WebSocketLike {
  ensureEventBridge(bridge);
  const candidatePreopened = preopenedSockets.get(current.reference);
  const adoptedPreopened =
    candidatePreopened &&
    !candidatePreopened.adopted &&
    candidatePreopened.readyState !== 3 &&
    candidatePreopened.bridge === bridge &&
    candidatePreopened.scopeKey === activeScopeKey &&
    candidatePreopened.environmentId === current.environmentId &&
    candidatePreopened.generation === prewarmGeneration
      ? candidatePreopened
      : undefined;
  if (adoptedPreopened) {
    adoptedPreopened.adopted = true;
    clearTimeout(adoptedPreopened.idleTimer);
    preopenedSockets.delete(current.reference);
  } else if (candidatePreopened) {
    clearPrefetchForReference(current.reference);
  }

  const address = { id: adoptedPreopened ? adoptedPreopened.id : crypto.randomUUID(), reference: current.reference };
  const listeners = new EventTarget();
  let readyState = adoptedPreopened ? adoptedPreopened.readyState : 0;
  let openEmitted = false;
  let mutationSends = Promise.resolve();
  let pendingMutationCount = 0;
  const remapIds = Boolean(adoptedPreopened?.prewarmed);
  let nextWireId = adoptedPreopened ? adoptedPreopened.nextWireId : 1;
  interface PendingCallerRequest {
    wireId: number | undefined;
    retired: boolean;
    promise: Promise<void>;
  }
  const wireToCaller = new Map<string, string | number>();
  const callerToWire = new Map<string, number>();
  const pendingByCaller = new Map<string, PendingCallerRequest>();
  const retiredWireIds = new Set<string>();
  let unclaimedCleanupTimer: ReturnType<typeof setTimeout> | undefined;

  const emit = (kind: string, data?: string) => {
    listeners.dispatchEvent(kind === "message" ? new MessageEvent(kind, { data }) : new Event(kind));
  };
  const stop = () => {
    if (readyState === 3) return;
    readyState = 3;
    if (unclaimedCleanupTimer !== undefined) {
      clearTimeout(unclaimedCleanupTimer);
      unclaimedCleanupTimer = undefined;
    }
    socketListeners.delete(address.id);
    wireToCaller.clear();
    callerToWire.clear();
    pendingByCaller.clear();
    retiredWireIds.clear();
    if (adoptedPreopened) {
      adoptedPreopened.queuedFrames.length = 0;
      adoptedPreopened.prewarmedByKey.clear();
      adoptedPreopened.prewarmedByWireId.clear();
    }
    emit("close");
  };
  const rewriteIncomingRequestId = (rawFrame: string, callerId: string | number): string => {
    try {
      const parsed = stockRecord(JSON.parse(rawFrame));
      if (!parsed) return rawFrame;
      return JSON.stringify({ ...parsed, requestId: callerId });
    } catch {
      return rawFrame;
    }
  };
  const isFrameExit = (rawFrame: string): boolean => {
    try {
      return stockRecord(JSON.parse(rawFrame))?._tag === "Exit";
    } catch {
      return false;
    }
  };
  const sendBridgeFrameNow = (wireFrame: string): Promise<void> =>
    (async () => {
      pruneStaleRegistrations();
      const live = byReference.get(current.reference);
      if (readyState !== 1 || !isEntryLive(live) || live.environmentId !== current.environmentId) return;
      const result = await bridge.send({ ...address, frame: wireFrame });
      if (!result.ok && readyState === 1) {
        void bridge.close(address).catch(() => {});
        stop();
      }
    })().catch(stop);
  const trackPendingCaller = (cKey: string | undefined, record: PendingCallerRequest): void => {
    if (!cKey) return;
    if (record.wireId !== undefined && retiredWireIds.has(String(record.wireId))) return;
    pendingByCaller.set(cKey, record);
    void record.promise.finally(() => {
      if (pendingByCaller.get(cKey) === record) pendingByCaller.delete(cKey);
    });
  };
  const buildRemappedRequestFrame = (
    parsed: Record<string, unknown>,
    callerId: string | number,
    cKey: string,
    record: PendingCallerRequest,
  ): string | null => {
    pruneStaleRegistrations();
    const live = byReference.get(current.reference);
    if (readyState !== 1 || !isEntryLive(live) || live.environmentId !== current.environmentId) {
      return null;
    }
    const wireId = nextWireId++;
    record.wireId = wireId;
    wireToCaller.set(String(wireId), callerId);
    callerToWire.set(cKey, wireId);
    return JSON.stringify({ ...parsed, id: wireId });
  };
  const enqueueOrderedSend = (
    buildWireFrame: () => string | null,
    trackCallerKey?: string,
    record?: PendingCallerRequest,
  ): Promise<void> => {
    const startImmediately = pendingMutationCount === 0;
    pendingMutationCount += 1;
    const run = (): Promise<void> => {
      const wireFrame = buildWireFrame();
      if (wireFrame === null) return Promise.resolve();
      return sendBridgeFrameNow(wireFrame);
    };
    const p = (startImmediately ? run() : mutationSends.then(run)).finally(() => {
      pendingMutationCount = Math.max(0, pendingMutationCount - 1);
    });
    mutationSends = p;
    if (trackCallerKey) {
      const target = record ?? { wireId: undefined, retired: false, promise: p };
      target.promise = p;
      trackPendingCaller(trackCallerKey, target);
    }
    return p;
  };
  const handleIncomingFrame = (rawFrame: string) => {
    const emitOrQueueBeforeOpen = (frame: string) => {
      if (!openEmitted && adoptedPreopened) {
        if (adoptedPreopened.queuedFrames.length < MAX_PREOPEN_QUEUED_FRAMES) {
          adoptedPreopened.queuedFrames.push(frame);
        }
        return;
      }
      emit("message", frame);
    };
    if (!remapIds || !adoptedPreopened) {
      emitOrQueueBeforeOpen(rawFrame);
      return;
    }
    let parsed: Record<string, unknown> | null = null;
    try {
      parsed = stockRecord(JSON.parse(rawFrame));
    } catch {
      emitOrQueueBeforeOpen(rawFrame);
      return;
    }
    if (!parsed || parsed.requestId === undefined) {
      emitOrQueueBeforeOpen(rawFrame);
      return;
    }
    const wireKey = String(parsed.requestId);
    if (retiredWireIds.has(wireKey)) return;
    const slot = adoptedPreopened.prewarmedByWireId.get(wireKey);
    const mappedCaller = wireToCaller.get(wireKey);
    if (mappedCaller !== undefined) {
      if (slot?.flushing) {
        slot.frames.push(rawFrame);
        return;
      }
      if (parsed._tag === "Exit") {
        wireToCaller.delete(wireKey);
        retiredWireIds.add(wireKey);
        const cKey = callerIdKey(mappedCaller);
        if (cKey) {
          callerToWire.delete(cKey);
          pendingByCaller.delete(cKey);
        }
      }
      emit("message", JSON.stringify({ ...parsed, requestId: mappedCaller }));
      return;
    }
    if (slot) {
      if (slot.failed || slot.bound) return;
      if (parsed._tag === "Exit" && stockRecord(parsed.exit)?._tag !== "Success") {
        slot.failed = true;
        slot.frames.length = 0;
        retiredWireIds.add(wireKey);
      } else if (slot.frames.length >= MAX_PREWARMED_SLOT_FRAMES) {
        slot.failed = true;
        slot.frames.length = 0;
        retiredWireIds.add(wireKey);
        void sendBridgeFrameNow(JSON.stringify({ _tag: "Interrupt", requestId: slot.wireId }));
      } else {
        slot.frames.push(rawFrame);
      }
      return;
    }
    if (!openEmitted) {
      if (adoptedPreopened.queuedFrames.length < MAX_PREOPEN_QUEUED_FRAMES) {
        adoptedPreopened.queuedFrames.push(rawFrame);
      }
      return;
    }
    emit("message", rawFrame);
  };
  socketListeners.set(address.id, {
    reference: current.reference,
    closeRemote: () => {
      void bridge.close(address).catch(() => {});
    },
    onEvent: (event) => {
      if (event.kind === "reset" && (event.id === "*" || event.id === address.reference)) {
        stop();
        return;
      }
      const live = byReference.get(current.reference);
      if (event.id !== address.id || !isEntryLive(live) || live.environmentId !== current.environmentId) return;
      if (event.kind === "open") {
        readyState = 1;
        openEmitted = true;
        emit("open");
      } else if (event.kind === "message" && readyState === 1 && typeof event.frame === "string") {
        if (!openEmitted && adoptedPreopened && !remapIds) {
          if (adoptedPreopened.queuedFrames.length < MAX_PREOPEN_QUEUED_FRAMES) {
            adoptedPreopened.queuedFrames.push(event.frame);
          }
          return;
        }
        handleIncomingFrame(event.frame);
      } else if (event.kind === "close") {
        stop();
      }
    },
  });
  if (adoptedPreopened) {
    if (remapIds) {
      unclaimedCleanupTimer = setTimeout(() => {
        unclaimedCleanupTimer = undefined;
        if (readyState !== 1) return;
        for (const [wireKey, slot] of adoptedPreopened.prewarmedByWireId.entries()) {
          if (!slot.bound && !slot.failed) {
            slot.failed = true;
            slot.frames.length = 0;
            retiredWireIds.add(wireKey);
            void sendBridgeFrameNow(JSON.stringify({ _tag: "Interrupt", requestId: slot.wireId }));
          }
        }
      }, UNCLAIMED_PREWARM_INTERRUPT_MS);
      if (typeof unclaimedCleanupTimer === "object" && typeof (unclaimedCleanupTimer as { unref?: () => void }).unref === "function") {
        (unclaimedCleanupTimer as { unref: () => void }).unref();
      }
    }
    if (adoptedPreopened.readyState === 1) {
      queueMicrotask(() => {
        if (readyState !== 1) return;
        pruneStaleRegistrations();
        const live = byReference.get(current.reference);
        if (!isEntryLive(live) || live.environmentId !== current.environmentId) {
          stop();
          return;
        }
        openEmitted = true;
        emit("open");
        for (const frame of adoptedPreopened.queuedFrames.splice(0)) {
          if (readyState !== 1) break;
          handleIncomingFrame(frame);
        }
      });
    }
  } else {
    void bridge.open({ ...address, path: "ws" }).then((response) => {
      if (!response.ok) stop();
      else if (readyState === 3) void bridge.close(address).catch(() => {});
    }).catch(stop);
  }
  return {
    get readyState() { return readyState; },
    addEventListener: (type, listener, config) => listeners.addEventListener(type, listener, config),
    removeEventListener: (type, listener) => listeners.removeEventListener(type, listener),
    send: (frame) => {
      if (readyState !== 1) throw unavailable();
      const text = typeof frame === "string" ? frame : new TextDecoder("utf-8", { fatal: true }).decode(frame);
      let parsed: Record<string, unknown> | null = null;
      try {
        parsed = stockRecord(JSON.parse(text));
      } catch {
        void enqueueOrderedSend(() => text);
        return;
      }
      if (!parsed) {
        void enqueueOrderedSend(() => text);
        return;
      }
      if (parsed._tag === "Request") {
        const tag = typeof parsed.tag === "string" ? parsed.tag : "";
        const cKey = callerIdKey(parsed.id);
        const isPipelinedRead = PIPELINED_READ_RPC_TAGS.has(tag);
        if (remapIds && adoptedPreopened && cKey && (typeof parsed.id === "number" || typeof parsed.id === "string")) {
          const callerId = parsed.id;
          const pKey = prewarmPayloadKey(tag, parsed.payload);
          const slot = pKey ? adoptedPreopened.prewarmedByKey.get(pKey) : undefined;
          if (slot && !slot.bound && !slot.failed) {
            const wireKey = String(slot.wireId);
            slot.bound = true;
            wireToCaller.set(wireKey, callerId);
            callerToWire.set(cKey, slot.wireId);
            trackPendingCaller(cKey, {
              wireId: slot.wireId,
              retired: false,
              promise: slot.sendPromise,
            });
            void slot.sendPromise.then(() => {
              if (slot.failed && readyState === 1 && wireToCaller.get(wireKey) === callerId) {
                void bridge.close(address).catch(() => {});
                stop();
              }
            });
            if (slot.frames.length > 0) {
              slot.flushing = true;
              queueMicrotask(() => {
                try {
                  while (slot.frames.length > 0) {
                    if (readyState !== 1 || retiredWireIds.has(wireKey)) break;
                    pruneStaleRegistrations();
                    const live = byReference.get(current.reference);
                    if (!isEntryLive(live) || live.environmentId !== current.environmentId) {
                      stop();
                      break;
                    }
                    const rawBuffered = slot.frames.shift()!;
                    if (isFrameExit(rawBuffered)) {
                      wireToCaller.delete(wireKey);
                      callerToWire.delete(cKey);
                      pendingByCaller.delete(cKey);
                      retiredWireIds.add(wireKey);
                    }
                    emit("message", rewriteIncomingRequestId(rawBuffered, callerId));
                  }
                } finally {
                  slot.flushing = false;
                }
              });
            }
            return;
          }
          const reqRecord: PendingCallerRequest = {
            wireId: undefined,
            retired: false,
            promise: Promise.resolve(),
          };
          if (isPipelinedRead) {
            const wireText = buildRemappedRequestFrame(parsed, callerId, cKey, reqRecord);
            if (wireText !== null) {
              reqRecord.promise = sendBridgeFrameNow(wireText);
              trackPendingCaller(cKey, reqRecord);
            }
          } else {
            const parsedReq = parsed;
            void enqueueOrderedSend(
              () => buildRemappedRequestFrame(parsedReq, callerId, cKey, reqRecord),
              cKey,
              reqRecord,
            );
          }
          return;
        }
        if (isPipelinedRead && pendingMutationCount === 0) {
          const p = sendBridgeFrameNow(text);
          if (cKey) {
            trackPendingCaller(cKey, { wireId: undefined, retired: false, promise: p });
          }
        } else {
          void enqueueOrderedSend(() => text, cKey ?? undefined);
        }
        return;
      }
      if (parsed._tag === "Ack" || parsed._tag === "Interrupt") {
        const cKey = callerIdKey(parsed.requestId);
        const pending = cKey ? pendingByCaller.get(cKey) : undefined;
        if (remapIds) {
          if (!cKey) return;
          const mappedWire = callerToWire.get(cKey);
          if (mappedWire !== undefined) {
            const wireKey = String(mappedWire);
            const outgoing = JSON.stringify({ ...parsed, requestId: mappedWire });
            const isInterrupt = parsed._tag === "Interrupt";
            if (isInterrupt) {
              callerToWire.delete(cKey);
              wireToCaller.delete(wireKey);
              retiredWireIds.add(wireKey);
              if (pending) pending.retired = true;
            }
            if (pending) {
              void pending.promise.then(() => {
                if (readyState !== 1) return;
                if (!isInterrupt && (retiredWireIds.has(wireKey) || wireToCaller.get(wireKey) === undefined)) {
                  return;
                }
                void sendBridgeFrameNow(outgoing);
              });
            } else {
              void sendBridgeFrameNow(outgoing);
            }
            return;
          }
          if (pending && !pending.retired) {
            const isInterrupt = parsed._tag === "Interrupt";
            if (isInterrupt) pending.retired = true;
            const frameBase = parsed;
            void pending.promise.then(() => {
              if (readyState !== 1 || pending.wireId === undefined) return;
              const wireId = pending.wireId;
              const wireKey = String(wireId);
              if (retiredWireIds.has(wireKey) || wireToCaller.get(wireKey) === undefined) return;
              if (!isInterrupt && pending.retired) return;
              if (isInterrupt) {
                if (callerToWire.get(cKey) === wireId) callerToWire.delete(cKey);
                wireToCaller.delete(wireKey);
                retiredWireIds.add(wireKey);
              }
              void sendBridgeFrameNow(JSON.stringify({ ...frameBase, requestId: wireId }));
            });
          }
          return;
        }
        if (pending) {
          void pending.promise.then(() => {
            if (readyState === 1) void sendBridgeFrameNow(text);
          });
        } else {
          void sendBridgeFrameNow(text);
        }
        return;
      }
      void enqueueOrderedSend(() => text);
    },
    close: () => {
      stop();
      void bridge.close(address).catch(() => {});
    },
  };
}

export function stockSocket(urlText: string, options?: Socket.WebSocketConstructorOptions): Socket.WebSocketLike {
  const url = new URL(urlText);
  const remote = remoteStockEnvironments().find(entry => entry.socketUrl === url.origin + url.pathname);
  if (remote) return remoteSocket(remote, url, options);
  if (url.username || url.password || url.hash || typeof options === "string" || Array.isArray(options) || options?.protocols) {
    throw unavailable();
  }
  const bridge = ipc();
  if (!bridge) throw unavailable();
  pruneStaleRegistrations();

  const pooled = bySocketUrl.get(url.origin + url.pathname);
  if (pooled && pooled.kind === "seat" && isEntryLive(pooled)) {
    return openLocalSocket(bridge, pooled);
  }

  const current = foregroundRegistration();
  if (url.origin !== STOCK_SOCKET_ORIGIN || !current ||
      url.href.split("?", 1)[0] !== readStockSocketUrl(current.environmentId)) {
    throw unavailable();
  }
  return openLocalSocket(bridge, current);
}

async function remoteFetch(environment: RemoteStockEnvironment, request: Request, url: URL): Promise<Response> {
  const authorization = request.headers.get("authorization");
  if (url.username || url.password || url.hash || (authorization && authorization !== `Bearer ${environment.marker}`)) throw unavailable();
  const resource = url.pathname.startsWith(STOCK_RESOURCE_PREFIX);
  const upload = url.pathname.startsWith(STOCK_UPLOAD_PREFIX);
  if ((resource || upload) && url.search) throw unavailable();
  if ((upload && request.method !== "POST") ||
      (!upload && request.method !== "GET" && (!resource || request.method !== "HEAD"))) throw unavailable();
  request.signal.throwIfAborted();
  const connection = openRemoteStock(environment);
  const grant = await connection.registration;
  const id = crypto.randomUUID();
  const address = { id, reference: grant.reference };
  const cancel = () => { void connection.relay.invoke("cancel", address); };
  request.signal.throwIfAborted();
  request.signal.addEventListener("abort", cancel, { once: true });
  try {
    const range = request.headers.get("range");
    if (upload) {
      await uploadRemoteResource(connection, request, { ...address, path: url.pathname });
      return new Response(null, { status: 204 });
    }
    if (resource) return await readRemoteResource(connection, request, { ...address, path: url.pathname }, range);
    const reply = await connection.relay.invoke("http", {
      ...address, method: "GET", segments: url.pathname.slice(1).split("/"), query: [...url.searchParams],
    });
    request.signal.throwIfAborted();
    if (!reply.ok || !isRemoteStockCurrent(connection)) throw unavailable();
    const data = reply.data as { status: number; headers: [string, string][]; body: string | null };
    const headers = new Headers(data.headers);
    for (const name of ["authorization", "cookie", "set-cookie"]) headers.delete(name);
    if (url.pathname === "/.well-known/t3/environment" && data.body) {
      return Response.json({ ...JSON.parse(data.body), label: environment.label }, { status: data.status, headers });
    }
    return new Response(data.body, { status: data.status, headers });
  } finally {
    request.signal.removeEventListener("abort", cancel);
  }
}

async function uploadRemoteResource(connection: RemoteConnection, request: Request,
  address: { id: string; reference: string; path: string }): Promise<void> {
  if (!request.body) throw unavailable();
  const reader = request.body.getReader();
  const send = async (frame: Record<string, unknown>) => {
    request.signal.throwIfAborted();
    if (!isRemoteStockCurrent(connection)) throw unavailable();
    const result = await connection.relay.invoke("uploadResource", { ...address, ...frame });
    if (!result.ok) throw unavailable();
  };
  let offset = 0;
  try {
    await send({ phase: "open", mimeType: request.headers.get("content-type") });
    for (;;) {
      request.signal.throwIfAborted();
      const next = await reader.read();
      if (next.done) break;
      for (let start = 0; start < next.value.length; start += STOCK_RESOURCE_CHUNK_BYTES) {
        const bytes = next.value.subarray(start, start + STOCK_RESOURCE_CHUNK_BYTES);
        if (offset + bytes.length > STOCK_RESOURCE_MAX_BYTES) throw unavailable();
        await send({ phase: "write", offset, body: encodeBase64(bytes) });
        offset += bytes.length;
      }
    }
    await send({ phase: "finish", offset });
    request.signal.throwIfAborted();
  } catch (error) {
    void connection.relay.invoke("cancel", { id: address.id, reference: address.reference });
    throw error;
  } finally {
    await reader.cancel().catch(() => {});
  }
}

async function readRemoteResource(connection: RemoteConnection, request: Request,
  address: { id: string; reference: string; path: string }, range: string | null): Promise<Response> {
  const read = async (input: Record<string, unknown>) => {
    request.signal.throwIfAborted();
    const result = await connection.relay.invoke("readResource", { ...address, ...input });
    request.signal.throwIfAborted();
    if (!result.ok || !isRemoteStockCurrent(connection)) throw unavailable();
    return stockRecord(result.data) ?? {};
  };
  const opened = await read({ phase: "open", method: request.method });
  const headers = new Headers(opened.headers as [string, string][]);
  for (const name of ["authorization", "cookie", "set-cookie"]) headers.delete(name);
  const status = Number(opened.status);
  if (opened.streaming !== true) return new Response(null, { status, headers });
  const length = Number(headers.get("content-length"));
  if (!Number.isSafeInteger(length) || length < 0 || length > STOCK_RESOURCE_MAX_BYTES) throw unavailable();
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (;;) {
    const part = await read({ phase: "next", offset });
    if (part.done === true) break;
    const body = typeof part.body === "string" ? decodeBase64(part.body) : null;
    if (!body?.length || body.length > STOCK_RESOURCE_CHUNK_BYTES || offset + body.length > length) throw unavailable();
    bytes.set(body, offset);
    offset += body.length;
  }
  if (offset !== length) throw unavailable();
  if (range) {
    const requested = /^bytes=(\d{1,15})-(\d{0,15})$/.exec(range);
    const start = Number(requested?.[1]);
    const end = Math.min(requested?.[2] ? Number(requested[2]) : length - 1, length - 1);
    if (!Number.isSafeInteger(start) || start > end) {
      return new Response(null, { status: 416, headers: { "content-range": `bytes */${length}` } });
    }
    headers.set("content-length", String(end - start + 1));
    headers.set("content-range", `bytes ${start}-${end}/${length}`);
    return new Response(bytes.subarray(start, end + 1), { status: 206, headers });
  }
  return new Response(bytes, { status, headers });
}

function remoteSocket(environment: RemoteStockEnvironment, url: URL,
  options?: Socket.WebSocketConstructorOptions): Socket.WebSocketLike {
  if (url.username || url.password || url.hash || typeof options === "string" ||
      Array.isArray(options) || options?.protocols) throw unavailable();
  const connection = openRemoteStock(environment);
  const listeners = new EventTarget();
  const id = crypto.randomUUID();
  const encoder = new TextEncoder();
  let reference: string | undefined;
  let ready = 0;
  let outboundQueued = 0;
  let outboundQueuedBytes = 0;
  let inFlightSends = 0;
  let inFlightOrdered = 0;
  const inFlightCallerKeys = new Map<string, number>();
  const sendQueue: Array<{
    readonly frame: string;
    readonly bytes: number;
    readonly kind: "read_request" | "ack_or_interrupt" | "ordered";
    readonly callerKey: string | null;
    readonly requestKey: string | null;
  }> = [];
  let incoming = Promise.resolve();
  let incomingCount = 0;
  let incomingBytes = 0;
  const assetRequests = new Set<string>();
  const rpcWireIdKey = (raw: unknown): string | null => {
    if (typeof raw === "number") {
      return Number.isSafeInteger(raw) && raw >= 0 && !Object.is(raw, -0) ? String(raw) : null;
    }
    if (typeof raw === "string" && /^\d{1,20}$/.test(raw)) {
      try {
        return BigInt(raw).toString();
      } catch {
        return null;
      }
    }
    return null;
  };
  const stop = () => {
    if (ready === 3) return;
    ready = 3;
    for (const pending of sendQueue.splice(0)) {
      outboundQueued = Math.max(0, outboundQueued - 1);
      outboundQueuedBytes = Math.max(0, outboundQueuedBytes - pending.bytes);
    }
    assetRequests.clear();
    unsubscribe();
    if (reference) void connection.relay.invoke("closeFromRenderer", { reference, id });
    listeners.dispatchEvent(new Event("close"));
  };
  const pumpSendQueue = () => {
    while (ready === 1 && isRemoteStockCurrent(connection) && sendQueue.length > 0) {
      if (inFlightSends >= REMOTE_SOCKET_MAX_INFLIGHT_SENDS || inFlightOrdered > 0) {
        return;
      }
      const head = sendQueue[0]!;
      if (head.kind === "ordered" && inFlightSends > 0) {
        return;
      }
      if (head.kind === "ack_or_interrupt" && head.requestKey && inFlightCallerKeys.has(head.requestKey)) {
        return;
      }
      sendQueue.shift();
      inFlightSends += 1;
      if (head.kind === "ordered") inFlightOrdered += 1;
      if (head.callerKey) {
        inFlightCallerKeys.set(head.callerKey, (inFlightCallerKeys.get(head.callerKey) ?? 0) + 1);
      }
      void connection.relay
        .invoke("send", { reference, id, frame: head.frame })
        .then((result) => {
          if (!result.ok) stop();
        })
        .catch(stop)
        .finally(() => {
          inFlightSends = Math.max(0, inFlightSends - 1);
          if (head.kind === "ordered") inFlightOrdered = Math.max(0, inFlightOrdered - 1);
          if (head.callerKey) {
            const remaining = (inFlightCallerKeys.get(head.callerKey) ?? 1) - 1;
            if (remaining <= 0) inFlightCallerKeys.delete(head.callerKey);
            else inFlightCallerKeys.set(head.callerKey, remaining);
          }
          outboundQueued = Math.max(0, outboundQueued - 1);
          outboundQueuedBytes = Math.max(0, outboundQueuedBytes - head.bytes);
          pumpSendQueue();
        });
    }
  };
  const unsubscribe = connection.relay.onEvent(event => {
    if (event.kind === "reset" || !isRemoteStockCurrent(connection)) return stop();
    if (event.id !== id) return;
    if (event.kind === "open" && ready === 0) {
      ready = 1;
      listeners.dispatchEvent(new Event("open"));
    } else if (event.kind === "message" && ready === 1 && typeof event.frame === "string") {
      const frame = event.frame;
      const frameBytes = encoder.encode(frame).byteLength;
      if (
        frameBytes > REMOTE_SOCKET_MAX_FRAME_BYTES ||
        incomingCount >= REMOTE_SOCKET_MAX_INBOUND_QUEUED ||
        incomingBytes + frameBytes > REMOTE_SOCKET_MAX_QUEUED_BYTES
      ) {
        return stop();
      }
      incomingCount += 1;
      incomingBytes += frameBytes;
      incoming = incoming.then(async () => {
        if (ready !== 1 || !isRemoteStockCurrent(connection)) return stop();
        const raw = stockRecord(JSON.parse(frame));
        const exitRequestKey = raw?._tag === "Exit" ? rpcWireIdKey(raw.requestId) : null;
        if (raw && exitRequestKey && assetRequests.delete(exitRequestKey)) {
          const exit = stockRecord(raw.exit);
          const value = stockRecord(exit?.value);
          const path = value?.relativeUrl;
          if (exit?._tag === "Success" && typeof path === "string" && path.startsWith(STOCK_RESOURCE_PREFIX) &&
              typeof value?.expiresAt === "number") {
            try {
              const asset = await stockFetch(environment.httpOrigin + path);
              if (asset.ok) rememberStockAsset(connection, path, await asset.blob(), value.expiresAt);
            } catch {
              // The scoped asset may have expired before it reached the browser.
            }
          }
        }
        if (ready === 1 && isRemoteStockCurrent(connection)) listeners.dispatchEvent(new MessageEvent("message", { data: frame }));
      }).catch(stop).finally(() => {
        incomingCount = Math.max(0, incomingCount - 1);
        incomingBytes = Math.max(0, incomingBytes - frameBytes);
      });
    } else if (event.kind === "close") stop();
  });
  void connection.registration.then(async (registration) => {
    if (ready === 3 || !isRemoteStockCurrent(connection)) return stop();
    reference = registration.reference;
    const result = await connection.relay.invoke("open", { reference, id, path: "ws" });
    if (!result.ok) stop();
  }).catch(stop);
  return {
    get readyState() { return ready; },
    addEventListener: (type, listener, config) => listeners.addEventListener(type, listener, config),
    removeEventListener: (type, listener) => listeners.removeEventListener(type, listener),
    send: (frame) => {
      if (ready !== 1 || !isRemoteStockCurrent(connection)) throw unavailable();
      const text = typeof frame === "string" ? frame : new TextDecoder("utf-8", { fatal: true }).decode(frame);
      if (encoder.encode(text).byteLength > REMOTE_SOCKET_MAX_FRAME_BYTES) return stop();
      let decoded: unknown;
      try {
        decoded = JSON.parse(text);
      } catch {
        return stop();
      }
      if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) return stop();
      const record = decoded as Record<string, unknown>;
      let kind: "read_request" | "ack_or_interrupt" | "ordered" = "ordered";
      let callerKey: string | null = null;
      let requestKey: string | null = null;
      if (record._tag === "Request") {
        callerKey = rpcWireIdKey(record.id);
        if (record.tag === "assets.createUrl") {
          if (callerKey) {
            if (assetRequests.size >= 16) return stop();
            assetRequests.add(callerKey);
          }
        } else if (typeof record.tag === "string" && REMOTE_PIPELINED_READ_RPC_TAGS.has(record.tag)) {
          kind = "read_request";
        }
      } else if (record._tag === "Ack" || record._tag === "Interrupt") {
        requestKey = rpcWireIdKey(record.requestId);
        if (record._tag === "Interrupt" && requestKey) {
          assetRequests.delete(requestKey);
        }
        kind = requestKey ? "ack_or_interrupt" : "ordered";
      } else if (record._tag === "Ping") {
        kind = "read_request";
      }
      delete record.headers;
      const serialized = JSON.stringify(record);
      const bytes = encoder.encode(serialized).byteLength;
      if (
        bytes > REMOTE_SOCKET_MAX_FRAME_BYTES ||
        outboundQueued >= REMOTE_SOCKET_MAX_OUTBOUND_QUEUED ||
        outboundQueuedBytes + bytes > REMOTE_SOCKET_MAX_QUEUED_BYTES
      ) {
        return stop();
      }
      outboundQueued += 1;
      outboundQueuedBytes += bytes;
      sendQueue.push({ frame: serialized, bytes, kind, callerKey, requestKey });
      pumpSendQueue();
    },
    close: stop,
  };
}
