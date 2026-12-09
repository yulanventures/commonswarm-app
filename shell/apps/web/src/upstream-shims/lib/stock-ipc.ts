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

interface Registration {
  readonly reference: string;
  readonly environmentId: string;
}

type Reply<T> = { ok: true; data: T } | { ok: false };
type StockEvent = { id: string; kind: "open" | "close" | "message" | "reset"; frame?: string; reconnect?: boolean };
interface StockIpc {
  register(input: { seatId: string; threadId: string }): Promise<Reply<Registration>>;
  release(input: { reference: string }): Promise<Reply<void>>;
  http(input: unknown): Promise<Reply<{ status: number; headers: [string, string][]; body: string }>>;
  cancel(input: unknown): Promise<Reply<void>>;
  open(input: unknown): Promise<Reply<{ id: string }>>;
  send(input: unknown): Promise<Reply<void>>;
  close(input: unknown): Promise<Reply<void>>;
  onEvent(listener: (event: StockEvent) => void): () => void;
}

function ipc(): StockIpc | undefined {
  return (window as Window & { commonswarmStock?: StockIpc }).commonswarmStock;
}

export function stockHttpOrigin(): string {
  return window.location.protocol === "app:" && window.location.host === "commonswarm" ? APP_ORIGIN : FALLBACK_HTTP_ORIGIN;
}

let registration: Registration | undefined;
let selection: { seatId: string; threadId: string } | undefined;
let pending: Promise<void> | undefined;
let eventSource: StockIpc | undefined;
let onResetCleanup: (() => void) | undefined;
const changes = new Set<() => void>();

function publish() {
  for (const notify of changes) notify();
}

function register(): Promise<void> {
  const selected = selection;
  const bridge = ipc();
  if (!selected || !bridge || registration) return Promise.resolve();
  if (eventSource !== bridge) {
    onResetCleanup?.();
    eventSource = bridge;
    onResetCleanup = bridge.onEvent((event) => {
      if (event.kind === "reset" && (event.id === "*" || registration?.reference === event.id)) {
        if (!event.reconnect) {
          selection = undefined;
          pending = undefined;
        }
        registration = undefined;
        publish();
      }
    });
  }
  if (!pending) {
    const request = bridge.register(selected).then((response) => {
      if (response.ok && selection !== selected) {
        void bridge.release({ reference: response.data.reference }).catch(() => {});
      }
      if (selection === selected && response.ok) {
        registration = response.data;
        publish();
      }
    }).catch(() => {});
    pending = request;
    void request.finally(() => { if (pending === request) pending = undefined; });
  }
  return pending;
}

export function readStockEnvironment() {
  return registration?.environmentId;
}

export function subscribeStockEnvironment(notify: () => void) {
  changes.add(notify);
  return () => { changes.delete(notify); };
}

export function releaseStockSeat() {
  const current = registration;
  selection = undefined;
  registration = undefined;
  pending = undefined;
  if (current) void ipc()?.release({ reference: current.reference }).catch(() => {});
  publish();
}

// Company navigation supplies intent; all entitlement and generation checks live in Desktop.
export async function selectStockSeat(seatId: string, threadId: string): Promise<boolean> {
  if (selection?.seatId !== seatId || selection.threadId !== threadId) {
    selection = { seatId, threadId };
    registration = undefined;
    pending = undefined;
    publish();
  }
  await register();
  return selection?.seatId === seatId && selection.threadId === threadId && Boolean(registration);
}

export function observeStockEnvironment(listener: (id: string | undefined) => void): () => void {
  const onChange = () => listener(registration?.environmentId);
  changes.add(onChange);
  onChange();
  const retry = window.setInterval(() => void register(), 1500);
  return () => { clearInterval(retry); changes.delete(onChange); };
}

export function readStockSocketUrl(id: string): string {
  return `${STOCK_SOCKET_ORIGIN}/ws/${id}/${registration?.reference ?? ""}`;
}

export function readStockMarker(): string | null {
  return registration ? `${PRIMARY_BEARER_MARKER}:${registration.reference}` : null;
}

function unavailable(): Error {
  return new Error("The scoped local engine is unavailable.");
}

export const stockFetch: typeof globalThis.fetch = async (input, init) => {
  const request = new Request(input, init);
  const url = new URL(request.url);
  const remote = remoteStockEnvironments().find(entry => entry.httpOrigin === url.origin);
  if (remote) return remoteFetch(remote, request, url);
  if (`${url.protocol}//${url.host}` !== stockHttpOrigin() || url.username || url.password || url.hash ||
      request.method !== "GET" || request.body) throw unavailable();
  const bridge = ipc();
  const current = registration;
  if (!bridge || !current) {
    if (url.pathname === "/api/auth/session" && !url.search) {
      return Response.json({
        authenticated: false,
        auth: { policy: "desktop-managed-local", bootstrapMethods: [], sessionMethods: [], sessionCookieName: "unused" },
      });
    }
    throw unavailable();
  }
  const bearer = request.headers.get("authorization");
  if (bearer ? bearer !== `Bearer ${readStockMarker()}` :
      url.pathname.startsWith("/api/orchestration/")) throw unavailable();
  request.signal.throwIfAborted();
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
    if (registration !== current || !response.ok) throw unavailable();
    return new Response(response.data.body, { status: response.data.status, headers: response.data.headers });
  } finally {
    request.signal.removeEventListener("abort", cancel);
  }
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

export function stockSocket(urlText: string, options?: Socket.WebSocketConstructorOptions): Socket.WebSocketLike {
  const url = new URL(urlText);
  const remote = remoteStockEnvironments().find(entry => entry.socketUrl === url.origin + url.pathname);
  if (remote) return remoteSocket(remote, url, options);
  const bridge = ipc();
  const current = registration;
  if (url.origin !== STOCK_SOCKET_ORIGIN || url.href.split("?", 1)[0] !== readStockSocketUrl(current?.environmentId ?? "") || url.username || url.password || url.hash ||
      !bridge || !current || typeof options === "string" || Array.isArray(options) || options?.protocols) throw unavailable();
  const address = { id: crypto.randomUUID(), reference: current.reference };
  const listeners = new EventTarget();
  let readyState = 0;
  let sends = Promise.resolve();
  const emit = (kind: string, data?: string) => {
    listeners.dispatchEvent(kind === "message" ? new MessageEvent(kind, { data }) : new Event(kind));
  };
  const stop = () => {
    if (readyState === 3) return;
    readyState = 3;
    unsubscribe();
    emit("close");
  };
  const unsubscribe = bridge.onEvent((event) => {
    if (event.kind === "reset" && event.id === address.reference) { stop(); return; }
    if (event.id !== address.id || registration !== current) return;
    if (event.kind === "open") {
      readyState = 1;
      emit("open");
    } else if (event.kind === "message" && readyState === 1) {
      emit("message", event.frame);
    } else if (event.kind === "close") stop();
  });
  void bridge.open({ ...address, path: "ws" }).then((response) => {
    if (!response.ok) stop();
    else if (readyState === 3) void bridge.close(address).catch(() => {});
  }).catch(stop);
  return {
    get readyState() { return readyState; },
    addEventListener: (type, listener, config) => listeners.addEventListener(type, listener, config),
    removeEventListener: (type, listener) => listeners.removeEventListener(type, listener),
    send: (frame) => {
      if (readyState !== 1) throw unavailable();
      const text = typeof frame === "string" ? frame : new TextDecoder("utf-8", { fatal: true }).decode(frame);
      sends = sends.then(async () => {
        if (readyState !== 1) return;
        const result = await bridge.send({ ...address, frame: text });
        if (!result.ok) {
          void bridge.close(address).catch(() => {});
          stop();
        }
      }).catch(stop);
    },
    close: () => {
      stop();
      void bridge.close(address).catch(() => {});
    },
  };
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
  let reference: string | undefined;
  let ready = 0;
  let queued = 0;
  let tail = Promise.resolve();
  let incoming = Promise.resolve();
  let incomingCount = 0;
  const assetRequests = new Set<string>();
  const rpcWireIdKey = (raw: unknown): string | null => {
    if (typeof raw === "number") {
      return Number.isSafeInteger(raw) && raw >= 0 && !Object.is(raw, -0) ? `n:${raw}` : null;
    }
    return typeof raw === "string" && /^\d{1,20}$/.test(raw) ? `s:${raw}` : null;
  };
  const stop = () => {
    if (ready === 3) return;
    ready = 3;
    assetRequests.clear();
    unsubscribe();
    if (reference) void connection.relay.invoke("closeFromRenderer", { reference, id });
    listeners.dispatchEvent(new Event("close"));
  };
  const unsubscribe = connection.relay.onEvent(event => {
    if (event.kind === "reset" || !isRemoteStockCurrent(connection)) return stop();
    if (event.id !== id) return;
    if (event.kind === "open" && ready === 0) {
      ready = 1;
      listeners.dispatchEvent(new Event("open"));
    } else if (event.kind === "message" && ready === 1 && typeof event.frame === "string") {
      if (++incomingCount > 16) return stop();
      const frame = event.frame;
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
      }).catch(stop).finally(() => { --incomingCount; });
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
      if (queued >= 16 || new TextEncoder().encode(text).byteLength > 384 * 1024) return stop();
      const decoded = JSON.parse(text);
      if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) return stop();
      if (decoded._tag === "Request" && decoded.tag === "assets.createUrl") {
        const key = rpcWireIdKey(decoded.id);
        if (key) {
          if (assetRequests.size >= 16) return stop();
          assetRequests.add(key);
        }
      }
      if (decoded._tag === "Interrupt") {
        const key = rpcWireIdKey(decoded.requestId);
        if (key) assetRequests.delete(key);
      }
      delete decoded.headers;
      ++queued;
      tail = tail.then(async () => {
        if (ready !== 1 || !isRemoteStockCurrent(connection)) return stop();
        const result = await connection.relay.invoke("send", { reference, id, frame: JSON.stringify(decoded) });
        if (!result.ok) stop();
      }).catch(stop).finally(() => { --queued; });
    },
    close: stop,
  };
}
