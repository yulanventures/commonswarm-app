import {
  STOCK_RESOURCE_CHUNK_BYTES,
  STOCK_RESOURCE_MAX_BYTES,
  STOCK_RESOURCE_PREFIX,
  STOCK_UPLOAD_PREFIX,
  stockRecord,
} from "../../contracts/src/stock-scope.ts";
import { decodeBase64, encodeBase64 } from "./crypto.ts";
import {
  isRemoteStockCurrent as defaultIsRemoteStockCurrent,
  openRemoteStock as defaultOpenRemoteStock,
  rememberStockAsset as defaultRememberStockAsset,
  remoteStockEnvironments as defaultRemoteStockEnvironments,
  type RemoteConnection,
  type RemoteStockEnvironment,
  type StockRemoteRegistry,
} from "./stock-remote-registry.ts";

export const REMOTE_SOCKET_MAX_OUTBOUND_QUEUED = 128;
export const REMOTE_SOCKET_MAX_INBOUND_QUEUED = 128;
export const REMOTE_SOCKET_MAX_QUEUED_BYTES = 4 * 1024 * 1024;
export const REMOTE_SOCKET_MAX_INFLIGHT_SENDS = 16;
const REMOTE_SOCKET_MAX_FRAME_BYTES = 384 * 1024;

export const REMOTE_PIPELINED_READ_RPC_TAGS = new Set<string>([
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

export interface RemoteSocketConstructorOptionsObject {
  readonly protocols?: string | ReadonlyArray<string>;
  readonly headers?: Readonly<Record<string, string>>;
}

export type RemoteSocketConstructorOptions =
  | string
  | Array<string>
  | RemoteSocketConstructorOptionsObject
  | undefined;

export interface RemoteSocketLike {
  readonly readyState: number;
  addEventListener(type: string, listener: EventListenerOrEventListenerObject, options?: boolean | AddEventListenerOptions): void;
  removeEventListener(type: string, listener: EventListenerOrEventListenerObject): void;
  send(data: string | Uint8Array | ArrayBuffer): void;
  close(code?: number, reason?: string): void;
}

export interface RemoteStockTransportDeps {
  readonly openRemoteStock?: (environment: RemoteStockEnvironment) => RemoteConnection;
  readonly isRemoteStockCurrent?: (connection: RemoteConnection) => boolean;
  readonly rememberStockAsset?: (
    connection: RemoteConnection,
    path: string,
    blob: Blob,
    expiresAt: number,
  ) => void;
  readonly remoteStockEnvironments?: () => readonly RemoteStockEnvironment[];
  readonly fetchAsset?: (url: string, init?: RequestInit) => Promise<Response>;
  /**
   * When true, authenticated endpoints (such as `/api/auth/*`) require an exact
   * `Authorization: Bearer <environment.marker>` header rather than treating an absent header
   * as allowed.
   */
  readonly requireBearerForAuthPaths?: boolean;
}

function unavailable(): TypeError {
  return new TypeError("The stock environment is unavailable.");
}

function createSocketEventDispatcher() {
  if (
    typeof EventTarget === "function" &&
    typeof Event === "function" &&
    typeof MessageEvent === "function"
  ) {
    const target = new EventTarget();
    return {
      addEventListener: (
        type: string,
        listener: EventListenerOrEventListenerObject,
        options?: boolean | AddEventListenerOptions,
      ) => target.addEventListener(type, listener, options),
      removeEventListener: (type: string, listener: EventListenerOrEventListenerObject) =>
        target.removeEventListener(type, listener),
      emitOpen: () => {
        target.dispatchEvent(new Event("open"));
      },
      emitClose: () => {
        target.dispatchEvent(new Event("close"));
      },
      emitMessage: (data: string) => {
        target.dispatchEvent(new MessageEvent("message", { data }));
      },
    };
  }

  // Fallback for Hermes runtimes where DOM EventTarget / MessageEvent are absent.
  const byType = new Map<
    string,
    Map<EventListenerOrEventListenerObject, { readonly once: boolean }>
  >();
  const dispatch = (type: string, event: { readonly type: string; readonly data?: string }) => {
    const bucket = byType.get(type);
    if (!bucket) return;
    for (const [listener, meta] of [...bucket.entries()]) {
      if (meta.once) bucket.delete(listener);
      if (typeof listener === "function") {
        listener(event as unknown as Event);
      } else if (listener && typeof listener.handleEvent === "function") {
        listener.handleEvent(event as unknown as Event);
      }
    }
  };
  return {
    addEventListener: (
      type: string,
      listener: EventListenerOrEventListenerObject,
      options?: boolean | AddEventListenerOptions,
    ) => {
      let bucket = byType.get(type);
      if (!bucket) {
        bucket = new Map();
        byType.set(type, bucket);
      }
      const once = typeof options === "object" && options !== null && options.once === true;
      bucket.set(listener, { once });
    },
    removeEventListener: (type: string, listener: EventListenerOrEventListenerObject) => {
      byType.get(type)?.delete(listener);
    },
    emitOpen: () => dispatch("open", { type: "open" }),
    emitClose: () => dispatch("close", { type: "close" }),
    emitMessage: (data: string) => dispatch("message", { type: "message", data }),
  };
}

function throwIfSignalAborted(signal: AbortSignal | undefined): void {
  if (!signal) return;
  if (typeof signal.throwIfAborted === "function") {
    signal.throwIfAborted();
  } else if (signal.aborted) {
    throw signal.reason ?? new Error("Aborted");
  }
}

function extractHeaderCaseInsensitive(
  headers: Readonly<Record<string, string>> | undefined,
  name: string,
): string | null {
  if (!headers) return null;
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && typeof v === "string") {
      return v;
    }
  }
  return null;
}

export async function remoteStockFetch(
  environment: RemoteStockEnvironment,
  request: Request,
  url: URL,
  deps: RemoteStockTransportDeps = {},
): Promise<Response> {
  const open = deps.openRemoteStock ?? defaultOpenRemoteStock;
  const isCurrent = deps.isRemoteStockCurrent ?? defaultIsRemoteStockCurrent;

  const authorization = request.headers.get("authorization");
  if (url.origin !== environment.httpOrigin || url.username || url.password || url.hash) {
    throw unavailable();
  }
  if (authorization !== null && authorization !== `Bearer ${environment.marker}`) {
    throw unavailable();
  }
  if (
    deps.requireBearerForAuthPaths &&
    url.pathname.startsWith("/api/auth/") &&
    authorization !== `Bearer ${environment.marker}`
  ) {
    throw unavailable();
  }
  const resource = url.pathname.startsWith(STOCK_RESOURCE_PREFIX);
  const upload = url.pathname.startsWith(STOCK_UPLOAD_PREFIX);
  if ((resource || upload) && url.search) throw unavailable();
  if (
    (upload && request.method !== "POST") ||
    (!upload && request.method !== "GET" && (!resource || request.method !== "HEAD"))
  ) {
    throw unavailable();
  }
  throwIfSignalAborted(request.signal);
  const connection = open(environment);
  const grant = await connection.registration;
  if (!isCurrent(connection)) throw unavailable();
  const id = crypto.randomUUID();
  const address = { id, reference: grant.reference };
  const cancel = () => {
    void connection.relay.invoke("cancel", address);
  };
  throwIfSignalAborted(request.signal);
  request.signal?.addEventListener?.("abort", cancel, { once: true });
  try {
    const range = request.headers.get("range");
    if (upload) {
      await uploadRemoteResource(connection, request, { ...address, path: url.pathname }, isCurrent);
      return new Response(null, { status: 204 });
    }
    if (resource) {
      return await readRemoteResource(
        connection,
        request,
        { ...address, path: url.pathname },
        range,
        isCurrent,
      );
    }
    const reply = await connection.relay.invoke("http", {
      ...address,
      method: "GET",
      segments: url.pathname.slice(1).split("/"),
      query: [...url.searchParams],
    });
    throwIfSignalAborted(request.signal);
    if (!reply.ok || !isCurrent(connection)) throw unavailable();
    const data = reply.data as { status: number; headers: [string, string][]; body: string | null };
    const headers = new Headers(data.headers);
    for (const name of ["authorization", "cookie", "set-cookie"]) headers.delete(name);
    if (url.pathname === "/.well-known/t3/environment" && data.body) {
      if (!headers.has("content-type")) {
        headers.set("content-type", "application/json");
      }
      return new Response(JSON.stringify({ ...JSON.parse(data.body), label: environment.label }), {
        status: data.status,
        headers,
      });
    }
    return new Response(data.body, { status: data.status, headers });
  } finally {
    request.signal?.removeEventListener?.("abort", cancel);
  }
}

async function uploadRemoteResource(
  connection: RemoteConnection,
  request: Request,
  address: { id: string; reference: string; path: string },
  isCurrent: (connection: RemoteConnection) => boolean,
): Promise<void> {
  if (!request.body) throw unavailable();
  const reader = request.body.getReader();
  const send = async (frame: Record<string, unknown>) => {
    throwIfSignalAborted(request.signal);
    if (!isCurrent(connection)) throw unavailable();
    const result = await connection.relay.invoke("uploadResource", { ...address, ...frame });
    if (!result.ok) throw unavailable();
  };
  let offset = 0;
  try {
    await send({ phase: "open", mimeType: request.headers.get("content-type") });
    for (;;) {
      throwIfSignalAborted(request.signal);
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
    throwIfSignalAborted(request.signal);
  } catch (error) {
    void connection.relay.invoke("cancel", { id: address.id, reference: address.reference });
    throw error;
  } finally {
    await reader.cancel().catch(() => {});
  }
}

async function readRemoteResource(
  connection: RemoteConnection,
  request: Request,
  address: { id: string; reference: string; path: string },
  range: string | null,
  isCurrent: (connection: RemoteConnection) => boolean,
): Promise<Response> {
  const read = async (input: Record<string, unknown>) => {
    throwIfSignalAborted(request.signal);
    const result = await connection.relay.invoke("readResource", { ...address, ...input });
    throwIfSignalAborted(request.signal);
    if (!result.ok || !isCurrent(connection)) throw unavailable();
    return stockRecord(result.data) ?? {};
  };
  const opened = await read({ phase: "open", method: request.method });
  const headers = new Headers(opened.headers as [string, string][]);
  for (const name of ["authorization", "cookie", "set-cookie"]) headers.delete(name);
  const status = Number(opened.status);
  if (opened.streaming !== true) return new Response(null, { status, headers });
  const length = Number(headers.get("content-length"));
  if (!Number.isSafeInteger(length) || length < 0 || length > STOCK_RESOURCE_MAX_BYTES) {
    throw unavailable();
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (;;) {
    const part = await read({ phase: "next", offset });
    if (part.done === true) break;
    const body = typeof part.body === "string" ? decodeBase64(part.body) : null;
    if (
      !body?.length ||
      body.length > STOCK_RESOURCE_CHUNK_BYTES ||
      offset + body.length > length
    ) {
      throw unavailable();
    }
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

export function remoteStockSocket(
  environment: RemoteStockEnvironment,
  url: URL,
  options?: RemoteSocketConstructorOptions,
  deps: RemoteStockTransportDeps = {},
): RemoteSocketLike {
  if (
    url.origin + url.pathname !== environment.socketUrl ||
    url.username ||
    url.password ||
    url.hash ||
    typeof options === "string" ||
    Array.isArray(options) ||
    options?.protocols
  ) {
    throw unavailable();
  }
  const wsAuth = extractHeaderCaseInsensitive(options?.headers, "authorization");
  if (wsAuth !== null && wsAuth !== `Bearer ${environment.marker}`) {
    throw unavailable();
  }

  const open = deps.openRemoteStock ?? defaultOpenRemoteStock;
  const isCurrent = deps.isRemoteStockCurrent ?? defaultIsRemoteStockCurrent;
  const rememberAsset = deps.rememberStockAsset ?? defaultRememberStockAsset;
  const fetchAsset =
    deps.fetchAsset ??
    ((assetUrl: string) => {
      const req = new Request(assetUrl, {
        headers: { authorization: `Bearer ${environment.marker}` },
      });
      return remoteStockFetch(environment, req, new URL(assetUrl), deps);
    });

  const connection = open(environment);
  const listeners = createSocketEventDispatcher();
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
    listeners.emitClose();
  };
  const pumpSendQueue = () => {
    while (ready === 1 && isCurrent(connection) && sendQueue.length > 0) {
      if (inFlightSends >= REMOTE_SOCKET_MAX_INFLIGHT_SENDS || inFlightOrdered > 0) {
        return;
      }
      const head = sendQueue[0]!;
      if (head.kind === "ordered" && inFlightSends > 0) {
        return;
      }
      if (
        head.kind === "ack_or_interrupt" &&
        head.requestKey &&
        inFlightCallerKeys.has(head.requestKey)
      ) {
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
  const unsubscribe = connection.relay.onEvent((event) => {
    if (event.kind === "reset" || !isCurrent(connection)) return stop();
    if (event.id !== id) return;
    if (event.kind === "open" && ready === 0) {
      ready = 1;
      listeners.emitOpen();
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
      incoming = incoming
        .then(async () => {
          if (ready !== 1 || !isCurrent(connection)) return stop();
          const raw = stockRecord(JSON.parse(frame));
          const exitRequestKey = raw?._tag === "Exit" ? rpcWireIdKey(raw.requestId) : null;
          if (raw && exitRequestKey && assetRequests.delete(exitRequestKey)) {
            const exit = stockRecord(raw.exit);
            const value = stockRecord(exit?.value);
            const path = value?.relativeUrl;
            if (
              exit?._tag === "Success" &&
              typeof path === "string" &&
              path.startsWith(STOCK_RESOURCE_PREFIX) &&
              typeof value?.expiresAt === "number"
            ) {
              try {
                const asset = await fetchAsset(environment.httpOrigin + path);
                if (asset.ok && typeof asset.blob === "function") {
                  rememberAsset(connection, path, await asset.blob(), value.expiresAt);
                }
              } catch {
                // The scoped asset may have expired before it reached the client.
              }
            }
          }
          if (ready === 1 && isCurrent(connection)) listeners.emitMessage(frame);
        })
        .catch(stop)
        .finally(() => {
          incomingCount = Math.max(0, incomingCount - 1);
          incomingBytes = Math.max(0, incomingBytes - frameBytes);
        });
    } else if (event.kind === "close") stop();
  });
  void connection.registration
    .then(async (registration) => {
      if (ready === 3 || !isCurrent(connection)) return stop();
      reference = registration.reference;
      const result = await connection.relay.invoke("open", { reference, id, path: "ws" });
      if (!result.ok) stop();
    })
    .catch(stop);
  return {
    get readyState() {
      return ready;
    },
    addEventListener: (type, listener, config) => listeners.addEventListener(type, listener, config),
    removeEventListener: (type, listener) => listeners.removeEventListener(type, listener),
    send: (frame) => {
      if (ready !== 1 || !isCurrent(connection)) throw unavailable();
      const text =
        typeof frame === "string"
          ? frame
          : new TextDecoder("utf-8", { fatal: true }).decode(frame);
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

/**
 * Create a strict fail-closed remote-only `fetch` dispatcher for Mobile (zero fallback to
 * ambient global `fetch`). Only dispatches to active registered CommonSwarm remote-stock
 * environments matching exact virtual `httpOrigin` and bearer `marker`.
 */
export function createRemoteOnlyStockFetch(
  registry?: Pick<
    StockRemoteRegistry,
    "remoteStockEnvironments" | "openRemoteStock" | "isRemoteStockCurrent" | "rememberStockAsset"
  >,
): typeof globalThis.fetch {
  const listEnvs = registry?.remoteStockEnvironments ?? defaultRemoteStockEnvironments;
  const deps: RemoteStockTransportDeps = {
    ...(registry
      ? {
          openRemoteStock: registry.openRemoteStock,
          isRemoteStockCurrent: registry.isRemoteStockCurrent,
          rememberStockAsset: registry.rememberStockAsset,
          remoteStockEnvironments: registry.remoteStockEnvironments,
        }
      : {}),
    requireBearerForAuthPaths: true,
  };
  return async (input, init) => {
    const request = input instanceof Request && init === undefined ? input : new Request(input, init);
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      throw unavailable();
    }
    const remote = listEnvs().find((entry) => entry.httpOrigin === url.origin);
    if (!remote) {
      throw unavailable();
    }
    return remoteStockFetch(remote, request, url, deps);
  };
}

/**
 * Create a strict fail-closed remote-only WebSocket constructor for Mobile (zero fallback to
 * ambient global `WebSocket`). Only dispatches to active registered CommonSwarm remote-stock
 * environments matching exact virtual `socketUrl` and (when supplied) bearer `marker`.
 */
export function createRemoteOnlyStockSocket(
  registry?: Pick<
    StockRemoteRegistry,
    "remoteStockEnvironments" | "openRemoteStock" | "isRemoteStockCurrent" | "rememberStockAsset"
  >,
): (urlText: string, options?: RemoteSocketConstructorOptions) => RemoteSocketLike {
  const listEnvs = registry?.remoteStockEnvironments ?? defaultRemoteStockEnvironments;
  const fetchFn = createRemoteOnlyStockFetch(registry);
  const deps: RemoteStockTransportDeps = {
    ...(registry
      ? {
          openRemoteStock: registry.openRemoteStock,
          isRemoteStockCurrent: registry.isRemoteStockCurrent,
          rememberStockAsset: registry.rememberStockAsset,
          remoteStockEnvironments: registry.remoteStockEnvironments,
        }
      : {}),
    fetchAsset: (assetUrl, init) => fetchFn(assetUrl, init),
    requireBearerForAuthPaths: true,
  };
  return (urlText: string, options?: RemoteSocketConstructorOptions): RemoteSocketLike => {
    let url: URL;
    try {
      url = new URL(urlText);
    } catch {
      throw unavailable();
    }
    const remote = listEnvs().find((entry) => entry.socketUrl === url.origin + url.pathname);
    if (!remote) {
      throw unavailable();
    }
    return remoteStockSocket(remote, url, options, deps);
  };
}
