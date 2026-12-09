import type * as Socket from "effect/socket/Socket";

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

export function stockSocket(urlText: string, options?: Socket.WebSocketConstructorOptions): Socket.WebSocketLike {
  const url = new URL(urlText);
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
