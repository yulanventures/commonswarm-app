// Loaded first by the Desktop web entry. No imports from the upstream module graph.
export const previewRegistrations = new Map<string, string>();

type StreamEvent = {
  id: string; stream: string; type: "open" | "close" | "message";
  binary?: Uint8Array; frame?: string; code?: number;
};
interface Port {
  stockStream(command: object): Promise<{ ok: boolean }>;
  onStockStream(listener: (event: StreamEvent) => void): () => void;
}
const popupActions = new Map<string, () => void>();
export function openPreviewPopup(handle: string) {
  popupActions.get(handle)?.();
}

class PreviewSocket extends EventTarget {
  readonly stream = crypto.randomUUID();
  readonly CONNECTING = 0;
  readonly OPEN = 1;
  readonly CLOSING = 2;
  readonly CLOSED = 3;
  readonly protocol = "";
  readonly extensions = "";
  readyState = 0;
  binaryType: BinaryType = "blob";
  bufferedAmount = 0;
  onopen: ((event: Event) => void) | null = null;
  onclose: ((event: CloseEvent) => void) | null = null;
  onmessage: ((event: MessageEvent) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  private readonly unsubscribe: () => void;
  private readonly popups = new Set<string>();

  constructor(readonly url: string, private port: Port, private reference: string, private key: string) {
    super();
    this.unsubscribe = port.onStockStream((event) => {
      if (event.id !== reference || event.stream !== this.stream) return;
      if (event.type === "close") return this.finish(event.code ?? 1011);
      if (event.type === "open" && this.readyState === 0) {
        this.readyState = 1;
        const opened = new Event("open");
        this.dispatchEvent(opened);
        this.onopen?.(opened);
      }
      if (event.type !== "message" || this.readyState !== 1) return;
      if (event.frame) {
        const row = JSON.parse(event.frame);
        if (row.type === "popup") {
          const handle = row.tabId;
          this.popups.add(handle);
          popupActions.set(handle, () => {
            popupActions.delete(handle);
            void this.invoke({ action: "popup", handle });
          });
        }
      }
      const buffer = event.binary && new Uint8Array(event.binary).buffer;
      const data = buffer ? (this.binaryType === "arraybuffer" ? buffer : new Blob([buffer])) : event.frame;
      // A message with neither a frame nor bytes has nothing to deliver.
      if (data === undefined) return;
      const message = new MessageEvent("message", { data });
      this.dispatchEvent(message);
      this.onmessage?.(message);
    });
    void this.invoke({ action: "open", url }).then((ok) => { if (!ok) this.finish(1008); });
  }

  private async invoke(input: object) {
    try {
      return (await this.port.stockStream({
        kind: "preview", reference: this.reference, key: this.key, stream: this.stream, ...input,
      })).ok;
    } catch {
      return false;
    }
  }

  send(frame: unknown) {
    if (this.readyState === 0) throw new DOMException("Connecting", "InvalidStateError");
    if (this.readyState !== 1 || typeof frame !== "string") return;
    const bytes = new TextEncoder().encode(frame).byteLength;
    if (this.bufferedAmount + bytes > 4 * 1024 * 1024) return this.close();
    this.bufferedAmount += bytes;
    void this.invoke({ action: "send", frame }).finally(() => { this.bufferedAmount -= bytes; });
  }

  close() {
    if (this.readyState >= 2) return;
    this.readyState = 2;
    void this.invoke({ action: "close" }).finally(() => this.finish(1000));
  }

  private finish(code: number) {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.unsubscribe();
    for (const handle of this.popups) popupActions.delete(handle);
    const closed = new CloseEvent("close", { code });
    this.dispatchEvent(closed);
    this.onclose?.(closed);
  }
}

export function installStockStream(target: Window & typeof globalThis, port: Port) {
  const Native = target.WebSocket;
  if (Object.getOwnPropertyDescriptor(target, "WebSocket")?.writable === false) return;
  const wrapped = new Proxy(Native, {
    construct(ctor, args, newTarget) {
      let url: URL | undefined;
      const raw = args[0];
      if (typeof raw === "string" || raw instanceof URL) {
        try { url = new URL(raw); } catch { /* Let the native constructor report invalid URLs. */ }
      }
      if (url && url.protocol === "app:" && url.host === "commonswarm" && !url.username && !url.password &&
          !url.hash && String(raw) === url.href) {
        const key = /^\/api\/device-hub\/scoped\/([a-f0-9-]{36})\/ws$/.exec(url.pathname)?.[1];
        const reference = key && previewRegistrations.get(key);
        if (key && reference) return new PreviewSocket(url.href, port, reference, key);
      }
      return Reflect.construct(ctor, args, newTarget);
    },
    get(ctor, property, receiver) {
      if (property === Symbol.hasInstance) return (value: unknown) => value instanceof PreviewSocket || value instanceof Native;
      return Reflect.get(ctor, property, receiver);
    },
  });
  Object.defineProperty(target, "WebSocket", { value: wrapped, writable: false, configurable: false });
}

if (typeof window !== "undefined" && window === window.top && window.location?.protocol === "app:") {
  const port = (window as Window & { commonswarmStock?: Port }).commonswarmStock;
  if (port?.stockStream) installStockStream(window, port);
}
