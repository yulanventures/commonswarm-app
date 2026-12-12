import {
  StockEngineBridge, type StockAccountContext, type StockCaller, type StockEngineLease, type StockSocketEvent,
} from "./stock-engine-bridge.js";
import {
  STOCK_ID, STOCK_RESOURCE_CHUNK_BYTES, STOCK_RESOURCE_PREFIX, STOCK_UPLOAD_PREFIX,
  remoteStockEnvironmentId, stockRecord, type StockBinding, type StockTunnelMethod,
} from "./stock-scope.js";

const ORIGIN = "app://commonswarm";
const MAX_OUTPUT_BYTES = 384 * 1024;
export const REMOTE_STOCK_MAX_QUEUED_EVENTS = 128;
export const REMOTE_STOCK_MAX_QUEUED_EVENT_BYTES = 4 * 1024 * 1024;

interface RemoteStockOptions {
  readonly scope: StockBinding;
  readonly getLease: () => StockEngineLease | null;
  readonly current: () => boolean;
  readonly resolve: (signal: AbortSignal) => Promise<StockBinding | null>;
  /** Read-only schedule authority. A remote session never receives `authorizeSettings` or local `writeSchedule`. */
  readonly authorizeScheduleRead?: (signal: AbortSignal) => Promise<{ readonly allowedProviders: readonly string[] }>;
  /** Narrow remote schedule pause/delete writer. Never admits upsert, enable, or runNow. */
  readonly writeRemoteSchedule?: (
    method: "scheduledTasks.setEnabled" | "scheduledTasks.delete",
    input: Record<string, unknown>,
    signal: AbortSignal,
  ) => Promise<Record<string, unknown>>;
  /** Read-only host CLI version and eligibility metadata for owner-signed fleet `host.update`. */
  readonly fleetHostUpdate?: () => { readonly cliVersion: string; readonly eligible: boolean } | null;
  readonly watch: (revoked: () => void) => () => void;
  readonly send: (event: StockSocketEvent) => Promise<void>;
  readonly revoke: () => void;
  readonly dispatchCommand: (command: Record<string, unknown>, signal: AbortSignal) => Promise<{ sequence: number }>;
}

export class RemoteStockSession {
  private readonly bridge: StockEngineBridge;
  private readonly caller: StockCaller;
  private readonly stop = new AbortController();
  private readonly downloads = new Map<string, {
    readonly path: string; readonly abort: AbortController; readonly reader: ReadableStreamDefaultReader<Uint8Array>;
    readonly signal: AbortSignal;
    rest?: Uint8Array; offset: number; reading: boolean;
  }>();
  private readonly uploads = new Map<string, {
    readonly path: string; readonly controller: ReadableStreamDefaultController<Uint8Array>;
    readonly abort: AbortController; readonly response: Promise<Response>;
    offset: number;
  }>();
  private reference: string | undefined;
  private registering = false;
  private tail = Promise.resolve();
  private queued = 0;
  private queuedBytes = 0;
  private readonly unwatch: () => void;

  constructor(private readonly options: RemoteStockOptions) {
    const { scope } = options;
    const window = { mainFrame: { url: ORIGIN }, send() {} };
    this.caller = { sender: window, senderFrame: window.mainFrame };
    const context: StockAccountContext = {
      userId: scope.ownerId, loginId: scope.keyId ?? scope.ownerId, workspaceId: scope.workspaceId,
      viewGeneration: scope.epoch, isCurrent: () => !this.stop.signal.aborted && options.current(),
    };
    this.bridge = new StockEngineBridge({
      getWindow: () => window, getContext: () => context, origins: new Set([ORIGIN]),
      assertSender: (caller, frame) => {
        if (caller !== this.caller || frame !== window.mainFrame) throw new Error("Stock caller changed.");
      },
      resolveBinding: (_context, _thread, signal) => options.resolve(signal),
      ...(options.authorizeScheduleRead
        ? { authorizeScheduleRead: (_context, _scope, signal) => options.authorizeScheduleRead!(signal) }
        : {}),
      ...(options.writeRemoteSchedule &&
          scope.canWrite === true &&
          (scope.role === "owner" || scope.role === "admin") &&
          scope.keyId
        ? {
            writeRemoteSchedule: (_context, _scope, method, input, signal) =>
              options.writeRemoteSchedule!(method, input, signal),
          }
        : {}),
      ...(options.fleetHostUpdate &&
          scope.canWrite === true &&
          scope.role === "owner" &&
          !scope.localOwner &&
          scope.keyId
        ? { fleetHostUpdate: options.fleetHostUpdate }
        : {}),
      getLease: options.getLease,
      label: "Remote",
      environmentId: (scope) => remoteStockEnvironmentId(scope.bindingId, scope.epoch, scope.deviceGeneration),
      dispatchCommand: (_scope, command, signal) => options.dispatchCommand(command, signal),
      send: (_window, event) => this.emit(event),
    });
    this.unwatch = options.watch(options.revoke);
  }

  close(): void {
    if (this.stop.signal.aborted) return;
    this.stop.abort();
    for (const upload of this.uploads.values()) upload.abort.abort();
    this.uploads.clear();
    for (const download of this.downloads.values()) download.abort.abort();
    this.downloads.clear();
    this.unwatch();
    this.bridge.clear();
  }

  private emit(event: StockSocketEvent): void {
    if (this.stop.signal.aborted || event.kind === "stream") return;
    const frameBytes = event.frame ? Buffer.byteLength(event.frame) : 0;
    if (
      event.kind === "reset" ||
      frameBytes > MAX_OUTPUT_BYTES ||
      this.queued >= REMOTE_STOCK_MAX_QUEUED_EVENTS ||
      this.queuedBytes + frameBytes > REMOTE_STOCK_MAX_QUEUED_EVENT_BYTES
    ) {
      this.options.revoke();
      return;
    }
    ++this.queued;
    this.queuedBytes += frameBytes;
    this.tail = this.tail.then(async () => {
      if (!this.stop.signal.aborted) await this.options.send(event);
    }).catch(this.options.revoke).finally(() => {
      --this.queued;
      this.queuedBytes -= frameBytes;
    });
  }

  async invoke(method: StockTunnelMethod, payload: unknown) {
    const input = stockRecord(payload);
    const denied = { ok: false as const };
    if (!input || this.stop.signal.aborted || !this.options.current() ||
        Object.hasOwn(input, "headers")) return denied;
    if (method === "register") {
      if (this.registering || this.reference || Object.keys(input).length) return denied;
      this.registering = true;
      try {
        const result = await this.bridge.invoke("register", this.caller, {
          seatId: this.options.scope.seatId, threadId: this.options.scope.threadId,
        });
        if (!result.ok || this.stop.signal.aborted || !this.options.current()) return denied;
        this.reference = result.data && typeof result.data === "object" && "reference" in result.data
          ? String(result.data.reference) : undefined;
        return this.reference ? result : denied;
      } finally {
        this.registering = false;
      }
    }
    if (!this.reference || input.reference !== this.reference) return denied;
    if (method === "uploadResource") return this.upload(input);
    if (method === "readResource") return this.resource(input);
    if (method === "cancel" && typeof input.id === "string") {
      this.uploads.get(input.id)?.abort.abort();
      this.uploads.delete(input.id);
      this.downloads.get(input.id)?.abort.abort();
      this.downloads.delete(input.id);
    }
    const result = await this.bridge.invoke(method, this.caller, input);
    if (this.stop.signal.aborted || !this.options.current() ||
        Buffer.byteLength(JSON.stringify(result)) > MAX_OUTPUT_BYTES) return denied;
    return result;
  }

  private async upload(input: Record<string, unknown>) {
    const rejected = { ok: false as const };
    const { id, path, phase } = input;
    if (typeof id !== "string" || !STOCK_ID.test(id) || typeof path !== "string" || !path.startsWith(STOCK_UPLOAD_PREFIX) ||
        !/^[a-f0-9-]{36}$/.test(path.slice(STOCK_UPLOAD_PREFIX.length))) return rejected;
    try {
      if (phase === "open") {
        if (this.uploads.size >= 4 || this.uploads.has(id) || typeof input.mimeType !== "string" ||
            !this.bridge.allowsResourceRequest(ORIGIN + path, this.caller.sender, this.caller.senderFrame)) return rejected;
        let controller!: ReadableStreamDefaultController<Uint8Array>;
        const body = new ReadableStream<Uint8Array>({ start: value => { controller = value; } });
        const abort = new AbortController();
        const signal = AbortSignal.any([this.stop.signal, abort.signal, AbortSignal.timeout(30_000)]);
        const init = { method: "POST", headers: { "content-type": input.mimeType }, body, signal, duplex: "half" as const };
        const response = this.bridge.uploadResource(new Request(ORIGIN + path, init));
        const upload = { path, controller, abort, response, offset: 0 };
        this.uploads.set(id, upload);
        void response.then(result => {
          if (!result.ok && this.uploads.get(id) === upload) this.uploads.delete(id);
        }).catch(() => { if (this.uploads.get(id) === upload) this.uploads.delete(id); });
        return { ok: true as const };
      }
      const upload = this.uploads.get(id);
      if (!upload || upload.path !== path || input.offset !== upload.offset) return rejected;
      if (phase === "finish") {
        this.uploads.delete(id);
        upload.controller.close();
        const result = await upload.response;
        return this.options.current() && result.ok ? { ok: true as const } : rejected;
      }
      if (phase !== "write" || typeof input.body !== "string" || input.body.length > STOCK_RESOURCE_CHUNK_BYTES * 4 / 3 ||
          (upload.controller.desiredSize ?? 0) <= 0) return rejected;
      const bytes = Buffer.from(input.body, "base64");
      if (!bytes.length || bytes.toString("base64") !== input.body) return rejected;
      upload.controller.enqueue(bytes);
      upload.offset += bytes.length;
      return { ok: true as const };
    } catch {
      this.uploads.get(id)?.abort.abort();
      this.uploads.delete(id);
      return rejected;
    }
  }

  private async resource(input: Record<string, unknown>) {
    const rejected = { ok: false as const };
    const { id, path, phase } = input;
    if (typeof id !== "string" || !STOCK_ID.test(id) || typeof path !== "string" || !path.startsWith(STOCK_RESOURCE_PREFIX) ||
        !/^[a-f0-9-]{36}$/.test(path.slice(STOCK_RESOURCE_PREFIX.length))) return rejected;
    try {
      if (phase === "open") {
        if (this.downloads.size >= 4 || this.downloads.has(id) ||
            (input.method !== "GET" && input.method !== "HEAD") || input.range !== undefined) return rejected;
        const abort = new AbortController();
        const signal = AbortSignal.any([this.stop.signal, abort.signal, AbortSignal.timeout(20_000)]);
        const response = await this.bridge.readResource(new Request(ORIGIN + path, { method: input.method, signal }));
        signal.throwIfAborted();
        if (!this.options.current()) {
          abort.abort();
          return rejected;
        }
        const data = { status: response.status, headers: [...response.headers], streaming: Boolean(response.body) };
        if (response.body) {
          if (this.downloads.size >= 4 || this.downloads.has(id)) {
            await response.body.cancel();
            return rejected;
          }
          const download = { path, abort, signal, reader: response.body.getReader(), offset: 0, reading: false };
          this.downloads.set(id, download);
          signal.addEventListener("abort", () => {
            if (this.downloads.get(id) === download) this.downloads.delete(id);
            void download.reader.cancel().catch(() => {});
          }, { once: true });
        }
        return { ok: true as const, data };
      }
      const download = this.downloads.get(id);
      if (phase !== "next" || !download || download.path !== path || download.reading ||
          input.offset !== download.offset) return rejected;
      download.reading = true;
      if (!await this.options.resolve(download.signal)) return rejected;
      const next = download.rest?.length ? { done: false, value: download.rest } : await download.reader.read();
      if (this.downloads.get(id) !== download || !this.options.current()) return rejected;
      if (next.done) {
        this.downloads.delete(id);
        return { ok: true as const, data: { done: true } };
      }
      const part = next.value.subarray(0, STOCK_RESOURCE_CHUNK_BYTES);
      download.rest = next.value.subarray(part.length);
      download.offset += part.length;
      download.reading = false;
      return { ok: true as const, data: { done: false, body: Buffer.from(part).toString("base64") } };
    } catch {
      this.downloads.get(id)?.abort.abort();
      this.downloads.delete(id);
      return rejected;
    }
  }
}
