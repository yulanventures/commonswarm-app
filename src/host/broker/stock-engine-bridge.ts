import { realpathSync } from "node:fs";
import { isAbsolute, relative } from "node:path";
import { stockCommand, stockProjectProviderOverrides, stockProviderOverride, stockScheduleTarget, stockScheduleWrite } from "./stock-commands.js";
import { detectImageMimeFromMagicBytes } from "../bridge/framing.js";
import { connectStockEngine, requestStockEngine } from "./stock-engine-transport.js";
import {
  invalidateStockEngineLease, isStockEngineEnvironmentId, stockEngineLeaseSignal, type StockEngineLease,
} from "./stock-engine-lease.js";
import { createHash, randomUUID } from "node:crypto";
import {
  cleanStockValue, sameStockBinding, scopedCommandOutputFrame, scopedGitActionEvent, scopedHistoryItems,
  scopedProjection, scopedPromptSuggestion, scopedRpcInput, scopedShell, scopedStreamItem,
  scopedTerminalAttachEvent, scopedTerminalMetadataEvent, scopedTerminalSnapshot, scopedThread,
  scopedTurnItem, scopedVcsListRefs, scopedVcsStatusStreamEvent, scopedVcsStatusValue, scopedWorktreeSetupEvent,
  stockDisposition, stockHttpRequest, stockRecord, stockThreadPath, validRendererHeaders,
  STOCK_ID, STOCK_MAX_FRAME, STOCK_RESOURCE_PREFIX, STOCK_THREAD_ID, STOCK_UPLOAD_PREFIX, type StockBinding, type StockRecord,
} from "./stock-scope.js";
export interface StockAccountContext {
  readonly userId: string;
  readonly loginId: string;
  readonly workspaceId: string | null;
  readonly viewGeneration: number;
  isCurrent(expectedWorkspaceId?: string): boolean;
}

export interface StockFrame {
  readonly url: string;
}

export interface StockCaller {
  readonly sender?: unknown;
  readonly senderFrame: StockFrame | null | undefined;
}

export interface StockKeybinding {
  readonly key: string;
  readonly command: string;
  readonly when?: string;
}

const MAX_ACTIVE = 128;
const MAX_QUEUED_FRAMES = 512;
const MAX_PENDING_ACKS = 16;
const MAX_RESOURCES = 64;
const MAX_UPLOAD_BYTES = 16 * 1024 * 1024;
const UPLOAD_TYPE = /^(?:image\/(?:png|jpeg|gif|webp)|text\/(?:plain|csv|markdown)|application\/(?:pdf|json|octet-stream|zip))$/;
const DEADLINE = 10_000;
const RESOURCE_TTL = 60_000;
const CHECK_INTERVAL = 500;
const ATTACHMENT_ID = /^([a-z0-9_]+(?:-[a-z0-9_]+)*)-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?:-[a-z0-9]{1,10})?$/;
const RESOURCE_PATH = /^\/api\/assets\/[A-Za-z0-9_.-]{1,4096}\/[A-Za-z0-9_.%-]{1,768}$/;
const INLINE_MEDIA = /^(?:image\/(?:png|jpeg|gif|webp|avif)|audio\/(?:mpeg|ogg|wav|mp4)|video\/(?:mp4|webm)|application\/pdf)$/;

export type { StockEngineLease } from "./stock-engine-lease.js";

export interface StockWindow {
  readonly mainFrame: StockFrame;
  send(channel: string, data: unknown): void;
}

export interface StockSocket {
  addEventListener(type: "open" | "message" | "close" | "error", listener: (event: { data?: unknown }) => void): void;
  send(frame: string): void;
  close(): void;
}
export type StockSocketEvent = { id: string; kind: "open" | "close" | "message" | "reset"; frame?: string; reconnect?: boolean };
export interface StockBridgeOptions {
  readonly getWindow: () => StockWindow | null;
  readonly origins: ReadonlySet<string>;
  readonly assertSender: (event: StockCaller, frame: StockFrame) => void;
  readonly label?: string;
  readonly environmentId?: (scope: StockBinding) => string;
  readonly keybindings?: {
    edit(current: readonly StockKeybinding[], method: string, raw: unknown): readonly StockKeybinding[] | null;
    result(current: readonly StockKeybinding[]): StockRecord;
  };
  readonly getContext: () => StockAccountContext | null;
  readonly resolveBinding: (context: StockAccountContext, thread: string, signal: AbortSignal) => Promise<StockBinding | null>;
  readonly getLease: () => StockEngineLease | null;
  readonly send: (target: StockWindow, event: StockSocketEvent) => void;
  readonly dispatchCommand?: (scope: StockBinding, command: StockRecord, signal: AbortSignal) => Promise<{ sequence: number }>;
  readonly authorizeSettings?: (
    context: StockAccountContext, scope: StockBinding, write: boolean, signal: AbortSignal,
  ) => Promise<{ workspaceRoot?: string; allowedProviders: readonly string[]; projectSettingsAllowed?: boolean }>;
  readonly writeSchedule?: (
    context: StockAccountContext, scope: StockBinding, method: string, input: StockRecord, signal: AbortSignal,
  ) => Promise<StockRecord>;
  readonly writeProviderOverride?: (
    context: StockAccountContext, scope: StockBinding, provider: string, enabled: boolean | null, signal: AbortSignal,
  ) => Promise<void>;
  readonly acquireLease?: () => Promise<StockEngineLease | null>;
  readonly watchBinding?: (scope: StockBinding, signal: AbortSignal, revoked: () => void) => Promise<void>;
  readonly now?: () => number;
}

interface Registration {
  readonly id: string;
  readonly window: StockWindow;
  readonly frame: StockFrame;
  readonly origin: string;
  readonly context: StockAccountContext;
  readonly scope: StockBinding;
  readonly lease: StockEngineLease;
  readonly environmentId: string;
  readonly generation: number;
  readonly stop: AbortController;
  readonly attachments: Set<string>;
  readonly cursors: Map<string, string>;
  readonly secretValues: Set<string>;
  admitted: boolean;
  providerOverrides?: Record<string, { enabled: boolean }> | undefined;
  settingsFingerprint?: string;
  keybindings: readonly StockKeybinding[];
  readonly pending: Map<string, AbortController>;
  readonly sockets: Map<string, ActiveSocket>;
}

function verifyEngineEnvironment(r: Registration, environment: StockRecord | null): void {
  const expected = r.scope.engineId === "local" ? r.lease.engineEnvironmentId : r.scope.engineId;
  if (typeof expected !== "string" || !expected || environment?.environmentId !== expected) {
    invalidateStockEngineLease(r.lease);
    return reject();
  }
}

function attachmentThreadSegment(threadId: string): string {
  if (!threadId.includes(":")) return threadId;
  // The engine normalizes and truncates the namespace of persisted chat attachments.
  return threadId.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/-+/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "").slice(0, 80).replace(/[-_]+$/g, "");
}

interface Upload {
  readonly registration: Registration;
  readonly path: string;
  readonly expiresAt: number;
  readonly attachmentId: string;
  readonly sizeBytes: number;
  readonly mimeType: string;
  uploading: boolean;
  uploaded: boolean;
}

type RpcWireId = string | number;

interface RpcRequest {
  readonly wireId: RpcWireId;
  readonly method: string;
  readonly payload?: StockRecord;
  pendingAcks: number;
  sequence: number;
}

function parseRpcWireId(raw: unknown): {
  readonly key: string;
  readonly numeric: bigint;
  readonly wire: RpcWireId;
} | null {
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0 || Object.is(raw, -0)) return null;
    return { key: `n:${raw}`, numeric: BigInt(raw), wire: raw };
  }
  if (typeof raw === "string" && /^\d{1,20}$/.test(raw)) {
    return { key: `s:${raw}`, numeric: BigInt(raw), wire: raw };
  }
  return null;
}

interface ActiveSocket {
  readonly network: StockSocket;
  readonly requests: Map<string, RpcRequest>;
  tail: Promise<void>;
  queued: number;
  open: boolean;
  lastId: bigint;
}

interface Resource {
  readonly registration: Registration;
  readonly path: string;
  readonly expiresAt: number;
}

function reject(): never {
  throw new Error("The scoped engine request is unavailable.");
}

function origin(raw: string): string {
  try {
    const url = new URL(raw);
    return url.protocol === "app:" ? `app://${url.host}` : url.origin;
  } catch {
    return "";
  }
}

function safeId(raw: unknown): string {
  if (typeof raw !== "string" || !STOCK_ID.test(raw)) return reject();
  return raw;
}

async function parseJson(response: Response): Promise<StockRecord> {
  if (response.status !== 200 || !response.body) return reject();
  const reader = response.body.getReader();
  try {
    const chunks: Uint8Array[] = [];
    let bytes = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > STOCK_MAX_FRAME * 8) return reject();
      chunks.push(value);
    }
    const data = stockRecord(JSON.parse(Buffer.concat(chunks).toString("utf8")));
    return data ?? reject();
  } finally {
    await reader.cancel().catch(() => {});
  }
}

export class StockEngineBridge {
  private registration: Registration | null = null;
  private readonly resources = new Map<string, Resource>();
  private readonly uploads = new Map<string, Upload>();
  private admission = 0;
  private generation = 0;
  private admitting: { readonly stop: AbortController; readonly context: StockAccountContext } | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private readonly now: () => number;

  constructor(private readonly options: StockBridgeOptions) {
    this.now = options.now ?? Date.now;
  }

  async invoke(method: "register" | "release" | "http" | "cancel" | "open" | "send" | "closeFromRenderer",
    event: StockCaller, payload: unknown) {
    try {
      return { ok: true as const, data: await this[method](event, payload) };
    } catch {
      return { ok: false as const, error: {
        code: "stock_unavailable", message: "The scoped engine request is unavailable.",
      } };
    }
  }

  private sender(event: StockCaller): { window: StockWindow; frame: StockFrame } {
    const window = this.options.getWindow();
    if (!window || event.sender !== window) return reject();
    this.options.assertSender(event, window.mainFrame);
    return { window, frame: window.mainFrame };
  }

  async register(event: StockCaller, raw: unknown) {
    const { window, frame } = this.sender(event);
    const context = this.options.getContext();
    const input = stockRecord(raw);
    if (!context?.workspaceId || !input || Object.keys(input).length !== 2) return reject();
    const seat = safeId(input.seatId);
    const thread = input.threadId;
    if (typeof thread !== "string" || !STOCK_THREAD_ID.test(thread)) return reject();
    const frameOrigin = origin(frame.url);
    const previous = this.registration;
    this.admitting?.stop.abort();
    const admission = { stop: new AbortController(), context };
    this.admitting = admission;
    const attempt = ++this.admission;
    const signal = AbortSignal.any([admission.stop.signal, AbortSignal.timeout(DEADLINE)]);
    try {
      const admissionCurrent = () => !signal.aborted && attempt === this.admission &&
        context.isCurrent() && this.options.getWindow() === window && window.mainFrame === frame &&
        origin(frame.url) === frameOrigin && this.options.origins.has(frameOrigin);
      const scope = await this.options.resolveBinding(context, thread, signal);
      if (!scope || scope.seatId !== seat || scope.threadId !== thread || scope.workspaceId !== context.workspaceId ||
          scope.ownerId !== context.userId || !admissionCurrent()) return reject();
      const existingLease = this.options.getLease();
      const lease = existingLease ?? await this.options.acquireLease?.();
      if (!lease || !admissionCurrent() || this.options.getLease() !== lease || lease.expiresAt <= this.now() ||
          (scope.engineId === "local" && !isStockEngineEnvironmentId(lease.engineEnvironmentId))) return reject();
      const leaseSignal = stockEngineLeaseSignal(lease);
      if (leaseSignal.aborted) return reject();
      if (!existingLease) {
        const confirmed = await this.options.resolveBinding(context, thread, signal);
        if (!confirmed || !sameStockBinding(scope, confirmed) || !admissionCurrent() ||
            this.options.getLease() !== lease || lease.expiresAt <= this.now() || leaseSignal.aborted) return reject();
      }
      if (previous?.admitted && this.current(previous) && previous.frame === frame &&
          sameStockBinding(previous.scope, scope)) return this.publicRegistration(previous);
      this.admitting = undefined;
      this.clear();
      const generation = ++this.generation;
      const registration: Registration = {
        id: randomUUID(), window, frame, origin: frameOrigin, context, lease, scope, generation,
        environmentId: this.options.environmentId?.(scope) ?? "scoped-" + createHash("sha256").update(JSON.stringify([
          context.loginId, scope.workspaceId, scope.deviceId, scope.deviceGeneration,
          scope.seatId, scope.bindingId, scope.epoch, scope.engineId, scope.threadId, scope.role, scope.runtimeCeiling,
        ])).digest("hex").slice(0, 36),
        stop: new AbortController(), attachments: new Set(), cursors: new Map(),
        secretValues: new Set([lease.token, lease.readinessSecret]), admitted: false, keybindings: [], pending: new Map(), sockets: new Map(),
      };
      this.registration = registration;
      leaseSignal.addEventListener("abort", () => this.clear(true), { once: true, signal: registration.stop.signal });
      if (this.options.watchBinding) {
        const revoked = () => { if (this.registration === registration) this.clear(); };
        try {
          await this.options.watchBinding(scope, registration.stop.signal, revoked);
          await this.authorize(registration, AbortSignal.any([signal, registration.stop.signal]));
        } catch {
          revoked();
          return reject();
        }
      }
      registration.admitted = true;
      this.monitor(registration);
      return this.publicRegistration(registration);
    } finally {
      if (this.admitting === admission) this.admitting = undefined;
    }
  }

  release(event: StockCaller, raw: unknown): void {
    this.ref(event, raw);
    this.clear();
  }

  private publicRegistration(r: Registration) {
    return { reference: r.id, environmentId: r.environmentId };
  }

  private current(r: Registration): boolean {
    const context = this.options.getContext();
    return this.registration === r && r.generation === this.generation && !r.stop.signal.aborted && r.context.isCurrent() &&
      context?.loginId === r.context.loginId && context.workspaceId === r.context.workspaceId &&
      context.viewGeneration === r.context.viewGeneration && this.options.getLease() === r.lease &&
      !stockEngineLeaseSignal(r.lease).aborted && r.lease.expiresAt > this.now() && this.options.getWindow() === r.window &&
      r.window.mainFrame === r.frame && origin(r.frame.url) === r.origin;
  }

  private async authorize(r: Registration, signal: AbortSignal = r.stop.signal): Promise<void> {
    if (this.current(r) && !signal.aborted) {
      const scope = await this.options.resolveBinding(r.context, r.scope.threadId, signal).catch(() => null);
      if (scope && sameStockBinding(scope, r.scope) && this.current(r) && !signal.aborted) return;
    }
    if (this.registration === r && (!signal.aborted || !this.current(r))) this.clear();
    return reject();
  }

  private async authorizeSettings(r: Registration, write: boolean, signal: AbortSignal) {
    if (!r.scope.keyId || (write && (!r.scope.canWrite || r.scope.role === "viewer"))) return reject();
    const access = await this.options.authorizeSettings?.(r.context, r.scope, write, signal);
    if (!access || !this.current(r) || signal.aborted) return reject();
    const fingerprint = JSON.stringify(access);
    if (r.settingsFingerprint && fingerprint !== r.settingsFingerprint) {
      this.clear();
      return reject();
    }
    r.settingsFingerprint = fingerprint;
    return access;
  }

  connectorAuthorization() {
    const r = this.registration;
    return {
      signal: r?.stop.signal ?? AbortSignal.abort(),
      verify: async (context: StockAccountContext, write: boolean, cwd?: string): Promise<void> => {
        if (!r?.admitted || r.context.loginId !== context.loginId ||
            r.context.workspaceId !== context.workspaceId || r.context.viewGeneration !== context.viewGeneration ||
            (write && r.scope.role !== "owner" && r.scope.role !== "admin")) return reject();
        const signal = AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)]);
        const access = await this.authorizeSettings(r, write, signal);
        if (cwd !== undefined) {
          if (!isAbsolute(cwd) || !access.workspaceRoot) return reject();
          const path = relative(access.workspaceRoot, realpathSync(cwd));
          if (path === ".." || path.startsWith("../") || isAbsolute(path)) return reject();
        }
      },
    };
  }

  private monitor(r: Registration) {
    const tick = async () => {
      this.handleChange();
      if (this.registration !== r) return;
      try {
        const signal = AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)]);
        if (r.settingsFingerprint) await this.authorizeSettings(r, false, signal);
        else await this.authorize(r, signal);
        this.monitor(r);
      } catch {
        if (this.registration === r) this.clear();
      }
    };
    this.timer = setTimeout(() => void tick(), CHECK_INTERVAL);
    this.timer.unref();
  }

  clear(reconnect = false): void {
    ++this.admission;
    this.admitting?.stop.abort();
    this.admitting = undefined;
    const r = this.registration;
    this.registration = null;
    clearTimeout(this.timer);
    this.resources.clear();
    this.uploads.clear();
    if (!r) return;
    r.stop.abort();
    r.attachments.clear();
    r.cursors.clear();
    r.keybindings = [];
    r.providerOverrides = undefined;
    for (const id of r.sockets.keys()) this.close(r, id);
    r.secretValues.clear();
    this.emit(r, { id: r.id, kind: "reset", reconnect });
  }

  handleChange(): void {
    if (this.admitting && !this.admitting.context.isCurrent()) this.clear();
    const r = this.registration;
    if (r && !this.current(r)) {
      const sameView = r.context.isCurrent() && this.options.getWindow() === r.window &&
        r.window.mainFrame === r.frame && origin(r.frame.url) === r.origin;
      this.clear(sameView && this.options.getLease() !== r.lease);
    }
  }

  private ref(event: StockCaller, raw: unknown): { r: Registration; input: StockRecord } {
    const own = this.sender(event);
    const r = this.registration;
    const input = stockRecord(raw);
    if (!r?.admitted || !input || input.reference !== r.id || own.window !== r.window || own.frame !== r.frame) return reject();
    if (!this.current(r)) {
      this.clear();
      return reject();
    }
    return { r, input };
  }

  private begin(r: Registration, id: string, external?: AbortSignal) {
    if (r.pending.size >= MAX_ACTIVE || r.pending.has(id)) return reject();
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, r.stop.signal, external ?? AbortSignal.timeout(DEADLINE)]);
    r.pending.set(id, controller);
    return { signal, end: () => r.pending.delete(id) };
  }

  private clean(r: Registration, value: unknown): unknown {
    return cleanStockValue(value, r.scope, (text) => [...r.secretValues].some((secret) => text.includes(secret)));
  }

  private rememberCookies(r: Registration, headers: Headers) {
    for (const cookie of headers.getSetCookie()) {
      const value = cookie.split(";", 1)[0]?.split("=").slice(1).join("=");
      if (value && value.length >= 8 && r.secretValues.size < 32) r.secretValues.add(value);
    }
  }

  private network(r: Registration, path: string, method: string, signal: AbortSignal, range?: string,
    upload?: { bytes: Uint8Array; mimeType: string }): Promise<Response> {
    if (!this.current(r) || signal.aborted || !Number.isSafeInteger(r.lease.port) ||
        r.lease.port < 1 || r.lease.port > 65535 || !path.startsWith("/") || path.startsWith("//")) return reject();
    return requestStockEngine(r.lease, path, method, signal, () => this.authorize(r, signal), range, upload);
  }

  async http(event: StockCaller, raw: unknown) {
    const { r, input } = this.ref(event, raw);
    const request = stockHttpRequest(input, r.scope);
    if (!request) return reject();
    const task = this.begin(r, safeId(input.id));
    try {
      await this.authorize(r, task.signal);
      const query = new URLSearchParams();
      if (request.route.endsWith("/history")) {
        const cursor = r.cursors.get(request.query.get("cursor") ?? "");
        if (!cursor) return reject();
        query.set("cursor", cursor);
      }
      const response = await this.network(r, request.path + (query.size ? "?" + query : ""), "GET", task.signal);
      this.rememberCookies(r, response.headers);
      const body = await parseJson(response);
      const clean = (value: unknown) => this.clean(r, value);
      let data: unknown;
      if (request.route === "GET /api/auth/session") {
        const scopes = Array.isArray(body.permissions) ? body.permissions : body.scopes;
        if (body.authenticated !== true || !Array.isArray(scopes) || !scopes.includes("orchestration:read")) return reject();
        const allowed = ["orchestration:read"];
        if (r.scope.workspaceRoot && scopes.includes("filesystem:read")) {
          allowed.push("filesystem:read");
        }
        if (r.scope.allowTerminal === true && r.scope.workspaceRoot && scopes.includes("terminal:read")) {
          allowed.push("terminal:read");
        }
        if (r.scope.canWrite && r.scope.role !== "viewer" && scopes.includes("orchestration:operate")) {
          allowed.push("orchestration:operate");
          if (r.scope.workspaceRoot && scopes.includes("source-control:write")) {
            allowed.push("source-control:write");
          }
          if (r.scope.allowTerminal === true && r.scope.workspaceRoot && scopes.includes("terminal:operate")) {
            allowed.push("terminal:operate");
          }
          if (r.scope.keyId && this.options.authorizeSettings && this.options.writeProviderOverride) {
            const access = await this.authorizeSettings(r, true, task.signal).catch(() => null);
            if (access) allowed.push("settings:write");
          }
        }
        data = {
          authenticated: true, auth: {
            policy: "desktop-managed-local", bootstrapMethods: [], sessionMethods: ["bearer-access-token"],
            sessionCookieName: "unused",
          }, scopes: allowed, permissions: allowed,
          sessionMethod: "bearer-access-token",
        };
      } else if (request.route === "GET /.well-known/t3/environment") {
        verifyEngineEnvironment(r, body);
        if (body.orchestrationProtocolVersion !== 2) {
          invalidateStockEngineLease(r.lease);
          return reject();
        }
        const platform = stockRecord(body.platform);
        data = {
          environmentId: r.environmentId, label: this.options.label ?? "Local", serverVersion: clean(body.serverVersion),
          platform: { os: clean(platform?.os), arch: clean(platform?.arch) },
          orchestrationProtocolVersion: 2, capabilities: this.capabilities(r, body.capabilities),
        };
      } else if (request.route === "GET /api/orchestration/shell") {
        data = scopedShell(body, r.scope, clean);
      } else if (request.route.endsWith("/history")) {
        data = {
          snapshotSequence: 0, items: scopedHistoryItems(body.items, r.scope, clean),
          nextCursor: this.cursor(r, body.nextCursor), hasMoreHistory: body.hasMoreHistory === true,
        };
      } else {
        const projection = scopedProjection(body.projection, r.scope, clean);
        if (!projection) return reject();
        data = { snapshotSequence: 0, projection, historyCursor: this.cursor(r, body.historyCursor),
          hasMoreHistory: body.hasMoreHistory === true, latestLocalTurnOrdinal: null };
      }
      await this.authorize(r, task.signal);
      task.signal.throwIfAborted();
      if (!data) return reject();
      this.recordAttachments(r, data);
      return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify(data) };
    } finally {
      task.end();
    }
  }

  cancel(event: StockCaller, raw: unknown) {
    const { r, input } = this.ref(event, raw);
    r.pending.get(safeId(input.id))?.abort();
  }

  private cursor(r: Registration, raw: unknown): string | null {
    if (typeof raw !== "string" || raw.length > 1024) return null;
    if (r.cursors.size >= 64) r.cursors.delete(r.cursors.keys().next().value!);
    const id = randomUUID();
    r.cursors.set(id, raw);
    return id;
  }

  private recordAttachments(r: Registration, data: unknown) {
    // Extract only typed attachment rows from already-filtered owned messages.
    const threadSegment = attachmentThreadSegment(r.scope.threadId);
    const walk = (node: unknown, depth: number) => {
      if (depth > 20 || r.attachments.size >= 256) return;
      if (Array.isArray(node)) {
        for (const child of node) walk(child, depth + 1);
        return;
      }
      const object = stockRecord(node);
      if (!object) return;
      if (object.threadId === r.scope.threadId && Array.isArray(object.attachments)) {
        for (const entry of object.attachments) {
          const attachment = stockRecord(entry);
          if (r.attachments.size >= 256) break;
          if ((attachment?.type === "image" || attachment?.type === "file") &&
              typeof attachment.id === "string" && attachment.id.length <= 128 &&
              (ATTACHMENT_ID.exec(attachment.id)?.[1] === threadSegment ||
                (STOCK_ID.test(attachment.id) && attachment.id.startsWith("upload-")))) r.attachments.add(attachment.id);
        }
      }
      for (const child of Object.values(object)) walk(child, depth + 1);
    };
    walk(data, 0);
  }

  private emit(r: Registration, event: StockSocketEvent) {
    if (this.current(r) || ((event.kind === "close" || event.kind === "reset") && this.options.getWindow() === r.window &&
        r.window.mainFrame === r.frame && origin(r.frame.url) === r.origin)) this.options.send(r.window, event);
  }

  async open(event: StockCaller, raw: unknown) {
    const { r, input } = this.ref(event, raw);
    const id = safeId(input.id);
    if (r.sockets.size >= 4 || r.sockets.has(id) || input.path !== "ws" ||
        !validRendererHeaders(input.headers) || stockDisposition("http", "GET /ws") !== "scoped_stream") return reject();
    const task = this.begin(r, id);
    try {
      await this.authorize(r, task.signal);
      if (r.sockets.size >= 4 || r.sockets.has(id)) return reject();
      const network = await connectStockEngine(r.lease, task.signal, () => this.authorize(r, task.signal));
      if (!this.current(r) || task.signal.aborted) {
        network.close();
        return reject();
      }
      const socket: ActiveSocket = { network, requests: new Map(), tail: Promise.resolve(), queued: 0, open: false, lastId: -1n };
      r.sockets.set(id, socket);
      const opening = setTimeout(() => { if (!socket.open) this.close(r, id); }, DEADLINE);
      opening.unref();
      network.addEventListener("open", () => {
        clearTimeout(opening);
        if (!this.current(r) || r.sockets.get(id) !== socket) return this.close(r, id);
        socket.open = true;
        this.emit(r, { id, kind: "open" });
      });
      network.addEventListener("close", () => { clearTimeout(opening); this.close(r, id); });
      network.addEventListener("error", () => { clearTimeout(opening); this.close(r, id); });
      network.addEventListener("message", (message) => {
        if (r.sockets.get(id) !== socket) return;
        if (typeof message.data !== "string" || Buffer.byteLength(message.data) > STOCK_MAX_FRAME * 8 ||
            ++socket.queued > MAX_QUEUED_FRAMES) return this.close(r, id);
        const text = message.data;
        socket.tail = socket.tail.then(() => this.receive(r, id, socket, text)).catch(() => this.close(r, id))
          .finally(() => { socket.queued--; });
      });
      return { id };
    } finally {
      task.end();
    }
  }

  async send(event: StockCaller, raw: unknown) {
    const { r, input } = this.ref(event, raw);
    const id = safeId(input.id);
    const socket = r.sockets.get(id);
    if (!socket?.open || typeof input.frame !== "string" || Buffer.byteLength(input.frame) > STOCK_MAX_FRAME) return reject();
    const frame = stockRecord(JSON.parse(input.frame));
    if (!frame) return reject();
    const task = this.begin(r, randomUUID());
    try {
      await this.authorize(r, task.signal);
      if (r.sockets.get(id) !== socket) return reject();
      if (frame._tag === "Ping") {
        socket.network.send('{"_tag":"Ping"}');
      } else if (frame._tag === "Request") {
        const parsedId = parseRpcWireId(frame.id);
        if (!parsedId || parsedId.numeric <= socket.lastId ||
            socket.requests.size >= MAX_ACTIVE || typeof frame.tag !== "string" ||
            !validRendererHeaders(frame.headers)) return reject();
        const requestKey = parsedId.key;
        const requestId = parsedId.wire;
        socket.lastId = parsedId.numeric;
        if (frame.tag === "orchestration.dispatchCommand") {
          const write = this.options.dispatchCommand;
          const input = stockRecord(frame.payload);
          const ceiling = r.scope.runtimeCeiling;
          const allowedProviders = r.scope.allowedProviders ?? (r.scope.provider ? [r.scope.provider] : undefined);
          const command = write && ceiling && r.scope.canWrite && r.scope.role !== "viewer" &&
            typeof input?.type === "string" && stockDisposition("event", `orchestrationV2.ts:${input.type}`) === "scoped_write"
            ? stockCommand(input, r.scope.threadId, ceiling, (attachment) => r.attachments.has(attachment), {
                ...(allowedProviders ? { allowedProviders } : {}),
                allowAcceptAlways: r.scope.allowAcceptAlways === true,
              })
            : null;
          try {
            if (!write || !command) return this.failedRpc(r, id, requestId);
            const result = await write(r.scope, command, task.signal);
            await this.authorize(r, task.signal);
            if (r.sockets.get(id) === socket) {
              this.finishRpc(r, id, requestId, { sequence: result.sequence === 0 ? 0 : 1 });
            }
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId);
          }
          return;
        }
        if ((frame.tag === "server.upsertKeybinding" || frame.tag === "server.removeKeybinding") &&
            stockDisposition("rpc", frame.tag) === "scoped_write") {
          try {
            await this.authorizeSettings(r, true, task.signal);
            if (r.sockets.get(id) !== socket) return;
            const keybindings = this.options.keybindings?.edit(r.keybindings, frame.tag, frame.payload);
            if (!keybindings) return this.failedRpc(r, id, requestId);
            const { keybindings: resolved, issues } = this.keybindingsResult(keybindings);
            const value = this.clean(r, { keybindings: resolved, issues, overridesOnly: true });
            if (!value || JSON.stringify(resolved) !== JSON.stringify(stockRecord(value)?.keybindings)) {
              return this.failedRpc(r, id, requestId);
            }
            r.keybindings = keybindings;
            this.finishRpc(r, id, requestId, value);
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId);
          }
          return;
        }
        if (frame.tag === "server.updateSettings" && stockDisposition("rpc", frame.tag) === "scoped_write") {
          try {
            const write = this.options.writeProviderOverride;
            const edit = r.providerOverrides && stockProviderOverride(frame.payload, r.scope.projectId, r.providerOverrides);
            if (!write || !edit) return this.failedRpc(r, id, requestId);
            const access = await this.authorizeSettings(r, true, task.signal);
            if (access.projectSettingsAllowed === false || !access.allowedProviders.includes(edit.provider) || r.sockets.get(id) !== socket) return this.failedRpc(r, id, requestId);
            await write(r.context, r.scope, edit.provider, edit.enabled, task.signal);
            const live = await this.authorizeSettings(r, true, task.signal);
            if (r.sockets.get(id) !== socket) return;
            if (live.projectSettingsAllowed === false || !live.allowedProviders.includes(edit.provider)) return this.failedRpc(r, id, requestId);
            const next = { ...r.providerOverrides };
            if (edit.enabled === null) delete next[edit.provider];
            else next[edit.provider] = { enabled: edit.enabled };
            r.providerOverrides = next;
            this.finishRpc(r, id, requestId, this.settings(r, live.allowedProviders));
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId);
          }
          return;
        }
        if (frame.tag.startsWith("scheduledTasks.") && stockDisposition("rpc", frame.tag) === "scoped_write") {
          try {
            const input = stockScheduleWrite(frame.tag, frame.payload);
            const write = this.options.writeSchedule;
            if (!input || !write) return this.failedRpc(r, id, requestId);
            await this.authorizeSettings(r, true, task.signal);
            if (r.sockets.get(id) !== socket) return;
            const result = await write(r.context, r.scope, frame.tag, input, task.signal);
            const live = await this.authorizeSettings(r, true, task.signal);
            if (r.sockets.get(id) !== socket) return;
            const value = frame.tag === "scheduledTasks.delete"
              ? result.id === input.id && this.clean(r, { id: result.id })
              : this.schedules(r, { tasks: [result.task] }, live.allowedProviders)?.tasks;
            if (!value || (Array.isArray(value) && !value[0])) return this.failedRpc(r, id, requestId);
            this.finishRpc(r, id, requestId, Array.isArray(value) ? { task: value[0] } : value);
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId);
          }
          return;
        }
        if (frame.tag === "scheduledTasks.subscribe") {
          try {
            await this.authorizeSettings(r, false, task.signal);
            if (r.sockets.get(id) !== socket) return;
          } catch {
            return this.failedRpc(r, id, requestId);
          }
        }
        const payload = frame.tag === "attachments.createUploadUrl" || frame.tag === "attachments.delete"
          ? this.attachmentInput(r, frame.tag, frame.payload)
          : scopedRpcInput(
            frame.tag,
            frame.payload,
            r.scope,
            (attachment) => r.attachments.has(attachment),
            (path) => {
              try {
                return realpathSync(path);
              } catch {
                return null;
              }
            },
          );
        if (!payload) {
          this.failedRpc(r, id, requestId);
          return;
        }
        if (frame.tag === "orchestration.searchThread") {
          const value = await this.search(r, payload, task.signal);
          if (r.sockets.get(id) === socket) this.finishRpc(r, id, requestId, value);
          return;
        }
        socket.requests.set(requestKey, { wireId: requestId, method: frame.tag, payload, pendingAcks: 0, sequence: 0 });
        socket.network.send(JSON.stringify({ _tag: "Request", id: requestId, tag: frame.tag, payload, headers: [] }));
      } else if (frame._tag === "Ack" || frame._tag === "Interrupt") {
        const parsedId = parseRpcWireId(frame.requestId);
        if (!parsedId) return reject();
        const pending = socket.requests.get(parsedId.key);
        if (!pending) return;
        if (frame._tag === "Interrupt") socket.requests.delete(parsedId.key);
        else if (pending.pendingAcks <= 0) return;
        else pending.pendingAcks--;
        socket.network.send(JSON.stringify({ _tag: frame._tag, requestId: pending.wireId }));
      } else {
        return reject();
      }
    } finally {
      task.end();
    }
  }

  private async search(r: Registration, input: StockRecord, signal: AbortSignal) {
    const response = await this.network(r, stockThreadPath(r.scope.threadId) + "/bounded", "GET", signal);
    this.rememberCookies(r, response.headers);
    const body = await parseJson(response);
    const projection = scopedProjection(body.projection, r.scope, (value) => this.clean(r, value));
    if (!projection || !Array.isArray(projection.visibleTurnItems) || typeof input.query !== "string") return reject();
    const query = input.query.toLowerCase();
    const matches: Array<{ entryId: string; runId: string | null; occurrence: number }> = [];
    for (const row of projection.visibleTurnItems) {
      const entry = stockRecord(row);
      const item = stockRecord(entry?.item);
      if (typeof item?.text !== "string" || typeof entry?.sourceItemId !== "string") continue;
      const text = item.text.toLowerCase();
      let occurrence = 0;
      let offset = text.indexOf(query);
      while (offset >= 0 && matches.length < 10_000) {
        matches.push({ entryId: entry.sourceItemId, runId: typeof item.runId === "string" ? item.runId : null, occurrence: occurrence++ });
        offset = text.indexOf(query, offset + query.length);
      }
    }
    const activeIndex = Math.min(typeof input.index === "number" ? input.index : 0, Math.max(0, matches.length - 1));
    await this.authorize(r, signal);
    return { complete: body.hasMoreHistory !== true && matches.length < 10_000, snapshotSequence: 0,
      totalMatches: matches.length, activeIndex, match: matches[activeIndex] ?? null };
  }

  private finishRpc(r: Registration, id: string, requestId: RpcWireId, value: unknown) {
    this.emit(r, {
      id,
      kind: "message",
      frame: JSON.stringify({ _tag: "Exit", requestId, exit: { _tag: "Success", value: value === undefined ? null : value } }),
    });
  }

  private failedRpc(r: Registration, id: string, requestId: RpcWireId) {
    this.emit(r, { id, kind: "message", frame: JSON.stringify({
      _tag: "Exit", requestId, exit: { _tag: "Failure", cause: [{
        _tag: "Die", defect: "Scoped operation unavailable.",
      }] },
    }) });
  }

  private keybindingsResult(current: readonly StockKeybinding[]): StockRecord {
    return this.options.keybindings?.result(current) ?? { keybindings: [], keybindingsOverridesOnly: true, issues: [] };
  }

  private capabilities(r: Registration, raw: unknown): StockRecord {
    const capabilities = stockRecord(raw);
    const maxUploadBytes = stockRecord(capabilities?.fileAttachments)?.maxUploadBytes;
    return {
      ...(capabilities?.threadStop === true ? { threadStop: true } : {}),
      ...(capabilities?.modelCatalogRefresh === true ? { modelCatalogRefresh: true } : {}),
      ...(r.scope.canWrite ? { attachmentUploads: true } : {}),
      ...(r.scope.canWrite && typeof maxUploadBytes === "number" && Number.isSafeInteger(maxUploadBytes) && maxUploadBytes > 0
        ? { fileAttachments: { maxUploadBytes: Math.min(maxUploadBytes, MAX_UPLOAD_BYTES) } } : {}),
    };
  }

  private settings(r: Registration, providerIds: readonly string[] = []): StockRecord {
    const providers = Object.fromEntries(Object.entries(r.providerOverrides ?? {}).filter(([id]) => providerIds.includes(id)));
    return {
      defaultRuntimeMode: r.scope.runtimeCeiling ?? "approval-required",
      enableAgentBrowserAccess: false, enablePreviewTunnel: false, enableProviderUpdateChecks: false,
      projectSettingsOverrides: Object.keys(providers).length ? { [r.scope.projectId]: { providerInstances: providers } } : {},
    };
  }

  private sanitizeProviderModel(r: Registration, rawModel: unknown): StockRecord | null {
    const model = stockRecord(rawModel);
    if (!model || typeof model.slug !== "string" || typeof model.name !== "string") return null;
    const rawCaps = stockRecord(model.capabilities);
    const capabilities = rawCaps ? this.clean(r, {
      ...(Array.isArray(rawCaps.optionDescriptors) ? { optionDescriptors: rawCaps.optionDescriptors } : {}),
      ...(typeof rawCaps.optionProfileId === "string" ? { optionProfileId: rawCaps.optionProfileId } : {}),
    }) : null;
    const cleaned = this.clean(r, {
      slug: model.slug,
      name: model.name,
      ...(typeof model.shortName === "string" ? { shortName: model.shortName } : {}),
      ...(typeof model.subProvider === "string" ? { subProvider: model.subProvider } : {}),
      ...(Array.isArray(model.aliases) ? { aliases: model.aliases } : {}),
      ...(model.badge === "new" ? { badge: "new" } : {}),
      isCustom: model.isCustom === true,
      ...(typeof model.isDefault === "boolean" ? { isDefault: model.isDefault } : {}),
      ...(typeof model.isLegacy === "boolean" ? { isLegacy: model.isLegacy } : {}),
      ...(typeof model.supportsTextGeneration === "boolean" ? { supportsTextGeneration: model.supportsTextGeneration } : {}),
    });
    const out = stockRecord(cleaned);
    return out ? { ...out, capabilities: stockRecord(capabilities) ?? null } : null;
  }

  private sanitizeProviders(r: Registration, rawProviders: unknown, allowed?: readonly string[]): StockRecord[] {
    if (!Array.isArray(rawProviders)) return [];
    const effectiveAllowed = allowed ?? r.scope.allowedProviders;
    const modes = ["approval-required", "auto-accept-edits", "auto", "full-access"] as const;
    const ceilingIndex = modes.indexOf(r.scope.runtimeCeiling ?? "approval-required");
    const allowedModes: readonly string[] = modes.slice(0, Math.max(0, ceilingIndex) + 1);
    return rawProviders.flatMap((rawProvider) => {
      const provider = stockRecord(rawProvider);
      if (!provider) return [];
      if (effectiveAllowed) {
        if (typeof provider.driver !== "string" || typeof provider.instanceId !== "string" ||
            !effectiveAllowed.includes(provider.driver) || !effectiveAllowed.includes(provider.instanceId)) {
          return [];
        }
      } else if (provider.driver !== r.scope.provider) {
        return [];
      }
      const rawSupported = Array.isArray(provider.supportedRuntimeModes)
        ? provider.supportedRuntimeModes.filter((mode): mode is string => typeof mode === "string")
        : [];
      const intersected = rawSupported.length > 0
        ? allowedModes.filter((mode) => rawSupported.includes(mode))
        : allowedModes;
      const supportedRuntimeModes = intersected.length > 0 ? intersected : [allowedModes[0]!];
      const auth = stockRecord(provider.auth);
      const models = Array.isArray(provider.models)
        ? provider.models.map((rawModel) => this.sanitizeProviderModel(r, rawModel)).filter((m): m is StockRecord => m !== null)
        : [];
      const slashCommands = Array.isArray(provider.slashCommands)
        ? provider.slashCommands.flatMap((entry) => {
            const cmd = stockRecord(entry);
            const cleaned = cmd ? stockRecord(this.clean(r, {
              name: cmd.name,
              ...(typeof cmd.description === "string" ? { description: cmd.description } : {}),
              ...(stockRecord(cmd.input) ? { input: cmd.input } : {}),
            })) : null;
            return cleaned && typeof cleaned.name === "string" ? [cleaned] : [];
          })
        : [];
      const skills = Array.isArray(provider.skills)
        ? provider.skills.flatMap((entry) => {
            const skill = stockRecord(entry);
            const cleaned = skill ? stockRecord(this.clean(r, {
              name: skill.name,
              ...(typeof skill.description === "string" ? { description: skill.description } : {}),
              path: typeof skill.path === "string" ? skill.path : "",
              ...(typeof skill.scope === "string" ? { scope: skill.scope } : {}),
              enabled: skill.enabled === true,
              ...(typeof skill.displayName === "string" ? { displayName: skill.displayName } : {}),
              ...(typeof skill.shortDescription === "string" ? { shortDescription: skill.shortDescription } : {}),
              ...(typeof skill.userInvocationOnly === "boolean" ? { userInvocationOnly: skill.userInvocationOnly } : {}),
              ...(typeof skill.userInvocable === "boolean" ? { userInvocable: skill.userInvocable } : {}),
            })) : null;
            return cleaned && typeof cleaned.name === "string" ? [cleaned] : [];
          })
        : [];
      const cleaned = stockRecord(this.clean(r, {
        driver: provider.driver, instanceId: provider.instanceId, displayName: provider.displayName,
        ...(typeof provider.accentColor === "string" ? { accentColor: provider.accentColor } : {}),
        ...(typeof provider.badgeLabel === "string" ? { badgeLabel: provider.badgeLabel } : {}),
        ...(stockRecord(provider.continuation) ? { continuation: provider.continuation } : {}),
        ...(typeof provider.showInteractionModeToggle === "boolean" ? { showInteractionModeToggle: provider.showInteractionModeToggle } : {}),
        ...(typeof provider.reportsContextWindow === "boolean" ? { reportsContextWindow: provider.reportsContextWindow } : {}),
        ...(typeof provider.supportsConversationRollback === "boolean" ? { supportsConversationRollback: provider.supportsConversationRollback } : {}),
        ...(typeof provider.supportsTextGeneration === "boolean" ? { supportsTextGeneration: provider.supportsTextGeneration } : {}),
        enabled: provider.enabled, installed: provider.installed, version: provider.version,
        ...(provider.installedVersion !== undefined ? { installedVersion: provider.installedVersion } : {}),
        status: provider.status, checkedAt: provider.checkedAt,
        ...(typeof provider.message === "string" ? { message: provider.message } : {}),
        ...(typeof provider.availability === "string" ? { availability: provider.availability } : {}),
        ...(typeof provider.unavailableReason === "string" ? { unavailableReason: provider.unavailableReason } : {}),
        auth: { status: auth?.status },
        models,
        ...(Array.isArray(provider.subProviders) ? { subProviders: provider.subProviders } : {}),
        ...(typeof provider.modelsRetained === "boolean" ? { modelsRetained: provider.modelsRetained } : {}),
        ...(typeof provider.modelsIncomplete === "boolean" ? { modelsIncomplete: provider.modelsIncomplete } : {}),
        ...(slashCommands.length ? { slashCommands } : {}),
        ...(skills.length ? { skills } : {}),
        supportedRuntimeModes,
      }));
      return cleaned ? [cleaned] : [];
    });
  }

  private sanitizeServerConfigObject(
    r: Registration, config: StockRecord, allowed?: readonly string[], projectSettingsAllowed = true,
  ): StockRecord | null {
    const environment = stockRecord(config.environment);
    const platform = stockRecord(environment?.platform);
    if (!environment || !platform) return null;
    const settingsProviders = projectSettingsAllowed && allowed ? allowed : [];
    const providers = this.sanitizeProviders(r, config.providers, allowed);
    const profiles = stockRecord(config.modelCapabilityProfiles)
      ? stockRecord(this.clean(r, config.modelCapabilityProfiles))
      : null;
    return {
      environment: {
        environmentId: r.environmentId, label: this.options.label ?? "Local", serverVersion: this.clean(r, environment.serverVersion),
        platform: { os: this.clean(r, platform.os), arch: this.clean(r, platform.arch) },
        orchestrationProtocolVersion: 2, capabilities: {
          ...this.capabilities(r, environment.capabilities),
          ...(projectSettingsAllowed && allowed && stockRecord(environment.capabilities)?.projectProviderInstanceOverrides === true
            ? { projectProviderInstanceOverrides: true } : {}),
        },
      },
      auth: { policy: "desktop-managed-local", bootstrapMethods: [], sessionMethods: ["bearer-access-token"], sessionCookieName: "unused" },
      cwd: r.scope.workspaceRoot ?? "/", keybindingsConfigPath: "/", ...this.keybindingsResult(r.keybindings),
      providers,
      ...(profiles ? { modelCapabilityProfiles: profiles } : {}),
      availableEditors: [],
      observability: { logsDirectoryPath: "/", localTracingEnabled: false, otlpTracesEnabled: false, otlpMetricsEnabled: false },
      settings: this.settings(r, settingsProviders),
    };
  }

  private serverConfig(
    r: Registration, raw: unknown, allowed?: readonly string[], projectSettingsAllowed = true,
  ): StockRecord | null {
    const event = stockRecord(raw);
    const type = event?.type;
    if (!event || typeof type !== "string" || stockDisposition("event", `server.ts:${type}`) !== "scoped_stream") return null;
    const isSnap = type === "snapshot" || type === "compactSnapshot";
    const config = stockRecord(isSnap ? event.config : event.payload);
    if (!config) return null;
    if (projectSettingsAllowed && allowed && (isSnap || type === "settingsUpdated")) {
      r.providerOverrides = stockProjectProviderOverrides(stockRecord(config.settings)?.projectSettingsOverrides, r.scope.projectId, allowed);
    }
    if (type === "settingsUpdated" || type === "settingsPatched") {
      return projectSettingsAllowed && allowed
        ? { version: 1, type: "settingsUpdated", payload: { settings: this.settings(r, allowed) } }
        : null;
    }
    if (type === "discoveryUpdated") {
      return { version: 1, type, payload: { availableEditors: [] } };
    }
    if (type === "checkStampsUpdated") {
      const effectiveAllowed = allowed ?? r.scope.allowedProviders;
      const providers = Array.isArray(config.providers) ? config.providers.flatMap((entry) => {
        const stamp = stockRecord(entry);
        const instanceId = typeof stamp?.instanceId === "string" ? stamp.instanceId : "";
        if (!stamp || !instanceId) return [];
        if (effectiveAllowed ? !effectiveAllowed.includes(instanceId) : instanceId !== r.scope.provider) return [];
        const cleaned = stockRecord(this.clean(r, {
          instanceId,
          ...(typeof stamp.checkedAt === "string" ? { checkedAt: stamp.checkedAt } : {}),
        }));
        return cleaned ? [cleaned] : [];
      }) : [];
      return providers.length ? { version: 1, type, payload: { providers } } : null;
    }
    if (type === "providerStatuses") {
      const providers = this.sanitizeProviders(r, config.providers, allowed);
      const profiles = stockRecord(config.modelCapabilityProfiles)
        ? stockRecord(this.clean(r, config.modelCapabilityProfiles))
        : null;
      return {
        version: 1, type,
        payload: { providers, ...(profiles ? { modelCapabilityProfiles: profiles } : {}) },
      };
    }
    if (type === "providerStatusDeltas") {
      const effectiveAllowed = allowed ?? r.scope.allowedProviders;
      const providers = Array.isArray(config.providers) ? config.providers.flatMap((entry) => {
        const delta = stockRecord(entry);
        const instanceId = typeof delta?.instanceId === "string" ? delta.instanceId : "";
        if (!delta || !instanceId) return [];
        if (effectiveAllowed ? !effectiveAllowed.includes(instanceId) : instanceId !== r.scope.provider) return [];
        if (typeof delta.driver === "string" && Array.isArray(delta.models)) {
          return this.sanitizeProviders(r, [delta], allowed);
        }
        const cleaned = stockRecord(this.clean(r, delta));
        return cleaned ? [cleaned] : [];
      }) : [];
      const profiles = stockRecord(config.modelCapabilityProfiles)
        ? stockRecord(this.clean(r, config.modelCapabilityProfiles))
        : null;
      return providers.length
        ? { version: 1, type, payload: { providers, ...(profiles ? { modelCapabilityProfiles: profiles } : {}) } }
        : null;
    }
    const sanitized = this.sanitizeServerConfigObject(r, config, allowed, projectSettingsAllowed);
    return sanitized ? { version: 1, type: "snapshot", config: sanitized } : null;
  }

  private schedules(r: Registration, value: unknown, allowed: readonly string[]): StockRecord | null {
    const list = stockRecord(value);
    if (!Array.isArray(list?.tasks)) return null;
    const tasks = list.tasks.flatMap(raw => {
      const task = stockScheduleTarget(raw, r.scope.projectId, r.scope.threadId, allowed);
      if (!task) return [];
      const model = stockRecord(task.modelSelection)!;
      const schedule = stockRecord(task.schedule)!;
      const clean = this.clean(r, {
        id: task.id, projectId: task.projectId, threadId: task.threadId, title: task.title, prompt: task.prompt,
        enabled: task.enabled, threadMode: task.threadMode,
        schedule: {
          type: schedule.type, everyMs: schedule.everyMs, timeOfDay: schedule.timeOfDay, weekdays: schedule.weekdays,
          runAt: schedule.runAt,
        },
        modelSelection: { instanceId: model.instanceId, model: model.model },
        workspaceStrategy: { type: "root" },
        createdBy: task.createdBy, creationSource: task.creationSource, createdAt: task.createdAt, updatedAt: task.updatedAt,
        runtimeMode: task.runtimeMode, interactionMode: task.interactionMode, nextRunAt: task.nextRunAt,
        lastRunAt: task.lastRunAt, lastRunStatus: task.lastRunStatus, lastRunError: null, runCount: task.runCount,
      });
      return clean ? [clean] : [];
    });
    return { tasks, ...(typeof list.timeZone === "string" ? { timeZone: this.clean(r, list.timeZone) } : {}) };
  }

  private async receive(r: Registration, id: string, socket: ActiveSocket, text: string) {
    await this.authorize(r, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)]));
    if (r.sockets.get(id) !== socket) return;
    const decoded: unknown = JSON.parse(text);
    const messages = Array.isArray(decoded) ? decoded : [decoded];
    if (messages.length > 128) return reject();
    for (const raw of messages) {
      const frame = stockRecord(raw);
      if (frame?._tag === "Pong") {
        this.emit(r, { id, kind: "message", frame: '{"_tag":"Pong"}' });
        continue;
      }
      const parsedId = parseRpcWireId(frame?.requestId);
      if (!frame || !parsedId) continue;
      const requestKey = parsedId.key;
      const request = socket.requests.get(requestKey);
      if (!request) continue;
      const requestId = request.wireId;
      if (request.method === "subscribeServerConfig" && frame._tag === "Chunk" && Array.isArray(frame.values)) {
        // Check identity before awaiting settings authority or suppressing an unacknowledged chunk.
        for (const value of frame.values) {
          const event = stockRecord(value);
          if (event?.type === "snapshot" || event?.type === "compactSnapshot") {
            verifyEngineEnvironment(r, stockRecord(stockRecord(event.config)?.environment));
          }
        }
      }
      const clean = (value: unknown) => this.clean(r, value);
      if (frame._tag === "Chunk" && Array.isArray(frame.values) && request.pendingAcks < MAX_PENDING_ACKS &&
          stockDisposition("subscription", request.method) === "scoped_stream") {
        const settings = request.method === "scheduledTasks.subscribe" ||
          (request.method === "subscribeServerConfig" && r.scope.keyId && this.options.authorizeSettings);
        const access = settings ? await this.authorizeSettings(r, false, AbortSignal.any([
          r.stop.signal, AbortSignal.timeout(DEADLINE),
        ])).catch(() => null) : undefined;
        if (settings && !access) {
          r.providerOverrides = undefined;
          if (request.method === "scheduledTasks.subscribe") {
            socket.requests.delete(requestKey);
            socket.network.send(JSON.stringify({ _tag: "Interrupt", requestId }));
            this.failedRpc(r, id, requestId);
            continue;
          }
          if (request.sequence > 0) return this.close(r, id);
        }
        if (r.sockets.get(id) !== socket || socket.requests.get(requestKey) !== request) continue;
        const values: unknown[] = [];
        for (const row of frame.values) {
          let item: unknown;
          if (request.method === "subscribeServerConfig") {
            item = this.serverConfig(
              r, row, access?.allowedProviders, access?.projectSettingsAllowed !== false,
            );
          } else if (request.method === "scheduledTasks.subscribe") {
            item = access ? this.schedules(r, row, access.allowedProviders) : null;
          } else if (request.method === "orchestration.subscribeCommandOutput") {
            item = scopedCommandOutputFrame(row, clean);
          } else if (request.method === "orchestration.subscribePromptSuggestion") {
            item = row === null ? null : scopedPromptSuggestion(row, clean);
            if (row === null) {
              request.sequence++;
              values.push(null);
              continue;
            }
          } else if (request.method === "subscribeVcsBranch") {
            item = stockRecord(clean(row));
          } else if (request.method === "subscribeVcsStatus") {
            item = scopedVcsStatusStreamEvent(row, r.scope, clean);
          } else if (request.method === "git.runStackedAction") {
            item = scopedGitActionEvent(row, r.scope, clean);
          } else if (request.method === "subscribeWorktreeSetup") {
            if (row === null) {
              request.sequence++;
              values.push(null);
              continue;
            }
            item = scopedWorktreeSetupEvent(row, r.scope, clean);
          } else if (request.method === "subscribeTerminalMetadata") {
            item = scopedTerminalMetadataEvent(row, r.scope, clean);
          } else if (request.method === "terminal.attach" || request.method === "terminal.observe") {
            item = scopedTerminalAttachEvent(row, r.scope, clean);
          } else {
            item = scopedStreamItem(
              request.method, row, r.scope, clean, request.sequence + 1,
              (rawCursor) => this.cursor(r, rawCursor),
            );
          }
          if (!item) continue;
          request.sequence++;
          values.push(item);
        }
        if (values.length) {
          request.pendingAcks++;
          this.recordAttachments(r, values);
          this.emit(r, { id, kind: "message", frame: JSON.stringify({ _tag: "Chunk", requestId, values }) });
        } else {
          socket.network.send(JSON.stringify({ _tag: "Ack", requestId }));
        }
      } else if (frame._tag === "Exit") {
        socket.requests.delete(requestKey);
        const exit = stockRecord(frame.exit);
        if (exit?._tag !== "Success") {
          this.failedRpc(r, id, requestId);
          continue;
        }
        let value: unknown;
        switch (request.method) {
          case "subscribeServerConfig":
          case "scheduledTasks.subscribe":
          case "orchestration.subscribeShell":
          case "orchestration.subscribeThread":
          case "orchestration.subscribeCommandOutput":
          case "orchestration.subscribePromptSuggestion":
          case "subscribeVcsBranch":
          case "subscribeVcsStatus":
          case "git.runStackedAction":
          case "subscribeWorktreeSetup":
          case "subscribeTerminalMetadata":
          case "terminal.attach":
          case "terminal.observe":
          case "agentFeedback.answerRequest":
          case "secrets.answerRequest":
          case "vcs.refreshBranch":
          case "vcs.init":
          case "terminal.write":
          case "terminal.resize":
          case "terminal.clear":
          case "terminal.close":
            break;
          case "orchestration.getThreadProjection":
            value = scopedProjection(exit.value, r.scope, clean);
            break;
          case "orchestration.getThreadFamily": {
            const fam = stockRecord(exit.value);
            const threads = Array.isArray(fam?.threads)
              ? fam.threads.map((row) => scopedThread(row, r.scope, clean)).filter(Boolean)
              : [];
            value = { snapshotSequence: 0, threads };
            break;
          }
          case "orchestration.getTurnDiff":
          case "orchestration.getFullThreadDiff": {
            const diffObj = stockRecord(exit.value);
            if (!diffObj || diffObj.threadId !== r.scope.threadId || typeof diffObj.diff !== "string") {
              value = null;
              break;
            }
            const cleanDiff = clean(diffObj.diff);
            const repos = Array.isArray(diffObj.repositories)
              ? diffObj.repositories.flatMap((entry) => {
                  const repo = stockRecord(entry);
                  if (!repo || typeof repo.diff !== "string") return [];
                  const safe = stockRecord(clean(repo));
                  if (!safe) return [];
                  if (typeof r.scope.workspaceRoot === "string" && repo.repositoryPath === r.scope.workspaceRoot) {
                    safe.repositoryPath = r.scope.workspaceRoot;
                  }
                  return [safe];
                })
              : undefined;
            value = typeof cleanDiff === "string" ? {
              threadId: r.scope.threadId,
              fromTurnCount: diffObj.fromTurnCount,
              toTurnCount: diffObj.toTurnCount,
              diff: cleanDiff,
              ...(repos !== undefined ? { repositories: repos } : {}),
            } : null;
            break;
          }
          case "orchestration.getTurnItem": {
            const out = stockRecord(exit.value);
            if (!out) { value = null; break; }
            value = { item: out.item === null ? null : scopedTurnItem(out.item, r.scope, clean) };
            break;
          }
          case "orchestration.forceStopThread": {
            const out = stockRecord(exit.value);
            const outcome = typeof out?.outcome === "string" ? clean(out.outcome) : null;
            value = typeof outcome === "string" ? { outcome, sharedWithThreadIds: [] } : null;
            break;
          }
          case "server.probe": {
            const out = stockRecord(exit.value);
            const serverTime = typeof out?.serverTime === "string" ? clean(out.serverTime) : undefined;
            value = typeof serverTime === "string" ? { serverTime } : {};
            break;
          }
          case "server.getConfig": {
            const cfg = stockRecord(exit.value);
            if (!cfg) { value = null; break; }
            verifyEngineEnvironment(r, stockRecord(cfg.environment));
            const access = r.scope.keyId && this.options.authorizeSettings
              ? await this.authorizeSettings(r, false, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)])).catch(() => null)
              : undefined;
            if (r.sockets.get(id) !== socket) continue;
            value = this.sanitizeServerConfigObject(
              r, cfg, access?.allowedProviders, access?.projectSettingsAllowed !== false,
            );
            break;
          }
          case "server.getSettings": {
            const access = r.scope.keyId && this.options.authorizeSettings
              ? await this.authorizeSettings(r, false, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)])).catch(() => null)
              : undefined;
            if (r.sockets.get(id) !== socket) continue;
            value = this.settings(r, access?.projectSettingsAllowed === false ? [] : (access?.allowedProviders ?? []));
            break;
          }
          case "server.refreshProviders": {
            const out = stockRecord(exit.value);
            const access = r.scope.keyId && this.options.authorizeSettings
              ? await this.authorizeSettings(r, false, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)])).catch(() => null)
              : undefined;
            if (r.sockets.get(id) !== socket) continue;
            value = { providers: this.sanitizeProviders(r, out?.providers, access?.allowedProviders) };
            break;
          }
          case "server.getProviderRuntimeModeLimits": {
            const out = stockRecord(exit.value);
            const limits = Array.isArray(out?.limits) ? clean(out.limits) : [];
            value = { limits: Array.isArray(limits) ? limits : [] };
            break;
          }
          case "projects.listEntries":
          case "projects.searchEntries":
          case "projects.readFile":
          case "projects.searchContents":
          case "projects.listIgnoredFiles":
          case "review.getBranchCommits":
          case "review.getDiffFileContents":
          case "vcs.pull":
          case "vcs.createRef":
          case "vcs.switchRef":
            value = stockRecord(clean(exit.value));
            break;
          case "review.getDiffPreview": {
            const cleaned = stockRecord(clean(exit.value));
            value = cleaned && r.scope.workspaceRoot ? { ...cleaned, cwd: r.scope.workspaceRoot } : null;
            break;
          }
          case "vcs.listRefs":
            value = scopedVcsListRefs(exit.value, r.scope, clean);
            break;
          case "vcs.refreshStatus":
            value = scopedVcsStatusValue(exit.value, r.scope, clean);
            break;
          case "terminal.open":
            value = scopedTerminalSnapshot(exit.value, r.scope, clean);
            break;
          case "assets.createUrl":
            value = this.mintResource(r, exit.value);
            break;
          case "attachments.createUploadUrl":
            value = this.mintUpload(r, request.payload, exit.value);
            break;
          case "attachments.delete": {
            const attachment = request.payload?.attachmentId;
            for (const [key, upload] of this.uploads) {
              if (upload.attachmentId === attachment) this.uploads.delete(key);
            }
            if (typeof attachment === "string") r.attachments.delete(attachment);
            break;
          }
          default:
            return reject();
        }
        if (value === null) {
          this.failedRpc(r, id, requestId);
          continue;
        }
        this.recordAttachments(r, value);
        this.finishRpc(r, id, requestId, value);
      } else {
        return reject();
      }
    }
  }

  closeFromRenderer(event: StockCaller, raw: unknown) {
    const { r, input } = this.ref(event, raw);
    this.close(r, safeId(input.id));
  }

  private close(r: Registration, id: string) {
    const socket = r.sockets.get(id);
    if (!socket) return;
    r.sockets.delete(id);
    socket.requests.clear();
    try { socket.network.close(); } catch { /* Transport is already gone. */ }
    this.emit(r, { id, kind: "close" });
  }

  private attachmentInput(r: Registration, method: string, raw: unknown): StockRecord | null {
    const input = stockRecord(raw);
    if (!r.scope.canWrite || r.scope.role === "viewer" || !input || stockDisposition("rpc", method) !== "scoped_write") return null;
    if (method === "attachments.delete") {
      return [...this.uploads.values()].some(upload => upload.attachmentId === input.attachmentId && !upload.uploading)
        ? { attachmentId: input.attachmentId } : null;
    }
    if (typeof input.mimeType !== "string" || !UPLOAD_TYPE.test(input.mimeType) ||
        typeof input.sizeBytes !== "number" || !Number.isSafeInteger(input.sizeBytes) ||
        input.sizeBytes < 1 || input.sizeBytes > MAX_UPLOAD_BYTES ||
        typeof input.name !== "string" || !input.name.trim() || input.name.length > 255 ||
        /[\x00-\x1f\x7f/\\]/.test(input.name) ||
        (input.type !== "file" && (input.type !== undefined && input.type !== "image" || !input.mimeType.startsWith("image/")))) return null;
    return { type: input.type === "file" ? "file" : "image", name: input.name, mimeType: input.mimeType, sizeBytes: input.sizeBytes };
  }

  private mintUpload(r: Registration, input: StockRecord | undefined, raw: unknown) {
    for (const [key, upload] of this.uploads) {
      if (!upload.uploading && upload.expiresAt <= this.now()) this.uploads.delete(key);
    }
    const result = stockRecord(raw);
    const path = result?.relativeUrl;
    const attachmentId = result?.attachmentId;
    if (r.origin !== "app://commonswarm" || typeof path !== "string" || !path.startsWith(STOCK_UPLOAD_PREFIX) ||
        !/^[\w.-]{3,4096}$/.test(path.slice(STOCK_UPLOAD_PREFIX.length)) ||
        typeof attachmentId !== "string" || !STOCK_ID.test(attachmentId) ||
        typeof result?.expiresAt !== "number" || result.expiresAt <= this.now() ||
        typeof input?.sizeBytes !== "number" || typeof input.mimeType !== "string" ||
        this.uploads.size >= MAX_RESOURCES) return null;
    const id = randomUUID();
    const expiresAt = Math.min(result.expiresAt, this.now() + RESOURCE_TTL);
    this.uploads.set(id, { registration: r, path, expiresAt, attachmentId,
      sizeBytes: input.sizeBytes, mimeType: input.mimeType, uploading: false, uploaded: false });
    return { relativeUrl: STOCK_UPLOAD_PREFIX + id, expiresAt, attachmentId };
  }

  private uploadGrant(url: string): Upload | undefined {
    const prefix = "app://commonswarm" + STOCK_UPLOAD_PREFIX;
    const grant = url.startsWith(prefix) ? this.uploads.get(url.slice(prefix.length)) : undefined;
    if (grant && grant.expiresAt > this.now() && this.current(grant.registration)) return grant;
  }

  async uploadResource(request: Request): Promise<Response> {
    const headers = { "cache-control": "no-store", "x-content-type-options": "nosniff" };
    const grant = this.uploadGrant(request.url);
    if (!grant || request.method !== "POST" || grant.uploading || grant.uploaded || !request.body ||
        request.headers.get("content-type") !== grant.mimeType ||
        stockDisposition("http", "POST /api/attachments/upload/*") !== "scoped_write") {
      return new Response(null, { status: 404, headers });
    }
    const r = grant.registration;
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(grant.expiresAt - this.now())]);
    const task = this.begin(r, randomUUID(), signal);
    const reader = request.body.getReader();
    const abort = () => { void reader.cancel().catch(() => {}); };
    task.signal.addEventListener("abort", abort, { once: true });
    grant.uploading = true;
    try {
      await this.authorize(r, task.signal);
      const bytes = Buffer.alloc(grant.sizeBytes);
      let offset = 0;
      for (;;) {
        const { value, done } = await reader.read();
        task.signal.throwIfAborted();
        if (done) break;
        if (offset + value.byteLength > bytes.byteLength) return reject();
        bytes.set(value, offset);
        offset += value.byteLength;
      }
      if (offset !== bytes.byteLength || (grant.mimeType.startsWith("image/") &&
          detectImageMimeFromMagicBytes(bytes) !== grant.mimeType)) return reject();
      const response = await this.network(r, grant.path, "POST", task.signal, undefined, { bytes, mimeType: grant.mimeType });
      this.rememberCookies(r, response.headers);
      await response.body?.cancel();
      await this.authorize(r, task.signal);
      if (!response.ok) return reject();
      grant.uploaded = true;
      r.attachments.add(grant.attachmentId);
      return new Response(null, { status: 204, headers });
    } catch {
      return new Response(null, { status: 404, headers });
    } finally {
      grant.uploading = false;
      task.signal.removeEventListener("abort", abort);
      abort();
      task.end();
    }
  }

  private mintResource(r: Registration, raw: unknown) {
    const asset = stockRecord(raw);
    const path = asset?.relativeUrl;
    const engineExpiry = asset?.expiresAt;
    if (r.origin !== "app://commonswarm" || typeof path !== "string" || !RESOURCE_PATH.test(path) ||
        path.split("/").some((part) => /^(?:\.|%2e){1,2}$/i.test(part)) ||
        /%(?![0-9a-f]{2})|%2f|%5c|%25/i.test(path) ||
        typeof engineExpiry !== "number" || engineExpiry <= this.now()) return null;
    if (this.resources.size >= MAX_RESOURCES) this.resources.delete(this.resources.keys().next().value!);
    const id = randomUUID();
    const expiresAt = Math.min(engineExpiry, this.now() + RESOURCE_TTL);
    this.resources.set(id, { registration: r, path, expiresAt });
    return { relativeUrl: STOCK_RESOURCE_PREFIX + id, expiresAt };
  }

  private resource(url: string): Resource | undefined {
    const prefix = "app://commonswarm" + STOCK_RESOURCE_PREFIX;
    if (!url.startsWith(prefix)) return undefined;
    const key = url.slice(prefix.length);
    if (!/^[a-f0-9-]{36}$/.test(key)) return undefined;
    const resource = this.resources.get(key);
    if (!resource || resource.expiresAt <= this.now() || !this.current(resource.registration)) return undefined;
    return resource;
  }

  allowsResourceRequest(url: string, sender: unknown, frame: unknown): boolean {
    const r = (this.resource(url) ?? this.uploadGrant(url))?.registration;
    return Boolean(r && r.window === sender && r.frame === frame);
  }

  async readResource(request: Request): Promise<Response> {
    const missing = () => new Response(null, { status: 404, headers: { "cache-control": "no-store" } });
    const grant = this.resource(request.url);
    if (!grant || (request.method !== "GET" && request.method !== "HEAD")) return missing();
    const r = grant.registration;
    const range = request.headers.get("range");
    if (range !== null && (!/^bytes=(?:\d{1,15}-\d{0,15}|-\d{1,15})$/.test(range) || request.method !== "GET")) {
      return new Response(null, { status: 416, headers: { "cache-control": "no-store" } });
    }
    let task: ReturnType<StockEngineBridge["begin"]> | undefined;
    try {
      const signal = AbortSignal.any([request.signal, AbortSignal.timeout(grant.expiresAt - this.now())]);
      task = this.begin(r, randomUUID(), signal);
      await this.authorize(r, task.signal);
      const response = await this.network(r, grant.path, request.method, task.signal, range ?? undefined);
      this.rememberCookies(r, response.headers);
      await this.authorize(r, task.signal);
      task.signal.throwIfAborted();
      if (![200, 206, 416].includes(response.status)) {
        await response.body?.cancel();
        task.end();
        return missing();
      }
      const length = Number(response.headers.get("content-length"));
      if (!Number.isFinite(length) || length > MAX_UPLOAD_BYTES) return reject();
      const headers = new Headers({
        "cache-control": "no-store",
        "content-security-policy": "default-src 'none'; frame-ancestors 'none'; sandbox",
        "x-content-type-options": "nosniff",
        "accept-ranges": "bytes",
      });
      const type = response.headers.get("content-type")?.split(";", 1)[0]?.toLowerCase() ?? "";
      headers.set("content-type", INLINE_MEDIA.test(type) ? type : "application/octet-stream");
      headers.set("content-disposition", INLINE_MEDIA.test(type) ? "inline" : 'attachment; filename="attachment"');
      for (const name of ["content-length", "content-range"]) {
        const value = response.headers.get(name);
        if (value && /^(?:\d+|bytes (?:\d+-\d+|\*)\/\d+)$/.test(value)) headers.set(name, value);
      }
      if (request.method === "HEAD" || response.status === 416 || !response.body) {
        if (response.status === 416) headers.delete("content-length");
        await response.body?.cancel();
        task.signal.throwIfAborted();
        task.end();
        return new Response(null, { status: response.status, headers });
      }
      const reader = response.body.getReader();
      const activeTask = task;
      let abort: () => void;
      const finish = () => {
        activeTask.signal.removeEventListener("abort", abort);
        void reader.cancel().catch(() => {});
        activeTask.end();
      };
      let tail = Buffer.alloc(0);
      let total = 0;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          abort = () => {
            controller.error(new Error("Scoped resource unavailable."));
            finish();
          };
          activeTask.signal.addEventListener("abort", abort, { once: true });
        },
        pull: async (controller) => {
          try {
            for (;;) {
              const next = await reader.read();
              await this.authorize(r, activeTask.signal);
              activeTask.signal.throwIfAborted();
              if (next.done) {
                if (tail.length) controller.enqueue(new Uint8Array(tail));
                finish();
                controller.close();
                return;
              }
              total += next.value.byteLength;
              if (total > MAX_UPLOAD_BYTES) return reject();
              const bytes = Buffer.concat([tail, next.value]);
              let held = 0;
              for (const secret of r.secretValues) {
                const needle = Buffer.from(secret);
                if (bytes.includes(needle)) return reject();
                // A chunk boundary must never release the start of a credential.
                for (let length = Math.min(bytes.length, needle.length - 1); length > held; length--) {
                  if (bytes.subarray(-length).equals(needle.subarray(0, length))) {
                    held = length;
                    break;
                  }
                }
              }
              tail = Buffer.from(bytes.subarray(bytes.length - held));
              if (bytes.length > held) {
                controller.enqueue(new Uint8Array(bytes.subarray(0, bytes.length - held)));
                return;
              }
            }
          } catch {
            finish();
            controller.error(new Error("Scoped resource unavailable."));
          }
        },
        cancel: finish,
      }, { highWaterMark: 0 });
      return new Response(body, { status: response.status, headers });
    } catch {
      task?.end();
      return missing();
    }
  }
}
