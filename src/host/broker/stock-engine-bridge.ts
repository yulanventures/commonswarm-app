import { realpathSync } from "node:fs";
import { isAbsolute, relative } from "node:path";
import {
  sanitizeStockModelSelection, stockCommand, stockProjectProviderOverrides, stockProviderOverride,
  stockScheduleTarget, stockScheduleWrite,
} from "./stock-commands.js";
import { isRuntimeMode, minRuntimeMode } from "../engine-adapter/types.js";
import { detectImageMimeFromMagicBytes } from "../bridge/framing.js";
import { connectStockEngine, requestStockEngine } from "./stock-engine-transport.js";
import {
  invalidateStockEngineLease, isStockEngineEnvironmentId, stockEngineLeaseSignal, type StockEngineLease,
} from "./stock-engine-lease.js";
import { createHash, randomUUID } from "node:crypto";
import {
  cleanStockValue, isAdmittedHostScopedStockBinding, isHostScopedStockBinding, isLocalOwnerStockScope,
  sameStockBinding, scopedCommandOutputFrame, scopedGitActionEvent,
  scopedHistoryItems, scopedProjection, scopedPromptSuggestion, scopedPullRequestLinkedThreadRefreshEvent,
  scopedPullRequestRefreshEvent, scopedPullRequestResult, scopedRpcInput, scopedShell, scopedStreamItem,
  scopedTerminalAttachEvent, scopedTerminalMetadataEvent, scopedTerminalSnapshot,
  scopedThreadFamily, scopedTurnItem, scopedVcsListRefs, scopedVcsStatusStreamEvent, scopedVcsStatusValue,
  scopedWorktreeSetupEvent, stockDisposition, stockHttpRequest, stockRecord, stockThreadPath, validRendererHeaders,
  STOCK_HOST_EMPTY_SHELL, STOCK_ID, STOCK_MAX_FRAME, STOCK_RESOURCE_PREFIX, STOCK_THREAD_ID, STOCK_UPLOAD_PREFIX,
  type StockBinding, type StockRecord, type StockScopeContext,
} from "./stock-scope.js";
import {
  isStockProviderSetupStream, isStockProviderSetupWrite, sanitizeStockProviderAuthState,
  sanitizeStockProviderInstallState, sanitizeStockProviderSetup, sanitizeStockUpdateState,
  sanitizeStockVersionAdvisory, stockAllowedProviderDrivers, stockHostProviderSettingsUpdate,
  stockManagedPolicySummary, stockProviderSetupInput,
  STOCK_PROVIDERS_MANAGE_SCOPE,
  type StockHostProviderSettingsUpdate, type StockProviderSetupInput, type StockProviderSetupStream,
  type StockProviderSetupWrite,
} from "./stock-provider-setup.js";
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
const MAX_PROVIDER_SETUP_REQUESTS = 16;
const PROVIDER_SETUP_DEADLINE = 30 * 60_000;
const MAX_RESOURCES = 64;
const MAX_SECRET_VALUES = 64;
const MAX_PR_CURSORS = 64;
const MAX_UPLOAD_BYTES = 16 * 1024 * 1024;
const UPLOAD_TYPE = /^(?:image\/(?:png|jpeg|gif|webp)|text\/(?:plain|csv|markdown)|application\/(?:pdf|json|octet-stream|zip))$/;
const DEADLINE = 10_000;
const RESOURCE_TTL = 60_000;
const CHECK_INTERVAL = 500;
const MIN_CHECK_INTERVAL = 50;
const MAX_CHECK_INTERVAL = 5_000;
const SCHEDULE_READ_TTL = 2_000;
const ATTACHMENT_ID = /^([a-z0-9_]+(?:-[a-z0-9_]+)*)-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?:-[a-z0-9]{1,10})?$/;
const RESOURCE_PATH = /^\/api\/assets\/[A-Za-z0-9_.-]{1,4096}\/[A-Za-z0-9_.%-]{1,768}$/;
const INLINE_MEDIA = /^(?:image\/(?:png|jpeg|gif|webp|avif)|audio\/(?:mpeg|ogg|wav|mp4)|video\/(?:mp4|webm)|application\/pdf)$/;
const UPSTREAM_SETTINGS_BRAND_RE = new RegExp(["\\bin", "T3", "Code", "settings\\b"].join(" "), "g");
const HOST_SCOPED_ENGINE_RPC_METHODS = new Set<string>([
  "subscribeServerConfig",
  "server.probe",
  "server.getConfig",
  "server.getSettings",
  "server.refreshProviders",
]);
const FAMILY_ORDERED_RECEIVE_METHODS = new Set<string>([
  "orchestration.subscribeShell",
  "orchestration.getThreadFamily",
  "orchestration.getThreadProjection",
  "orchestration.getTurnItem",
  "orchestration.subscribeThread",
]);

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
/** Closed set of reasons reported to `onDenied`. Each is written at the refusal site, never read from an error. */
export const STOCK_DENIAL_REASONS = [
  "unauthorized", "unavailable", "invalid_input", "write_failed", "engine_error", "filtered_output",
] as const;
export type StockDenialReason = typeof STOCK_DENIAL_REASONS[number];
interface SettingsAccess {
  readonly workspaceRoot?: string;
  readonly allowedProviders: readonly string[];
  readonly projectSettingsAllowed?: boolean;
}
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
  readonly resolveBinding: (
    context: StockAccountContext,
    thread: string,
    signal: AbortSignal,
    options?: { readonly bypassCache?: boolean },
  ) => Promise<StockBinding | null>;
  /**
   * Local-owner host-scoped binding resolver used when no agent thread is selected yet (e.g.,
   * first-run provider setup). Never set for relayed sessions: its absence alone refuses host
   * registration fail-closed.
   */
  readonly resolveHostBinding?: (
    context: StockAccountContext,
    signal: AbortSignal,
    options?: { readonly bypassCache?: boolean },
  ) => Promise<StockBinding | null>;
  readonly getLease: () => StockEngineLease | null;
  readonly send: (target: StockWindow, event: StockSocketEvent) => void;
  readonly dispatchCommand?: (scope: StockBinding, command: StockRecord, signal: AbortSignal) => Promise<{ sequence: number }>;
  readonly authorizeSettings?: (
    context: StockAccountContext, scope: StockBinding, write: boolean, signal: AbortSignal,
  ) => Promise<{ workspaceRoot?: string; allowedProviders: readonly string[]; projectSettingsAllowed?: boolean }>;
  /**
   * Read-only authority for `scheduledTasks.subscribe` on a session that has no `authorizeSettings`.
   * It admits no settings, config or provider read and no schedule write.
   */
  readonly authorizeScheduleRead?: (
    context: StockAccountContext,
    scope: StockBinding,
    signal: AbortSignal,
  ) => Promise<{ readonly allowedProviders: readonly string[] }>;
  /**
   * Read-only host CLI version and signed `host.update` eligibility metadata for remote owner
   * sessions. Never grants `environment:maintain` and never opens `server.updateServer`.
   */
  readonly fleetHostUpdate?: () => { readonly cliVersion: string; readonly eligible: boolean } | null;
  readonly writeSchedule?: (
    context: StockAccountContext, scope: StockBinding, method: string, input: StockRecord, signal: AbortSignal,
  ) => Promise<StockRecord>;
  /**
   * Narrow pause/delete-only schedule writer for a remote writable owner/admin session that has no
   * `authorizeSettings`. Never admits `scheduledTasks.upsert`, `scheduledTasks.setEnabled({ enabled: true })`,
   * or `scheduledTasks.runNow`, and never grants settings authority.
   */
  readonly writeRemoteSchedule?: (
    context: StockAccountContext,
    scope: StockBinding,
    method: "scheduledTasks.setEnabled" | "scheduledTasks.delete",
    input: StockRecord,
    signal: AbortSignal,
  ) => Promise<StockRecord>;
  readonly writeProviderOverride?: (
    context: StockAccountContext, scope: StockBinding, provider: string, enabled: boolean | null, signal: AbortSignal,
  ) => Promise<void>;
  /**
   * Local-owner provider install, sign-in and update, run by Desktop main on the owner's own engine
   * session. Never set for a relayed session: its absence alone refuses every one of these calls.
   */
  readonly providerSetup?: StockProviderSetupPort;
  readonly acquireLease?: () => Promise<StockEngineLease | null>;
  readonly watchBinding?: (scope: StockBinding, signal: AbortSignal, revoked: () => void) => Promise<void>;
  /** Host-side diagnostics for a refused RPC: an inventoried method name and a closed reason code, never a payload. */
  readonly onDenied?: (method: string, reasonCode: StockDenialReason) => void;
  readonly monitorIntervalMs?: number | (() => number);
  readonly now?: () => number;
}

export interface StockProviderSetupPort {
  call(
    context: StockAccountContext, scope: StockBinding, input: StockProviderSetupInput<StockProviderSetupWrite>,
    signal: AbortSignal,
  ): Promise<unknown>;
  subscribe(
    context: StockAccountContext, scope: StockBinding, input: StockProviderSetupInput<StockProviderSetupStream>,
    handlers: { readonly onItem: (value: unknown) => void; readonly onEnd: () => void }, signal: AbortSignal,
  ): Promise<() => void>;
  configureProvider?(
    context: StockAccountContext, scope: StockBinding, input: StockHostProviderSettingsUpdate,
    signal: AbortSignal,
  ): Promise<void>;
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
  readonly familyThreadIds: Set<string>;
  familyRevision: number;
  familyTail: Promise<void>;
  readonly cursors: Map<string, string>;
  readonly prCursors: Map<string, { readonly rawKey: string; readonly rawValue: string }>;
  readonly secretValues: Set<string>;
  admitted: boolean;
  providerOverrides?: Record<string, { enabled: boolean }> | undefined;
  settingsFingerprint?: string;
  scheduleRead?: { readonly at: number; readonly allowedProviders: readonly string[] } | undefined;
  providerUpdateChecks: boolean;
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
  readonly familyRevision: number;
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

interface ProviderSetupRequest {
  readonly stop: AbortController;
  pendingAcks: number;
  flush?: () => void;
}

interface ActiveSocket {
  readonly network: StockSocket;
  readonly requests: Map<string, RpcRequest>;
  readonly setup: Map<string, ProviderSetupRequest>;
  readonly syntheticShells: Map<string, { pendingAcks: number }>;
  readonly tails: Map<string, Promise<void>>;
  queued: number;
  inFlightRequests: number;
  pendingFamilyInvalidations: number;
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
  private scheduledMonitorMs = 0;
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
    if (!context || !input) return reject();
    const keys = Object.keys(input);
    const isHostRequest = keys.length === 1 && input.scope === "host";
    let seat = "";
    let thread = "";
    if (isHostRequest) {
      if (!context.workspaceId || !this.options.resolveHostBinding) return reject();
    } else {
      if (!context.workspaceId || keys.length !== 2) return reject();
      seat = safeId(input.seatId);
      const rawThread = input.threadId;
      if (typeof rawThread !== "string" || !STOCK_THREAD_ID.test(rawThread)) return reject();
      thread = rawThread;
    }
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
      const resolveScope = () => isHostRequest
        ? this.options.resolveHostBinding!(context, signal, { bypassCache: true })
        : this.options.resolveBinding(context, thread, signal, { bypassCache: true });
      const validScope = (candidate: StockBinding | null): candidate is StockBinding => {
        if (!candidate || candidate.ownerId !== context.userId) return false;
        if (isHostRequest) {
          return isAdmittedHostScopedStockBinding(candidate) && candidate.workspaceId === context.workspaceId;
        }
        return (candidate.kind === undefined || candidate.kind === "thread") &&
          candidate.seatId === seat && candidate.threadId === thread && candidate.workspaceId === context.workspaceId;
      };
      const scope = await resolveScope();
      if (!validScope(scope) || !admissionCurrent()) return reject();
      const existingLease = this.options.getLease();
      const lease = existingLease ?? await this.options.acquireLease?.();
      if (!lease || !admissionCurrent() || this.options.getLease() !== lease || lease.expiresAt <= this.now() ||
          (scope.engineId === "local" && !isStockEngineEnvironmentId(lease.engineEnvironmentId))) return reject();
      const leaseSignal = stockEngineLeaseSignal(lease);
      if (leaseSignal.aborted) return reject();
      if (!existingLease) {
        const confirmed = await resolveScope();
        if (!validScope(confirmed) || !sameStockBinding(scope, confirmed) || !admissionCurrent() ||
            this.options.getLease() !== lease || lease.expiresAt <= this.now() || leaseSignal.aborted) return reject();
      }
      if (previous?.admitted && this.current(previous) && previous.frame === frame &&
          sameStockBinding(previous.scope, scope)) {
        if (this.resolveMonitorIntervalMs() < this.scheduledMonitorMs) {
          this.monitor(previous);
        }
        return this.publicRegistration(previous);
      }
      this.admitting = undefined;
      this.clear();
      const generation = ++this.generation;
      const hostScoped = isHostScopedStockBinding(scope);
      const registration: Registration = {
        id: randomUUID(), window, frame, origin: frameOrigin, context, lease, scope, generation,
        environmentId: this.options.environmentId?.(scope) ?? "scoped-" + createHash("sha256").update(JSON.stringify(
          hostScoped
            ? [
                "host", context.loginId, scope.workspaceId, scope.deviceId, scope.deviceGeneration,
                scope.engineId, scope.role, Boolean(scope.localOwner),
              ]
            : [
                context.loginId, scope.workspaceId, scope.deviceId, scope.deviceGeneration,
                scope.seatId, scope.bindingId, scope.epoch, scope.engineId, scope.threadId, scope.role, scope.runtimeCeiling,
                Boolean(scope.localOwner),
              ],
        )).digest("hex").slice(0, 36),
        stop: new AbortController(), attachments: new Set(),
        familyThreadIds: hostScoped ? new Set() : new Set([scope.threadId]),
        familyRevision: 0, familyTail: Promise.resolve(), cursors: new Map(),
        prCursors: new Map(),
        secretValues: new Set([lease.token, lease.readinessSecret]), admitted: false, providerUpdateChecks: false,
        keybindings: [], pending: new Map(), sockets: new Map(),
      };
      this.registration = registration;
      leaseSignal.addEventListener("abort", () => this.clear(true), { once: true, signal: registration.stop.signal });
      if (hostScoped) {
        try {
          await this.authorize(registration, AbortSignal.any([signal, registration.stop.signal]), true);
        } catch {
          if (this.registration === registration) this.clear();
          return reject();
        }
      } else if (this.options.watchBinding) {
        const revoked = () => { if (this.registration === registration) this.clear(); };
        try {
          await this.options.watchBinding(scope, registration.stop.signal, revoked);
          await this.authorize(registration, AbortSignal.any([signal, registration.stop.signal]), true);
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

  private async authorize(r: Registration, signal: AbortSignal = r.stop.signal, bypassCache = false): Promise<void> {
    if (this.current(r) && !signal.aborted) {
      const hostScoped = isHostScopedStockBinding(r.scope);
      const scope = hostScoped
        ? (this.options.resolveHostBinding
            ? await this.options.resolveHostBinding(r.context, signal, { bypassCache }).catch(() => null)
            : null)
        : await this.options.resolveBinding(
            r.context,
            r.scope.threadId,
            signal,
            bypassCache ? { bypassCache: true } : undefined,
          ).catch(() => null);
      if (
        scope &&
        sameStockBinding(scope, r.scope) &&
        (hostScoped ? isAdmittedHostScopedStockBinding(scope) : !isHostScopedStockBinding(scope)) &&
        this.current(r) &&
        !signal.aborted
      ) return;
    }
    if (this.registration === r && (!signal.aborted || !this.current(r))) this.clear();
    return reject();
  }

  private async authorizeSettings(r: Registration, write: boolean, signal: AbortSignal) {
    if (isHostScopedStockBinding(r.scope) && !isAdmittedHostScopedStockBinding(r.scope)) return reject();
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

  // Read authority for scheduledTasks.subscribe and fresh authority checks for narrow remote
  // pause/delete writes. A session with settings authority uses it unchanged and its refusal is
  // final. Any other session needs the narrow schedule authorizer, which returns provider ids and
  // nothing else: it never sets settingsFingerprint, so it cannot move the monitor onto the
  // settings path or admit a config, settings or provider read.
  private async authorizeSchedules(
    r: Registration,
    signal: AbortSignal,
    options?: { readonly bypassCache?: boolean },
  ): Promise<SettingsAccess> {
    if (isHostScopedStockBinding(r.scope) || !r.scope.keyId || !this.current(r) || signal.aborted) return reject();
    if (this.options.authorizeSettings) return this.authorizeSettings(r, false, signal);
    const read = this.options.authorizeScheduleRead;
    if (!read) return reject();
    const bypassCache = options?.bypassCache === true;
    const cached = bypassCache ? undefined : r.scheduleRead;
    const age = cached ? this.now() - cached.at : -1;
    if (cached && age >= 0 && age < SCHEDULE_READ_TTL) return { allowedProviders: cached.allowedProviders };
    r.scheduleRead = undefined;
    const access = await read(r.context, r.scope, signal).catch(() => null);
    const granted = access?.allowedProviders;
    if (!Array.isArray(granted) || !this.current(r) || signal.aborted) {
      r.scheduleRead = undefined;
      return reject();
    }
    const admitted = r.scope.allowedProviders;
    const allowedProviders = granted.filter((provider): provider is string =>
      typeof provider === "string" && (!admitted || admitted.includes(provider)));
    if (!bypassCache) {
      r.scheduleRead = { at: this.now(), allowedProviders };
    }
    return { allowedProviders };
  }

  registrationSignal(): AbortSignal {
    return this.registration?.stop.signal ?? AbortSignal.abort();
  }

  connectorAuthorization() {
    const r = this.registration;
    if (!r || isHostScopedStockBinding(r.scope)) {
      return {
        signal: AbortSignal.abort(),
        verify: async (): Promise<void> => reject(),
      };
    }
    return {
      signal: r.stop.signal,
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

  private resolveMonitorIntervalMs(): number {
    const raw = typeof this.options.monitorIntervalMs === "function"
      ? this.options.monitorIntervalMs()
      : this.options.monitorIntervalMs;
    if (typeof raw === "number" && Number.isFinite(raw)) {
      return Math.min(MAX_CHECK_INTERVAL, Math.max(MIN_CHECK_INTERVAL, Math.floor(raw)));
    }
    return CHECK_INTERVAL;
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
    const interval = this.resolveMonitorIntervalMs();
    this.scheduledMonitorMs = interval;
    clearTimeout(this.timer);
    this.timer = setTimeout(() => void tick(), interval);
    this.timer.unref();
  }

  clear(reconnect = false): void {
    ++this.admission;
    this.admitting?.stop.abort();
    this.admitting = undefined;
    const r = this.registration;
    this.registration = null;
    clearTimeout(this.timer);
    this.scheduledMonitorMs = 0;
    this.resources.clear();
    this.uploads.clear();
    if (!r) return;
    r.stop.abort();
    r.attachments.clear();
    r.familyRevision++;
    r.familyThreadIds.clear();
    r.cursors.clear();
    r.prCursors.clear();
    r.keybindings = [];
    r.providerOverrides = undefined;
    r.scheduleRead = undefined;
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

  private scopeContext(r: Registration): StockScopeContext {
    const engineEnvironmentId = r.scope.engineId === "local" ? r.lease.engineEnvironmentId : r.scope.engineId;
    return {
      environmentId: r.environmentId,
      ...(typeof engineEnvironmentId === "string" && engineEnvironmentId ? { engineEnvironmentId } : {}),
      admittedFamilyIds: r.familyThreadIds,
      ...(this.providerSetupAdmitted(r) ? { withholdConnectorSignIn: true } : {}),
      canonicalizePath: (path) => {
        try {
          return realpathSync(path);
        } catch {
          return null;
        }
      },
    };
  }

  private mintPrCursor(
    r: Registration,
    rawKey: string,
    rawValue: string,
  ): { readonly key: string; readonly value: string } | null {
    if (!rawKey || !rawValue || rawKey.length > 256 || rawValue.length > 4096) return null;
    for (const [opaqueValue, entry] of r.prCursors) {
      if (entry.rawKey === rawKey && entry.rawValue === rawValue) {
        return { key: rawKey, value: opaqueValue };
      }
    }
    if (r.prCursors.size >= MAX_PR_CURSORS) {
      r.prCursors.delete(r.prCursors.keys().next().value!);
    }
    const opaqueValue = randomUUID();
    r.prCursors.set(opaqueValue, { rawKey, rawValue });
    return { key: rawKey, value: opaqueValue };
  }

  private resolvePrCursor(
    r: Registration,
    key: string,
    opaqueValue: string,
  ): { readonly key: string; readonly value: string } | null {
    const entry = r.prCursors.get(opaqueValue);
    if (!entry || entry.rawKey !== key) return null;
    return { key: entry.rawKey, value: entry.rawValue };
  }

  private invalidateFamilyToRoot(r: Registration): void {
    if (isHostScopedStockBinding(r.scope)) return;
    r.familyRevision++;
    r.familyThreadIds.clear();
    r.familyThreadIds.add(r.scope.threadId);
  }

  private syncFamilyThreadIds(r: Registration, ids: Iterable<string>, replace = false): void {
    if (isHostScopedStockBinding(r.scope) || !isLocalOwnerStockScope(r.scope)) return;
    if (replace) {
      r.familyRevision++;
      r.familyThreadIds.clear();
    }
    r.familyThreadIds.add(r.scope.threadId);
    for (const id of ids) {
      if (r.familyThreadIds.size >= 128) break;
      if (typeof id === "string" && STOCK_THREAD_ID.test(id)) {
        r.familyThreadIds.add(id);
      }
    }
  }

  private syncFamilyFromShell(r: Registration, shell: StockRecord | null, replace = false): void {
    if (!shell || isHostScopedStockBinding(r.scope) || !isLocalOwnerStockScope(r.scope)) return;
    const ids: string[] = [];
    for (const list of [shell.threads, shell.archivedThreads]) {
      if (!Array.isArray(list)) continue;
      for (const entry of list) {
        const tid = stockRecord(entry)?.id;
        if (typeof tid === "string") ids.push(tid);
      }
    }
    this.syncFamilyThreadIds(r, ids, replace);
  }

  private containsRegisteredSecret(r: Registration, value: unknown): boolean {
    if (r.secretValues.size === 0) return false;
    const needles: string[] = [];
    for (const secret of r.secretValues) {
      if (!secret) continue;
      needles.push(secret);
      const encoded = encodeURIComponent(secret);
      if (encoded !== secret) needles.push(encoded);
    }
    if (needles.length === 0) return false;
    const hasSecret = (text: string): boolean => needles.some((needle) => text.includes(needle));
    const walk = (node: unknown, depth: number): boolean => {
      if (depth > 32 || node === null || node === undefined) return false;
      if (typeof node === "string") return hasSecret(node);
      if (Array.isArray(node)) return node.some((item) => walk(item, depth + 1));
      if (typeof node === "object") {
        for (const [key, entry] of Object.entries(node as Record<string, unknown>)) {
          if (hasSecret(key) || walk(entry, depth + 1)) return true;
        }
      }
      return false;
    };
    return walk(value, 0);
  }

  private rememberSecretValues(r: Registration, candidates: readonly string[]): boolean {
    const toAdd = [...new Set(candidates)].filter((value) => value.length > 0 && !r.secretValues.has(value));
    if (r.secretValues.size + toAdd.length > MAX_SECRET_VALUES) {
      return false;
    }
    for (const value of toAdd) {
      r.secretValues.add(value);
    }
    return true;
  }

  private rememberSubmittedSecrets(r: Registration, payload: StockRecord): boolean {
    const answer = stockRecord(payload.answer);
    if (!answer) return false;
    if (answer.type === "decline") return true;
    if (answer.type !== "save") return false;
    const candidates: string[] = [];
    if (typeof answer.secret === "string") {
      if (answer.secret.length === 0) return false;
      candidates.push(answer.secret);
    } else {
      const values = stockRecord(answer.values);
      if (!values) return false;
      const entries = Object.values(values);
      if (entries.length === 0) return false;
      for (const value of entries) {
        if (typeof value !== "string" || value.length === 0) return false;
        candidates.push(value);
      }
    }
    return this.rememberSecretValues(r, candidates);
  }

  private rememberSubmittedProviderCredentials(r: Registration, input: StockProviderSetupInput): boolean {
    if (input.method !== "provider.auth.respond") return true;
    const response = stockRecord(input.payload.response);
    if (response?.type !== "credentials") return true;
    const values = stockRecord(response.values);
    if (!values) return false;
    const candidates = Object.values(values).filter((value): value is string => typeof value === "string" && value.length > 0);
    return this.rememberSecretValues(r, candidates);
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
    const capturedFamilyRevision = r.familyRevision;
    const task = this.begin(r, safeId(input.id));
    try {
      await this.authorize(r, task.signal);
      const hostScoped = isHostScopedStockBinding(r.scope);
      if (hostScoped && request.route === "GET /api/orchestration/shell") {
        task.signal.throwIfAborted();
        return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify(STOCK_HOST_EMPTY_SHELL) };
      }
      const query = new URLSearchParams();
      if (request.route.endsWith("/history")) {
        if (hostScoped) return reject();
        const cursor = r.cursors.get(request.query.get("cursor") ?? "");
        if (!cursor) return reject();
        query.set("cursor", cursor);
      }
      const sessionWantsSettingsWrite =
        !hostScoped &&
        r.scope.canWrite &&
        r.scope.role !== "viewer" &&
        Boolean(r.scope.keyId) &&
        Boolean(this.options.authorizeSettings) &&
        Boolean(this.options.writeProviderOverride);
      const sessionWantsProviderSetup =
        hostScoped
          ? this.providerSetupAdmitted(r)
          : r.scope.canWrite && r.scope.role !== "viewer" && this.providerSetupAdmitted(r);
      let settingsStop: AbortController | null = null;
      let settingsAccessConsumed = false;
      const settingsAccessPromise =
        request.route === "GET /api/auth/session" && (sessionWantsSettingsWrite || sessionWantsProviderSetup)
          ? (() => {
              settingsStop = new AbortController();
              return this.authorizeSettings(r, true, AbortSignal.any([task.signal, settingsStop.signal])).catch(() => null);
            })()
          : null;
      let response: Response;
      try {
        response = await this.network(r, request.path + (query.size ? "?" + query : ""), "GET", task.signal);
      } catch (err) {
        settingsStop?.abort();
        throw err;
      }
      this.rememberCookies(r, response.headers);
      const body = await parseJson(response);
      const clean = (value: unknown) => this.clean(r, value);
      let data: unknown;
      if (request.route === "GET /api/auth/session") {
        const scopes = Array.isArray(body.permissions) ? body.permissions : body.scopes;
        if (body.authenticated !== true || !Array.isArray(scopes) || !scopes.includes("orchestration:read")) {
          settingsStop?.abort();
          return reject();
        }
        const allowed = ["orchestration:read"];
        if (hostScoped) {
          if (this.providerSetupAdmitted(r)) {
            settingsAccessConsumed = true;
            const access = settingsAccessPromise ? await settingsAccessPromise : null;
            // The upstream policy schema cannot say "no driver", so an empty allowlist withholds the scopes.
            if (access && this.providerSetupAdmitted(r) && stockAllowedProviderDrivers(access.allowedProviders).length > 0) {
              allowed.push("settings:write");
              allowed.push(STOCK_PROVIDERS_MANAGE_SCOPE);
            }
          }
        } else {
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
            if (sessionWantsSettingsWrite || sessionWantsProviderSetup) {
              settingsAccessConsumed = true;
              const access = settingsAccessPromise ? await settingsAccessPromise : null;
              if (access) {
                if (sessionWantsSettingsWrite) {
                  allowed.push("settings:write");
                }
                // The upstream policy schema cannot say "no driver", so an empty allowlist withholds the scope.
                if (
                  sessionWantsProviderSetup &&
                  this.providerSetupAdmitted(r) &&
                  stockAllowedProviderDrivers(access.allowedProviders).length > 0
                ) {
                  allowed.push(STOCK_PROVIDERS_MANAGE_SCOPE);
                }
              }
            }
          }
        }
        if (!settingsAccessConsumed) settingsStop?.abort();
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
        const fleetUpdate = this.fleetHostUpdateMetadata(r);
        data = {
          environmentId: r.environmentId, label: this.options.label ?? "Local",
          serverVersion: fleetUpdate ? fleetUpdate.cliVersion : clean(body.serverVersion),
          platform: { os: clean(platform?.os), arch: clean(platform?.arch) },
          orchestrationProtocolVersion: 2,
          capabilities: {
            ...this.capabilities(r, body.capabilities),
            ...(fleetUpdate?.eligible ? { serverSelfUpdate: "boot-service" } : {}),
          },
        };
      } else if (hostScoped) {
        return reject();
      } else if (request.route === "GET /api/orchestration/shell") {
        if (r.familyRevision !== capturedFamilyRevision) return reject();
        const shell = scopedShell(body, r.scope, clean, this.scopeContext(r));
        if (!shell) return reject();
        data = shell;
      } else if (request.route.endsWith("/history")) {
        data = {
          snapshotSequence: 0, items: scopedHistoryItems(body.items, r.scope, clean, this.scopeContext(r)),
          nextCursor: this.cursor(r, body.nextCursor), hasMoreHistory: body.hasMoreHistory === true,
        };
      } else {
        const projection = scopedProjection(body.projection, r.scope, clean, this.scopeContext(r));
        if (!projection) return reject();
        data = { snapshotSequence: 0, projection, historyCursor: this.cursor(r, body.historyCursor),
          hasMoreHistory: body.hasMoreHistory === true, latestLocalTurnOrdinal: null };
      }
      await this.authorize(r, task.signal);
      task.signal.throwIfAborted();
      if (!data) return reject();
      if (request.route === "GET /api/orchestration/shell") {
        if (r.familyRevision !== capturedFamilyRevision) return reject();
        this.syncFamilyFromShell(r, stockRecord(data), true);
      }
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
    if (isHostScopedStockBinding(r.scope)) return;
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
      const socket: ActiveSocket = {
        network, requests: new Map(), setup: new Map(), syntheticShells: new Map(),
        tails: new Map(), queued: 0, inFlightRequests: 0, pendingFamilyInvalidations: 0, open: false, lastId: -1n,
      };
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
        if (typeof message.data !== "string" || Buffer.byteLength(message.data) > STOCK_MAX_FRAME * 8) {
          return this.close(r, id);
        }
        let decoded: unknown;
        try {
          decoded = JSON.parse(message.data);
        } catch {
          return this.close(r, id);
        }
        const items = Array.isArray(decoded) ? decoded : [decoded];
        if (items.length > 128) return this.close(r, id);
        if (items.length === 0) return;
        if (socket.queued + items.length > MAX_QUEUED_FRAMES) return this.close(r, id);
        for (const item of items) {
          const single = stockRecord(item);
          const parsedId = single ? parseRpcWireId(single.requestId) : null;
          const activeReq = parsedId ? socket.requests.get(parsedId.key) : undefined;
          // Synchronously bump familyRevision on ingress for shell membership invalidations so
          // in-flight HTTP shell / getThreadFamily rebuilds immediately see the revision change,
          // and track pendingFamilyInvalidations so closing the source socket before receive()
          // finishes immediately resets familyThreadIds to root instead of dropping the removal.
          let hasFamilyInvalidation = false;
          if (
            activeReq?.method === "orchestration.subscribeShell" &&
            isLocalOwnerStockScope(r.scope) &&
            single?._tag === "Chunk" &&
            Array.isArray(single.values)
          ) {
            for (const row of single.values) {
              const rawEvent = stockRecord(row);
              if (!rawEvent) continue;
              if (
                (rawEvent.kind === "project.removed" && rawEvent.projectId === r.scope.projectId) ||
                (rawEvent.kind === "thread.removed" &&
                  typeof rawEvent.threadId === "string" &&
                  rawEvent.threadId !== r.scope.threadId) ||
                (rawEvent.kind === "thread.updated" &&
                  typeof stockRecord(rawEvent.thread)?.id === "string" &&
                  stockRecord(rawEvent.thread)!.id !== r.scope.threadId)
              ) {
                r.familyRevision++;
                hasFamilyInvalidation = true;
              }
            }
          }
          // Order all family-membership writers and dependent readers (subscribeShell, getThreadFamily,
          // getThreadProjection, getTurnItem, subscribeThread, pullRequests.*) on one registration-wide
          // FIFO lane (`r.familyTail`) so an earlier removal on ANY socket can never be overtaken by a
          // concurrent socket or lane observing stale `r.familyThreadIds`.
          const isFamilyLane =
            activeReq !== undefined &&
            (FAMILY_ORDERED_RECEIVE_METHODS.has(activeReq.method) || activeReq.method.startsWith("pullRequests."));
          socket.queued++;
          if (hasFamilyInvalidation) socket.pendingFamilyInvalidations++;
          if (isFamilyLane) {
            const prev = r.familyTail;
            const next = prev
              .then(() => {
                if (r.sockets.get(id) !== socket) {
                  if (hasFamilyInvalidation) this.invalidateFamilyToRoot(r);
                  return;
                }
                return this.receive(r, id, socket, item, hasFamilyInvalidation);
              })
              .catch(() => {
                if (hasFamilyInvalidation) this.invalidateFamilyToRoot(r);
                this.close(r, id);
              })
              .finally(() => {
                if (hasFamilyInvalidation) {
                  socket.pendingFamilyInvalidations = Math.max(0, socket.pendingFamilyInvalidations - 1);
                }
                socket.queued--;
              });
            r.familyTail = next.catch(() => {});
          } else {
            const lane = parsedId ? parsedId.key : "ctrl";
            const prev = socket.tails.get(lane) ?? Promise.resolve();
            const next = prev
              .then(() => this.receive(r, id, socket, item))
              .catch(() => this.close(r, id))
              .finally(() => {
                socket.queued--;
                if (socket.tails.get(lane) === next) {
                  socket.tails.delete(lane);
                }
              });
            socket.tails.set(lane, next);
          }
        }
      });
      return { id };
    } finally {
      task.end();
    }
  }

  async send(event: StockCaller, raw: unknown) {
    const { r, input } = this.ref(event, raw);
    const capturedFamilyRevision = r.familyRevision;
    const id = safeId(input.id);
    const socket = r.sockets.get(id);
    if (!socket?.open || typeof input.frame !== "string" || Buffer.byteLength(input.frame) > STOCK_MAX_FRAME) return reject();
    const frame = stockRecord(JSON.parse(input.frame));
    if (!frame) return reject();
    const task = this.begin(r, randomUUID());
    const writeRpc =
      frame._tag === "Request" &&
      typeof frame.tag === "string" &&
      (() => {
        const disposition = stockDisposition("rpc", frame.tag);
        return (
          disposition === "scoped_write" ||
          disposition === "local_owner_write" ||
          disposition === "local_owner_stream"
        );
      })();
    let parsedRequest: { readonly key: string; readonly wire: RpcWireId; readonly numeric: bigint } | null = null;
    try {
      if (frame._tag === "Request") {
        const parsedId = parseRpcWireId(frame.id);
        if (!parsedId || parsedId.numeric <= socket.lastId ||
            socket.requests.size + socket.inFlightRequests >= MAX_ACTIVE || typeof frame.tag !== "string" ||
            !validRendererHeaders(frame.headers)) return reject();
        parsedRequest = parsedId;
        socket.lastId = parsedId.numeric;
        socket.inFlightRequests++;
      }
      await this.authorize(r, task.signal, writeRpc);
      if (r.sockets.get(id) !== socket) return reject();
      if (frame._tag === "Ping") {
        socket.network.send('{"_tag":"Ping"}');
      } else if (frame._tag === "Request" && parsedRequest && typeof frame.tag === "string") {
        const requestKey = parsedRequest.key;
        const requestId = parsedRequest.wire;
        if (frame.tag === "orchestration.dispatchCommand") {
          if (isHostScopedStockBinding(r.scope)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          const write = this.options.dispatchCommand;
          const input = stockRecord(frame.payload);
          const ceiling = r.scope.runtimeCeiling;
          const allowedProviders = r.scope.allowedProviders ?? (r.scope.provider ? [r.scope.provider] : undefined);
          const command = write && ceiling && r.scope.canWrite && r.scope.role !== "viewer" &&
            typeof input?.type === "string" && stockDisposition("event", `orchestrationV2.ts:${input.type}`) === "scoped_write"
            ? stockCommand(input, r.scope.threadId, ceiling, (attachment) => r.attachments.has(attachment), {
                ...(allowedProviders ? { allowedProviders } : {}),
                allowAcceptAlways: r.scope.allowAcceptAlways === true,
                localOwner: isLocalOwnerStockScope(r.scope),
              })
            : null;
          try {
            if (!write || !command) {
              return this.failedRpc(r, id, requestId, frame.tag,
                write && r.scope.canWrite && r.scope.role !== "viewer" ? "invalid_input" : "unavailable");
            }
            const result = await write(r.scope, command, task.signal);
            await this.authorize(r, task.signal, true);
            if (r.sockets.get(id) === socket) {
              this.finishRpc(r, id, requestId, { sequence: result.sequence === 0 ? 0 : 1 });
            }
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, frame.tag, "write_failed");
          }
          return;
        }
        if ((frame.tag === "server.upsertKeybinding" || frame.tag === "server.removeKeybinding") &&
            stockDisposition("rpc", frame.tag) === "scoped_write") {
          if (isHostScopedStockBinding(r.scope)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          try {
            await this.authorizeSettings(r, true, task.signal);
            if (r.sockets.get(id) !== socket) return;
            const keybindings = this.options.keybindings?.edit(r.keybindings, frame.tag, frame.payload);
            if (!keybindings) return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
            const { keybindings: resolved, issues } = this.keybindingsResult(keybindings);
            const value = this.clean(r, { keybindings: resolved, issues, overridesOnly: true });
            if (!value || JSON.stringify(resolved) !== JSON.stringify(stockRecord(value)?.keybindings)) {
              return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
            }
            r.keybindings = keybindings;
            this.finishRpc(r, id, requestId, value);
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
          }
          return;
        }
        if (frame.tag === "server.updateSettings" && stockDisposition("rpc", frame.tag) === "scoped_write") {
          try {
            const hostEdit = stockHostProviderSettingsUpdate(frame.payload);
            if (hostEdit) {
              const configure = this.options.providerSetup?.configureProvider;
              if (!configure || !this.providerSetupAdmitted(r)) {
                return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
              }
              const access = await this.authorizeSettings(r, true, task.signal);
              if (
                r.sockets.get(id) !== socket ||
                !this.providerSetupAdmitted(r) ||
                !access.allowedProviders.includes(hostEdit.instanceId) ||
                !stockAllowedProviderDrivers(access.allowedProviders).includes(hostEdit.instanceId)
              ) {
                return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
              }
              await configure(r.context, r.scope, hostEdit, task.signal);
              const live = await this.authorizeSettings(r, true, task.signal);
              if (r.sockets.get(id) !== socket) return;
              if (
                !this.providerSetupAdmitted(r) ||
                !live.allowedProviders.includes(hostEdit.instanceId) ||
                !stockAllowedProviderDrivers(live.allowedProviders).includes(hostEdit.instanceId)
              ) {
                return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
              }
              const result = this.settings(
                r,
                isHostScopedStockBinding(r.scope) || live.projectSettingsAllowed === false ? [] : live.allowedProviders,
              );
              if (this.containsRegisteredSecret(r, result)) {
                return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
              }
              this.finishRpc(r, id, requestId, result);
              return;
            }
            if (isHostScopedStockBinding(r.scope)) {
              return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
            }
            const write = this.options.writeProviderOverride;
            const edit = r.providerOverrides && stockProviderOverride(frame.payload, r.scope.projectId, r.providerOverrides);
            if (!write || !edit) return this.failedRpc(r, id, requestId, frame.tag, write ? "invalid_input" : "unavailable");
            const access = await this.authorizeSettings(r, true, task.signal);
            if (access.projectSettingsAllowed === false || !access.allowedProviders.includes(edit.provider) || r.sockets.get(id) !== socket) return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
            await write(r.context, r.scope, edit.provider, edit.enabled, task.signal);
            const live = await this.authorizeSettings(r, true, task.signal);
            if (r.sockets.get(id) !== socket) return;
            if (live.projectSettingsAllowed === false || !live.allowedProviders.includes(edit.provider)) return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
            const next = { ...r.providerOverrides };
            if (edit.enabled === null) delete next[edit.provider];
            else next[edit.provider] = { enabled: edit.enabled };
            r.providerOverrides = next;
            this.finishRpc(r, id, requestId, this.settings(r, live.allowedProviders));
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, frame.tag, "write_failed");
          }
          return;
        }
        const setupDisposition = stockDisposition("rpc", frame.tag);
        if (setupDisposition === "local_owner_write" || setupDisposition === "local_owner_stream") {
          // Installs and updates outlive this turn's deadline, so the request runs on its own signal.
          void this.providerSetupRequest(r, id, socket, requestKey, requestId, frame.tag, frame.payload, setupDisposition);
          return;
        }
        if (frame.tag.startsWith("scheduledTasks.") && stockDisposition("rpc", frame.tag) === "scoped_write") {
          if (isHostScopedStockBinding(r.scope)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          try {
            if (!r.scope.canWrite || (r.scope.role !== "owner" && r.scope.role !== "admin") || !r.scope.keyId) {
              return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
            }
            const localOwner = isLocalOwnerStockScope(r.scope);
            if (this.options.authorizeSettings) {
              const input = stockScheduleWrite(frame.tag, frame.payload, { localOwner });
              const write = this.options.writeSchedule;
              if (!input || !write) return this.failedRpc(r, id, requestId, frame.tag, write ? "invalid_input" : "unavailable");
              const beforeLive = await this.authorizeSettings(r, true, task.signal);
              if (r.sockets.get(id) !== socket) return;
              if (frame.tag === "scheduledTasks.upsert") {
                const ceiling = r.scope.runtimeCeiling ?? "approval-required";
                if (!stockScheduleTarget(input, r.scope.projectId, r.scope.threadId, beforeLive.allowedProviders) ||
                    !isRuntimeMode(input.runtimeMode) ||
                    minRuntimeMode(input.runtimeMode, ceiling) !== input.runtimeMode) {
                  return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
                }
              }
              const result = await write(r.context, r.scope, frame.tag, input, task.signal);
              const live = await this.authorizeSettings(r, true, task.signal);
              if (r.sockets.get(id) !== socket) return;
              if (frame.tag === "scheduledTasks.delete") {
                const value = result.id === input.id && this.clean(r, { id: result.id });
                if (!value) return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
                this.finishRpc(r, id, requestId, value);
                return;
              }
              const tasks = this.schedules(r, { tasks: [result.task] }, live.allowedProviders)?.tasks;
              const taskRow = Array.isArray(tasks) ? stockRecord(tasks[0]) : undefined;
              if (!taskRow || (typeof input.id === "string" && taskRow.id !== input.id) ||
                  (frame.tag !== "scheduledTasks.runNow" && input.enabled === false && taskRow.enabled !== false) ||
                  (frame.tag !== "scheduledTasks.runNow" && input.enabled === true && taskRow.enabled !== true)) {
                return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
              }
              this.finishRpc(r, id, requestId, { task: taskRow });
              return;
            }
            const writeRemote = this.options.writeRemoteSchedule;
            const rawPayload = stockRecord(frame.payload);
            const remoteMethod =
              frame.tag === "scheduledTasks.delete"
                ? "scheduledTasks.delete" as const
                : frame.tag === "scheduledTasks.setEnabled" && rawPayload?.enabled !== true
                  ? "scheduledTasks.setEnabled" as const
                  : null;
            if (localOwner || !writeRemote || !remoteMethod) {
              return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
            }
            const input = stockScheduleWrite(remoteMethod, frame.payload, { localOwner: false });
            if (!input || (remoteMethod === "scheduledTasks.setEnabled" && input.enabled !== false)) {
              return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
            }
            await this.authorizeSchedules(r, task.signal, { bypassCache: true });
            if (r.sockets.get(id) !== socket) return;
            const result = await writeRemote(r.context, r.scope, remoteMethod, input, task.signal);
            const live = await this.authorizeSchedules(r, task.signal, { bypassCache: true });
            if (r.sockets.get(id) !== socket) return;
            if (remoteMethod === "scheduledTasks.delete") {
              const value = result.id === input.id && this.clean(r, { id: result.id });
              if (!value) return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
              this.finishRpc(r, id, requestId, value);
              return;
            }
            const tasks = this.schedules(r, { tasks: [result.task] }, live.allowedProviders)?.tasks;
            const taskRow = Array.isArray(tasks) ? stockRecord(tasks[0]) : undefined;
            if (!taskRow || taskRow.id !== input.id || taskRow.enabled !== false) {
              return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
            }
            this.finishRpc(r, id, requestId, { task: taskRow });
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, frame.tag, "write_failed");
          }
          return;
        }
        if (frame.tag === "scheduledTasks.subscribe") {
          if (isHostScopedStockBinding(r.scope)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          try {
            await this.authorizeSchedules(r, task.signal);
            if (r.sockets.get(id) !== socket) return;
          } catch {
            return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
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
            (key, value) => this.resolvePrCursor(r, key, value),
          );
        if (!payload) {
          this.failedRpc(r, id, requestId, frame.tag, isHostScopedStockBinding(r.scope) ? "unavailable" : "invalid_input");
          return;
        }
        if (isHostScopedStockBinding(r.scope)) {
          if (frame.tag === "orchestration.subscribeShell") {
            if (socket.syntheticShells.size >= MAX_ACTIVE || socket.syntheticShells.has(requestKey)) {
              this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
              return;
            }
            socket.syntheticShells.set(requestKey, { pendingAcks: 1 });
            this.emit(r, {
              id,
              kind: "message",
              frame: JSON.stringify({
                _tag: "Chunk",
                requestId,
                values: [
                  { kind: "snapshot", snapshot: STOCK_HOST_EMPTY_SHELL },
                  { kind: "synchronized", throughSequence: 0 },
                ],
              }),
            });
            return;
          }
          if (!HOST_SCOPED_ENGINE_RPC_METHODS.has(frame.tag)) {
            this.failedRpc(r, id, requestId, frame.tag, "unavailable");
            return;
          }
        }
        if (frame.tag === "secrets.answerRequest" && !this.rememberSubmittedSecrets(r, payload)) {
          this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
          return;
        }
        if (frame.tag === "orchestration.searchThread") {
          const value = await this.search(r, payload, task.signal);
          if (r.sockets.get(id) === socket) this.finishRpc(r, id, requestId, value);
          return;
        }
        socket.requests.set(requestKey, {
          wireId: requestId, method: frame.tag, payload, familyRevision: capturedFamilyRevision, pendingAcks: 0, sequence: 0,
        });
        socket.network.send(JSON.stringify({ _tag: "Request", id: requestId, tag: frame.tag, payload, headers: [] }));
      } else if (frame._tag === "Ack" || frame._tag === "Interrupt") {
        const parsedId = parseRpcWireId(frame.requestId);
        if (!parsedId) return reject();
        const syntheticShell = socket.syntheticShells.get(parsedId.key);
        if (syntheticShell) {
          if (frame._tag === "Interrupt") {
            socket.syntheticShells.delete(parsedId.key);
          } else if (syntheticShell.pendingAcks > 0) {
            syntheticShell.pendingAcks--;
          }
          return;
        }
        const setup = socket.setup.get(parsedId.key);
        if (setup) {
          // Provider setup never reaches the lease socket, so its flow control ends here.
          if (frame._tag === "Interrupt") {
            socket.setup.delete(parsedId.key);
            setup.stop.abort();
          } else if (setup.pendingAcks > 0) {
            setup.pendingAcks--;
            setup.flush?.();
          }
          return;
        }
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
      if (parsedRequest) socket.inFlightRequests = Math.max(0, socket.inFlightRequests - 1);
      task.end();
    }
  }

  private async search(r: Registration, input: StockRecord, signal: AbortSignal) {
    const response = await this.network(r, stockThreadPath(r.scope.threadId) + "/bounded", "GET", signal);
    this.rememberCookies(r, response.headers);
    const body = await parseJson(response);
    const projection = scopedProjection(body.projection, r.scope, (value) => this.clean(r, value), this.scopeContext(r));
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

  // The renderer always gets the same generic failure. The method and reason go to host diagnostics only.
  private failedRpc(r: Registration, id: string, requestId: RpcWireId, method: string, reason: StockDenialReason) {
    this.denied(method, reason);
    this.emit(r, { id, kind: "message", frame: JSON.stringify({
      _tag: "Exit", requestId, exit: { _tag: "Failure", cause: [{
        _tag: "Die", defect: "Scoped operation unavailable.",
      }] },
    }) });
  }

  private denied(method: string, reason: StockDenialReason): void {
    const report = this.options.onDenied;
    if (!report) return;
    // The renderer chooses the tag, so only a name the pinned inventory lists is passed on.
    const known = stockDisposition("rpc", method) !== "denied" || stockDisposition("subscription", method) !== "denied";
    try {
      report(known ? method : "unknown", reason);
    } catch {
      // Diagnostics never change the reply.
    }
  }

  /**
   * Whether this registration may run provider setup at all: the Desktop owner port and settings
   * authority are configured, and the binding is the local owner's own writable, paired seat. A
   * relayed session fails every clause. Live authority is checked separately around each await.
   */
  private providerSetupAdmitted(r: Registration): boolean {
    return Boolean(
      this.options.providerSetup &&
      this.options.authorizeSettings &&
      isLocalOwnerStockScope(r.scope) &&
      r.scope.canWrite === true &&
      r.scope.keyId &&
      (!isHostScopedStockBinding(r.scope) || isAdmittedHostScopedStockBinding(r.scope)),
    );
  }

  private recordProviderUpdateChecks(r: Registration, settings: StockRecord | null): void {
    if (typeof settings?.enableProviderUpdateChecks === "boolean") {
      r.providerUpdateChecks = settings.enableProviderUpdateChecks;
    }
  }

  private async providerSetupRequest(
    r: Registration, id: string, socket: ActiveSocket, requestKey: string, requestId: RpcWireId,
    method: string, rawPayload: unknown, disposition: "local_owner_write" | "local_owner_stream",
  ): Promise<void> {
    const port = this.options.providerSetup;
    const stream = disposition === "local_owner_stream";
    const input = stockProviderSetupInput(method, rawPayload);
    if (!port || !input || !this.providerSetupAdmitted(r) ||
        (stream ? !isStockProviderSetupStream(input.method) || stockDisposition("subscription", method) !== "local_owner_stream"
          : !isStockProviderSetupWrite(input.method)) ||
        socket.setup.size >= MAX_PROVIDER_SETUP_REQUESTS || socket.setup.has(requestKey) || socket.requests.has(requestKey)) {
      return this.failedRpc(r, id, requestId, method, !port || !this.providerSetupAdmitted(r) ? "unavailable" : "invalid_input");
    }
    const entry: ProviderSetupRequest = { stop: new AbortController(), pendingAcks: 0 };
    socket.setup.set(requestKey, entry);
    const signal = AbortSignal.any([
      r.stop.signal, entry.stop.signal, ...(stream ? [] : [AbortSignal.timeout(PROVIDER_SETUP_DEADLINE)]),
    ]);
    const live = () => !signal.aborted && this.current(r) && r.sockets.get(id) === socket && socket.setup.get(requestKey) === entry;
    // Write authority, the local owner binding and the provider allowlist are re-read around every await.
    const authorized = async () => {
      if (!live() || !this.providerSetupAdmitted(r)) return reject();
      const access = await this.authorizeSettings(r, true, AbortSignal.any([signal, AbortSignal.timeout(DEADLINE)]));
      if (!live() || !this.providerSetupAdmitted(r) || !access.allowedProviders.includes(input.provider) ||
          !stockAllowedProviderDrivers(access.allowedProviders).includes(input.provider)) return reject();
      return access;
    };
    const scrub = (text: string) => {
      const cleaned = this.clean(r, text);
      return typeof cleaned === "string" ? cleaned : null;
    };
    const project = (raw: unknown, allowedProviders: readonly string[]): {
      readonly value: StockRecord | null; readonly leaked: boolean;
    } => {
      let out: StockRecord | null;
      if (input.method === "server.updateProvider") {
        const providers = stockRecord(raw)?.providers;
        out = Array.isArray(providers) ? { providers: this.sanitizeProviders(r, providers, allowedProviders) } : null;
      } else {
        out = input.method.startsWith("provider.install.")
          ? sanitizeStockProviderInstallState(raw, input.provider, scrub)
          : sanitizeStockProviderAuthState(raw, input.provider, scrub);
      }
      if (!out) return { value: null, leaked: false };
      if (this.containsRegisteredSecret(r, out)) return { value: null, leaked: true };
      return { value: out, leaked: false };
    };
    const fail = (reason: StockDenialReason = "write_failed") => {
      if (socket.setup.get(requestKey) !== entry) return;
      socket.setup.delete(requestKey);
      entry.stop.abort();
      if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, method, reason);
    };
    try {
      await authorized();
      if (isStockProviderSetupWrite(input.method)) {
        if (!this.rememberSubmittedProviderCredentials(r, input)) return reject();
        const raw = await port.call(r.context, r.scope, input as StockProviderSetupInput<StockProviderSetupWrite>, signal);
        const access = await authorized();
        const projected = project(raw, access.allowedProviders);
        if (!projected.value || !live()) {
          fail(projected.leaked ? "filtered_output" : "write_failed");
          return;
        }
        socket.setup.delete(requestKey);
        this.finishRpc(r, id, requestId, projected.value);
        return;
      }
      // Each state replaces the last, so an unread one is dropped rather than queued.
      let latest: { readonly raw: unknown } | undefined;
      let pumping = false;
      const pump = async () => {
        if (pumping) return;
        pumping = true;
        try {
          while (latest && live() && entry.pendingAcks < MAX_PENDING_ACKS) {
            const { raw } = latest;
            latest = undefined;
            const access = await authorized();
            const projected = project(raw, access.allowedProviders);
            if (projected.leaked) {
              fail("filtered_output");
              return;
            }
            if (!projected.value) continue;
            entry.pendingAcks++;
            this.emit(r, { id, kind: "message", frame: JSON.stringify({ _tag: "Chunk", requestId, values: [projected.value] }) });
          }
        } catch {
          fail("unauthorized");
        } finally {
          pumping = false;
        }
      };
      entry.flush = () => { void pump(); };
      const unsubscribe = await port.subscribe(
        r.context, r.scope, input as StockProviderSetupInput<StockProviderSetupStream>, {
          onItem: (raw) => {
            if (!live()) return;
            latest = { raw };
            void pump();
          },
          onEnd: () => fail("engine_error"),
        }, signal,
      );
      const stop = () => { try { unsubscribe(); } catch { /* The owner session is already gone. */ } };
      if (signal.aborted) stop();
      else signal.addEventListener("abort", stop, { once: true });
      await authorized();
    } catch {
      fail("write_failed");
    }
  }

  private keybindingsResult(current: readonly StockKeybinding[]): StockRecord {
    return this.options.keybindings?.result(current) ?? { keybindings: [], keybindingsOverridesOnly: true, issues: [] };
  }

  private capabilities(r: Registration, raw: unknown): StockRecord {
    const capabilities = stockRecord(raw);
    if (isHostScopedStockBinding(r.scope)) {
      return {
        ...(capabilities?.modelCatalogRefresh === true ? { modelCatalogRefresh: true } : {}),
      };
    }
    const maxUploadBytes = stockRecord(capabilities?.fileAttachments)?.maxUploadBytes;
    const localOwner = isLocalOwnerStockScope(r.scope);
    const canWrite = r.scope.canWrite === true && r.scope.role !== "viewer";
    return {
      ...(capabilities?.threadStop === true ? { threadStop: true } : {}),
      ...(capabilities?.modelCatalogRefresh === true ? { modelCatalogRefresh: true } : {}),
      ...(canWrite && capabilities?.threadPinning === true ? { threadPinning: true } : {}),
      ...(canWrite && capabilities?.threadAutoSettleOptOut === true ? { threadAutoSettleOptOut: true } : {}),
      ...(r.scope.canWrite ? { attachmentUploads: true } : {}),
      ...(r.scope.canWrite && typeof maxUploadBytes === "number" && Number.isSafeInteger(maxUploadBytes) && maxUploadBytes > 0
        ? { fileAttachments: { maxUploadBytes: Math.min(maxUploadBytes, MAX_UPLOAD_BYTES) } } : {}),
      ...(localOwner && capabilities?.pullRequests === true ? { pullRequests: true } : {}),
      ...(localOwner && capabilities?.pullRequestChecks === true ? { pullRequestChecks: true } : {}),
      ...(localOwner && capabilities?.threadPullRequests === true ? { threadPullRequests: true } : {}),
      ...(localOwner && r.scope.canWrite && capabilities?.threadPullRequestWatch === true
        ? { threadPullRequestWatch: true } : {}),
      ...(localOwner && capabilities?.linkedThreadRefreshes === true ? { linkedThreadRefreshes: true } : {}),
      ...(localOwner && capabilities?.shellThreadFamilies === true ? { shellThreadFamilies: true } : {}),
      ...(localOwner && r.scope.canWrite && capabilities?.oneTimeSchedules === true ? { oneTimeSchedules: true } : {}),
      ...(localOwner && r.scope.canWrite && capabilities?.scheduledTaskThreadModes === true
        ? { scheduledTaskThreadModes: true } : {}),
    };
  }

  private settings(r: Registration, providerIds: readonly string[] = []): StockRecord {
    const providers = isHostScopedStockBinding(r.scope)
      ? {}
      : Object.fromEntries(Object.entries(r.providerOverrides ?? {}).filter(([id]) => providerIds.includes(id)));
    return {
      defaultRuntimeMode: r.scope.runtimeCeiling ?? "approval-required",
      enableAgentBrowserAccess: false, enablePreviewTunnel: false,
      // Only the local owner sees the engine's real flag. Everyone else is told checks are off.
      enableProviderUpdateChecks: this.providerSetupAdmitted(r) && r.providerUpdateChecks,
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

  /**
   * Projects provider snapshots field by field. With `delta`, a list the engine left out of a
   * `providerStatusDeltas` row stays left out, so the client keeps the one it already holds.
   */
  private sanitizeProviders(
    r: Registration, rawProviders: unknown, allowed?: readonly string[], delta = false,
  ): StockRecord[] {
    if (!Array.isArray(rawProviders)) return [];
    const effectiveAllowed = allowed ?? r.scope.allowedProviders;
    // Setup switches, version advisories and update state exist only for the local owner who may act on them.
    const manage = allowed !== undefined && this.providerSetupAdmitted(r) && stockAllowedProviderDrivers(allowed).length > 0;
    const scrub = (text: string) => {
      const cleaned = this.clean(r, text);
      return typeof cleaned === "string" ? cleaned : null;
    };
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
      const setup = manage ? sanitizeStockProviderSetup(provider.setup) : null;
      const versionAdvisory = manage ? sanitizeStockVersionAdvisory(provider.versionAdvisory, scrub) : null;
      const updateState = manage ? sanitizeStockUpdateState(provider.updateState, scrub) : null;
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
        ...(typeof provider.message === "string"
          ? { message: provider.message.replace(UPSTREAM_SETTINGS_BRAND_RE, "in CommonSwarm settings") }
          : {}),
        ...(typeof provider.availability === "string" ? { availability: provider.availability } : {}),
        ...(typeof provider.unavailableReason === "string"
          ? { unavailableReason: provider.unavailableReason.replace(UPSTREAM_SETTINGS_BRAND_RE, "in CommonSwarm settings") }
          : {}),
        auth: { status: auth?.status, ...(manage && typeof auth?.canLogout === "boolean" ? { canLogout: auth.canLogout } : {}) },
        ...(delta && !Array.isArray(provider.models) ? {} : { models }),
        ...(Array.isArray(provider.subProviders) ? { subProviders: provider.subProviders } : {}),
        ...(typeof provider.modelsRetained === "boolean" ? { modelsRetained: provider.modelsRetained } : {}),
        ...(typeof provider.modelsIncomplete === "boolean" ? { modelsIncomplete: provider.modelsIncomplete } : {}),
        ...(slashCommands.length || (delta && Array.isArray(provider.slashCommands)) ? { slashCommands } : {}),
        ...(skills.length || (delta && Array.isArray(provider.skills)) ? { skills } : {}),
        supportedRuntimeModes,
      }));
      if (!cleaned) return [];
      const safeAdvisory = versionAdvisory && !this.containsRegisteredSecret(r, versionAdvisory) ? versionAdvisory : null;
      const safeUpdate = updateState && !this.containsRegisteredSecret(r, updateState) ? updateState : null;
      // Added after the redactor: it removes strings it distrusts, and these shapes need their null keys.
      const row: StockRecord = {
        ...cleaned,
        ...(setup ? { setup } : {}),
        ...(safeAdvisory ? { versionAdvisory: safeAdvisory } : {}),
        ...(safeUpdate ? { updateState: safeUpdate } : {}),
      };
      if (this.containsRegisteredSecret(r, row)) return [];
      return [row];
    });
  }

  private fleetHostUpdateMetadata(r: Registration): { readonly cliVersion: string; readonly eligible: boolean } | null {
    if (isHostScopedStockBinding(r.scope) || isLocalOwnerStockScope(r.scope)) return null;
    if (r.scope.role !== "owner" || r.scope.canWrite !== true || !r.scope.keyId) return null;
    const raw = this.options.fleetHostUpdate?.();
    if (!raw || typeof raw.cliVersion !== "string") return null;
    const version = raw.cliVersion.trim();
    if (!/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/.test(version)) return null;
    return { cliVersion: version, eligible: raw.eligible === true };
  }

  private sanitizeServerConfigObject(
    r: Registration, config: StockRecord, allowed?: readonly string[], projectSettingsAllowed = true,
  ): StockRecord | null {
    const environment = stockRecord(config.environment);
    const platform = stockRecord(environment?.platform);
    if (!environment || !platform) return null;
    const hostScoped = isHostScopedStockBinding(r.scope);
    const allowProjectOverrides = !hostScoped && projectSettingsAllowed;
    const settingsProviders = allowProjectOverrides && allowed ? allowed : [];
    this.recordProviderUpdateChecks(r, stockRecord(config.settings));
    const managedPolicy = allowed && this.providerSetupAdmitted(r) ? stockManagedPolicySummary(allowed) : null;
    const providers = this.sanitizeProviders(r, config.providers, allowed);
    const profiles = stockRecord(config.modelCapabilityProfiles)
      ? stockRecord(this.clean(r, config.modelCapabilityProfiles))
      : null;
    const fleetUpdate = this.fleetHostUpdateMetadata(r);
    return {
      environment: {
        environmentId: r.environmentId, label: this.options.label ?? "Local",
        serverVersion: fleetUpdate ? fleetUpdate.cliVersion : this.clean(r, environment.serverVersion),
        platform: { os: this.clean(r, platform.os), arch: this.clean(r, platform.arch) },
        orchestrationProtocolVersion: 2, capabilities: {
          ...this.capabilities(r, environment.capabilities),
          ...(fleetUpdate?.eligible ? { serverSelfUpdate: "boot-service" } : {}),
          ...(allowProjectOverrides && allowed && stockRecord(environment.capabilities)?.projectProviderInstanceOverrides === true
            ? { projectProviderInstanceOverrides: true } : {}),
        },
      },
      auth: { policy: "desktop-managed-local", bootstrapMethods: [], sessionMethods: ["bearer-access-token"], sessionCookieName: "unused" },
      cwd: hostScoped ? "/" : (r.scope.workspaceRoot ?? "/"), keybindingsConfigPath: "/", ...this.keybindingsResult(r.keybindings),
      providers,
      ...(profiles ? { modelCapabilityProfiles: profiles } : {}),
      availableEditors: [],
      observability: { logsDirectoryPath: "/", localTracingEnabled: false, otlpTracesEnabled: false, otlpMetricsEnabled: false },
      settings: this.settings(r, settingsProviders),
      ...(managedPolicy ? { managedPolicy } : {}),
      ...(!hostScoped && isLocalOwnerStockScope(r.scope) && config.shellThreadFamilies === true ? { shellThreadFamilies: true } : {}),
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
    const hostScoped = isHostScopedStockBinding(r.scope);
    const allowProjectOverrides = !hostScoped && projectSettingsAllowed;
    if (allowProjectOverrides && allowed && (isSnap || type === "settingsUpdated")) {
      r.providerOverrides = stockProjectProviderOverrides(stockRecord(config.settings)?.projectSettingsOverrides, r.scope.projectId, allowed);
    }
    if (type === "settingsUpdated" || type === "settingsPatched") {
      this.recordProviderUpdateChecks(r, type === "settingsUpdated" ? stockRecord(config.settings) : config);
      return (allowProjectOverrides || (hostScoped && this.providerSetupAdmitted(r))) && allowed
        ? { version: 1, type: "settingsUpdated", payload: { settings: this.settings(r, allowProjectOverrides ? allowed : []) } }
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
        // Every delta goes through the provider allowlist. A row without models is still a provider row.
        return this.sanitizeProviders(r, [delta], allowed, true);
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
      const model = sanitizeStockModelSelection(task.modelSelection, allowed);
      if (!model) return [];
      const schedule = stockRecord(task.schedule)!;
      const clean = this.clean(r, {
        id: task.id, projectId: task.projectId, threadId: task.threadId, title: task.title, prompt: task.prompt,
        enabled: task.enabled, threadMode: task.threadMode,
        schedule: {
          type: schedule.type, everyMs: schedule.everyMs, timeOfDay: schedule.timeOfDay, weekdays: schedule.weekdays,
          runAt: schedule.runAt,
        },
        modelSelection: model,
        workspaceStrategy: { type: "root" },
        createdBy: task.createdBy, creationSource: task.creationSource, createdAt: task.createdAt, updatedAt: task.updatedAt,
        runtimeMode: task.runtimeMode, interactionMode: task.interactionMode, nextRunAt: task.nextRunAt,
        lastRunAt: task.lastRunAt, lastRunStatus: task.lastRunStatus, lastRunError: null, runCount: task.runCount,
        ...(typeof task.blockedByPolicy === "string" ? { blockedByPolicy: task.blockedByPolicy } : {}),
      });
      return clean ? [clean] : [];
    });
    return { tasks, ...(typeof list.timeZone === "string" ? { timeZone: this.clean(r, list.timeZone) } : {}) };
  }

  private async receive(
    r: Registration,
    id: string,
    socket: ActiveSocket,
    decoded: unknown,
    hasFamilyInvalidation = false,
  ) {
    await this.authorize(r, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)]));
    if (r.sockets.get(id) !== socket) {
      if (hasFamilyInvalidation) this.invalidateFamilyToRoot(r);
      return;
    }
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
      const hostScoped = isHostScopedStockBinding(r.scope);
      if (hostScoped && !HOST_SCOPED_ENGINE_RPC_METHODS.has(request.method)) return reject();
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
        const schedule = request.method === "scheduledTasks.subscribe";
        const settings = request.method === "subscribeServerConfig" && r.scope.keyId && this.options.authorizeSettings;
        const access = settings ? await this.authorizeSettings(r, false, AbortSignal.any([
          r.stop.signal, AbortSignal.timeout(DEADLINE),
        ])).catch(() => null) : undefined;
        const scheduleAccess = schedule ? await this.authorizeSchedules(r, AbortSignal.any([
          r.stop.signal, AbortSignal.timeout(DEADLINE),
        ])).catch(() => null) : undefined;
        if (r.sockets.get(id) !== socket || socket.requests.get(requestKey) !== request) continue;
        if (schedule && !scheduleAccess) {
          r.providerOverrides = undefined;
          socket.requests.delete(requestKey);
          socket.network.send(JSON.stringify({ _tag: "Interrupt", requestId }));
          this.failedRpc(r, id, requestId, request.method, "unauthorized");
          continue;
        }
        if (settings && !access) {
          r.providerOverrides = undefined;
          if (hostScoped || request.sequence > 0) return this.close(r, id);
        }
        if (hostScoped && !access) {
          socket.requests.delete(requestKey);
          socket.network.send(JSON.stringify({ _tag: "Interrupt", requestId }));
          this.failedRpc(r, id, requestId, request.method, "unauthorized");
          continue;
        }
        const values: unknown[] = [];
        const ctx = this.scopeContext(r);
        for (const row of frame.values) {
          let item: unknown;
          if (request.method === "subscribeServerConfig") {
            item = this.serverConfig(
              r, row, access?.allowedProviders, access?.projectSettingsAllowed !== false,
            );
          } else if (request.method === "scheduledTasks.subscribe") {
            item = scheduleAccess ? this.schedules(r, row, scheduleAccess.allowedProviders) : null;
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
            item = scopedWorktreeSetupEvent(row, r.scope, clean, ctx.canonicalizePath);
          } else if (request.method === "subscribeTerminalMetadata") {
            item = scopedTerminalMetadataEvent(row, r.scope, clean);
          } else if (request.method === "terminal.attach" || request.method === "terminal.observe") {
            item = scopedTerminalAttachEvent(row, r.scope, clean);
          } else if (request.method === "pullRequests.subscribeRefreshes") {
            item = scopedPullRequestRefreshEvent(row, r.scope, clean);
          } else if (request.method === "pullRequests.subscribeLinkedThreadRefreshes") {
            item = scopedPullRequestLinkedThreadRefreshEvent(row, r.scope);
          } else {
            item = scopedStreamItem(
              request.method, row, r.scope, clean, request.sequence + 1,
              (rawCursor) => this.cursor(r, rawCursor),
              ctx,
            );
            if (request.method === "orchestration.subscribeShell" && isLocalOwnerStockScope(r.scope)) {
              const rawEvent = stockRecord(row);
              if (rawEvent?.kind === "thread.updated") {
                const incomingId = typeof stockRecord(rawEvent.thread)?.id === "string"
                  ? (stockRecord(rawEvent.thread)!.id as string)
                  : null;
                if (!item && incomingId && incomingId !== r.scope.threadId) {
                  if (r.familyThreadIds.has(incomingId)) this.invalidateFamilyToRoot(r);
                  else r.familyRevision++;
                } else if (item) {
                  const tid = stockRecord(stockRecord(item)?.thread)?.id;
                  if (typeof tid === "string") this.syncFamilyThreadIds(r, [tid], false);
                }
              } else if (rawEvent?.kind === "thread.removed") {
                const removedId = typeof rawEvent.threadId === "string" ? rawEvent.threadId : null;
                if (removedId && removedId !== r.scope.threadId) {
                  if (r.familyThreadIds.has(removedId)) this.invalidateFamilyToRoot(r);
                  else r.familyRevision++;
                }
              } else if (rawEvent?.kind === "project.removed" && rawEvent.projectId === r.scope.projectId) {
                this.invalidateFamilyToRoot(r);
              } else if (item) {
                const shellEvent = stockRecord(item);
                if (shellEvent?.kind === "snapshot") {
                  this.syncFamilyFromShell(r, stockRecord(shellEvent.snapshot), true);
                }
              }
            }
          }
          if (item === null || item === undefined) continue;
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
          this.failedRpc(r, id, requestId, request.method, "engine_error");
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
          case "pullRequests.subscribeRefreshes":
          case "pullRequests.subscribeLinkedThreadRefreshes":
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
            value = scopedProjection(exit.value, r.scope, clean, this.scopeContext(r));
            break;
          case "orchestration.getThreadFamily": {
            if (request.familyRevision !== r.familyRevision) {
              value = null;
              break;
            }
            const family = scopedThreadFamily(exit.value, r.scope, clean, this.scopeContext(r));
            this.syncFamilyThreadIds(r, family.admittedFamilyIds, true);
            value = { snapshotSequence: 0, threads: family.threads };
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
            value = { item: out.item === null ? null : scopedTurnItem(out.item, r.scope, clean, this.scopeContext(r)) };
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
            if (hostScoped && !access) { value = null; break; }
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
            if (hostScoped && !access) { value = null; break; }
            this.recordProviderUpdateChecks(r, stockRecord(exit.value));
            value = this.settings(r, hostScoped || access?.projectSettingsAllowed === false ? [] : (access?.allowedProviders ?? []));
            break;
          }
          case "server.refreshProviders": {
            const out = stockRecord(exit.value);
            const access = r.scope.keyId && this.options.authorizeSettings
              ? await this.authorizeSettings(r, false, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)])).catch(() => null)
              : undefined;
            if (r.sockets.get(id) !== socket) continue;
            if (hostScoped && !access) { value = null; break; }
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
          case "pullRequests.list":
          case "pullRequests.listStats":
          case "pullRequests.filterOptions":
          case "pullRequests.routing":
          case "pullRequests.summary":
          case "pullRequests.preview":
          case "pullRequests.detail":
          case "pullRequests.checks":
          case "pullRequests.stack":
          case "pullRequests.changeBreakdown":
          case "pullRequests.activity":
          case "pullRequests.threadComments":
          case "pullRequests.linkedThreads":
          case "pullRequests.diffFileContents":
          case "pullRequests.filesViewed": {
            const prOutcome = scopedPullRequestResult(
              request.method,
              exit.value,
              r.scope,
              clean,
              r.familyThreadIds,
              (rawKey, rawValue) => this.mintPrCursor(r, rawKey, rawValue),
            );
            if (!prOutcome.ok) {
              this.failedRpc(r, id, requestId, request.method, "filtered_output");
              continue;
            }
            this.finishRpc(r, id, requestId, prOutcome.value);
            continue;
          }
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
          this.failedRpc(r, id, requestId, request.method, "filtered_output");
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
    const hadShellOrPendingFamilyInvalidation =
      socket.pendingFamilyInvalidations > 0 ||
      [...socket.requests.values()].some((req) => req.method === "orchestration.subscribeShell");
    r.sockets.delete(id);
    socket.requests.clear();
    socket.syntheticShells.clear();
    socket.tails.clear();
    socket.inFlightRequests = 0;
    socket.pendingFamilyInvalidations = 0;
    if (hadShellOrPendingFamilyInvalidation && isLocalOwnerStockScope(r.scope)) {
      this.invalidateFamilyToRoot(r);
    }
    for (const setup of socket.setup.values()) setup.stop.abort();
    socket.setup.clear();
    try { socket.network.close(); } catch { /* Transport is already gone. */ }
    this.emit(r, { id, kind: "close" });
  }

  private attachmentInput(r: Registration, method: string, raw: unknown): StockRecord | null {
    if (isHostScopedStockBinding(r.scope)) return null;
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
    if (isHostScopedStockBinding(r.scope)) return null;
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
      await this.authorize(r, task.signal, true);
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
      await this.authorize(r, task.signal, true);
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
    if (isHostScopedStockBinding(r.scope)) return null;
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
