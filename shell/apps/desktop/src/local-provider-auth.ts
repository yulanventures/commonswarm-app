/**
 * Main-process local-owner provider setup, managed runtime installation, and interactive
 * provider authentication manager for CommonSwarm Desktop.
 *
 * Security invariants:
 * - Strictly local embedded host owner only: every call verifies the pinned account context,
 *   the verified local embedded host owner identity, the current boot owner auth token, and
 *   host `policy.allowed_providers` BEFORE and AFTER async boundaries.
 * - Never touches external host profiles or remote relays. The stock tunnel reaches it only
 *   through the frame port (`call`, `subscribe`), which the stock bridge admits for the local
 *   owner alone and which applies the same authority checks and the exact payload allowlist.
 * - The frame port answers respond, complete and cancel only for the flow, interaction and
 *   install operation the engine itself confirmed for this owner view. A sign-in that needs a
 *   terminal, or an unsafe URL, is cancelled on the engine and reported as failed.
 * - Reuses a single DPoP loopback engine session while an auth or install stream is active
 *   so concurrent provider actions never displace the active DPoP session.
 * - Cancels any active auth or install flow and closes the transport immediately on account
 *   switch, sign-out, host stop, or shutdown.
 * - Never logs or persists user-entered auth codes or credentials.
 */
import { createHash } from "node:crypto";
import type { EngineTransport } from "../../../../src/host/engine-adapter/client.js";
import {
  assertAllowedLocalProvider,
  configureLocalEngineProvider,
  isBuiltinLocalProviderId,
  listLocalEngineProviders,
  LocalProviderAuthError,
  sanitizeLocalProviderAuthState,
  sanitizeLocalProviderInstallState,
  type BuiltinLocalProviderId,
  type LocalProviderAuthResponseInput,
  type LocalProviderAuthState,
  type LocalProviderInstallState,
  type LocalProviderSummary,
  type VerifyLocalBinaryPathOptions,
} from "../../../../src/host/engine-adapter/local-provider-auth.js";
import { readPrivateBrokerJsonSync, validateHostPolicy } from "../../../../src/host/broker/policy.js";
import { resolveHostStatePaths } from "../../../../src/host/cli/state.js";
import {
  isBlockedStockProviderAuthState,
  isStockProviderSetupStream,
  isStockProviderSetupWrite,
  sanitizeStockProviderAuthState,
  sanitizeStockProviderInstallState,
  stockProviderSetupInput,
  type StockProviderSetupInput,
  type StockProviderSetupStream,
  type StockProviderSetupWrite,
} from "../../../../src/host/broker/stock-provider-setup.js";
import type { PinnedAccountContext } from "../../../packages/runtime/src/index.ts";

export interface LocalProviderAuthHostPort {
  readonly stateDir: string;
  getEffectiveStateDir?(): string;
  isLocalOwnerAttached?(): boolean;
  getStatus(): {
    readonly mode: string;
    readonly state: string;
    readonly ownerUserId: string | null;
    readonly deviceId?: string | null;
    readonly deviceGeneration?: number | null;
  };
  getOwnerAuthToken(): string | null;
  getStockEngineLease?(): { readonly generation: number } | null;
  openLocalOwnerEngineTransport(
    scopes: readonly ("orchestration:read" | "settings:write" | "providers:manage")[],
  ): Promise<{ readonly transport: EngineTransport; readonly close: () => Promise<void> }>;
}

export interface DesktopLocalProviderAuthManagerOptions {
  readonly getHost: () => LocalProviderAuthHostPort | null;
  readonly onAuthEvent?: (event: LocalProviderAuthState) => void;
  readonly onInstallEvent?: (event: LocalProviderInstallState) => void;
  readonly binaryOptions?: VerifyLocalBinaryPathOptions;
  readonly now?: () => number;
}

export interface ProviderSetupFrameHandlers {
  readonly onItem: (value: unknown) => void;
  readonly onEnd: () => void;
}

interface FrameListener extends ProviderSetupFrameHandlers {
  closed: boolean;
}

/** One engine subscription per kind and provider, shared by every renderer stream that reads it. */
interface FrameWatch {
  readonly kind: "auth" | "install";
  readonly provider: BuiltinLocalProviderId;
  readonly listeners: Set<FrameListener>;
  unsubscribe: () => Promise<void>;
  latest: Record<string, unknown> | null;
  /** The sign-in flow or install operation the engine confirmed, with its current interaction. */
  active: { readonly id: string; readonly interactionId: string | null } | null;
  /** Sign-in methods this owner may start or remove: the engine's list without terminal ones. */
  readonly methods: Set<string>;
}

interface FrameState {
  readonly pinned: PinnedAccountContext;
  readonly watches: Map<string, FrameWatch>;
  inflight: number;
  /** When this view's owner session was last reopened, to bound reopening. */
  recoveries: number[];
  recovering: boolean;
}

interface ActiveProviderSession {
  frame: FrameState | null;
  readonly loginId: string;
  readonly ownerUserId: string;
  readonly bootToken: string;
  readonly transport: EngineTransport;
  readonly closeTransport: () => Promise<void>;
  auth: {
    readonly instanceId: BuiltinLocalProviderId;
    flowId: string | null;
    unsubscribe: () => Promise<void>;
    latest: LocalProviderAuthState | null;
  } | null;
  install: {
    readonly instanceId: BuiltinLocalProviderId;
    operationId: string | null;
    unsubscribe: () => Promise<void>;
    latest: LocalProviderInstallState | null;
  } | null;
}

const PROVIDER_SCOPES = ["orchestration:read", "settings:write", "providers:manage"] as const;
const MAX_CREDENTIAL_FIELDS = 8;
const MAX_CREDENTIAL_VALUE_CHARS = 4096;
const PROVIDER_LIST_CACHE_TTL_MS = 10_000;
const MAX_FRAME_WATCHES = 16;
const MAX_FRAME_LISTENERS = 8;
const MAX_FRAME_RECOVERIES = 3;
const FRAME_RECOVERY_WINDOW_MS = 60_000;
const ACTIVE_AUTH_PHASES = new Set(["starting", "waiting", "verifying"]);
const ACTIVE_INSTALL_PHASES = new Set(["downloading", "extracting", "verifying"]);
const TERMINAL_INSTALL_PHASES = new Set(["installed", "failed", "cancelled"]);

function frameRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function frameId(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 && value.length <= 128 && value === value.trim()
    ? value
    : null;
}

function validateResponseInput(raw: unknown): LocalProviderAuthResponseInput {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new LocalProviderAuthError("invalid_auth_response", "Invalid sign-in response.");
  }
  const obj = raw as Record<string, unknown>;
  if (obj.type === "browser") {
    if (obj.action !== "accept" && obj.action !== "decline") {
      throw new LocalProviderAuthError("invalid_auth_response", "Invalid browser sign-in action.");
    }
    return { type: "browser", action: obj.action };
  }
  if (obj.type === "credentials") {
    const rawValues = obj.values;
    if (!rawValues || typeof rawValues !== "object" || Array.isArray(rawValues)) {
      throw new LocalProviderAuthError("invalid_auth_response", "Credentials values are required.");
    }
    const entries = Object.entries(rawValues as Record<string, unknown>);
    if (entries.length === 0 || entries.length > MAX_CREDENTIAL_FIELDS) {
      throw new LocalProviderAuthError("invalid_auth_response", "Provide between 1 and 8 sign-in fields.");
    }
    const values: Record<string, string> = {};
    for (const [key, val] of entries) {
      if (!key || key.length > 64 || key in Object.prototype || typeof val !== "string" || val.length > MAX_CREDENTIAL_VALUE_CHARS) {
        throw new LocalProviderAuthError("invalid_auth_response", "Invalid sign-in field value.");
      }
      values[key] = val;
    }
    return { type: "credentials", values };
  }
  throw new LocalProviderAuthError("invalid_auth_response", "Unsupported sign-in response type.");
}

export class DesktopLocalProviderAuthManager {
  private readonly getHost: () => LocalProviderAuthHostPort | null;
  private readonly onAuthEvent: ((event: LocalProviderAuthState) => void) | null;
  private readonly onInstallEvent: ((event: LocalProviderInstallState) => void) | null;
  private readonly binaryOptions: VerifyLocalBinaryPathOptions | undefined;
  private readonly now: () => number;
  private session: ActiveProviderSession | null = null;
  private opChain: Promise<unknown> = Promise.resolve();
  private providerListCacheGeneration = 0;
  /** Strictly owner/device/lease/policy-fenced 10s cache for non-refresh provider status reads. */
  private readonly providerListCache = new Map<
    string,
    {
      readonly generation: number;
      readonly providers: readonly LocalProviderSummary[];
      readonly fetchedAtMs: number;
    }
  >();

  constructor(options: DesktopLocalProviderAuthManagerOptions) {
    this.getHost = options.getHost;
    this.onAuthEvent = options.onAuthEvent ?? null;
    this.onInstallEvent = options.onInstallEvent ?? null;
    this.binaryOptions = options.binaryOptions;
    this.now = options.now ?? Date.now;
  }

  invalidateProviderListCache(): void {
    this.providerListCacheGeneration += 1;
    this.providerListCache.clear();
  }

  private serialize<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.opChain.then(fn, fn);
    this.opChain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private verifyOwnerAuthority(pinned: PinnedAccountContext): {
    readonly host: LocalProviderAuthHostPort;
    readonly bootToken: string;
    readonly allowedProviders: readonly string[];
    readonly ownerUserId: string;
    readonly deviceId: string;
    readonly deviceGeneration: string;
    readonly engineLeaseGeneration: string;
    readonly policyFingerprint: string;
    readonly effectiveStateDir: string;
    readonly assertCurrent: (requiredProvider?: BuiltinLocalProviderId) => void;
  } {
    if (!pinned.isCurrent()) {
      throw new LocalProviderAuthError("stale_context", "Account or workspace context changed.");
    }
    const host = this.getHost();
    if (!host) {
      throw new LocalProviderAuthError("local_host_unavailable", "Local host is unavailable.");
    }
    const status = host.getStatus();
    const bootToken = host.getOwnerAuthToken();
    const isAllowedLocalHostMode = (mode: string, targetHost: LocalProviderAuthHostPort): boolean =>
      mode === "embedded" || (mode === "external" && targetHost.isLocalOwnerAttached?.() === true);
    if (
      !isAllowedLocalHostMode(status.mode, host) ||
      status.state !== "running" ||
      !bootToken ||
      !status.ownerUserId ||
      status.ownerUserId.trim().toLowerCase() !== pinned.userId.trim().toLowerCase()
    ) {
      throw new LocalProviderAuthError(
        "local_owner_required",
        "Local provider settings require your signed-in local host to be running.",
      );
    }
    const effectiveStateDir = host.getEffectiveStateDir?.() ?? host.stateDir;
    const readPolicySnapshot = () => {
      const stateDir = host.getEffectiveStateDir?.() ?? host.stateDir;
      const policy = validateHostPolicy(
        readPrivateBrokerJsonSync(resolveHostStatePaths(stateDir).policyPath),
      );
      const fingerprint = createHash("sha256").update(JSON.stringify(policy)).digest("hex");
      return { policy, fingerprint };
    };
    const initialPolicy = readPolicySnapshot();
    const allowedProviders = initialPolicy.policy.allowed_providers;
    const ownerUserId = status.ownerUserId.trim().toLowerCase();
    const deviceId = typeof status.deviceId === "string" ? status.deviceId.trim().toLowerCase() : "";
    const deviceGeneration =
      typeof status.deviceGeneration === "number" && Number.isSafeInteger(status.deviceGeneration)
        ? String(status.deviceGeneration)
        : "";
    const rawLease = typeof host.getStockEngineLease === "function" ? host.getStockEngineLease() : null;
    const engineLeaseGeneration =
      rawLease && typeof rawLease.generation === "number" && Number.isSafeInteger(rawLease.generation)
        ? String(rawLease.generation)
        : "";
    const assertCurrent = (requiredProvider?: BuiltinLocalProviderId) => {
      if (!pinned.isCurrent()) {
        throw new LocalProviderAuthError("stale_context", "Account or workspace context changed.");
      }
      const liveHost = this.getHost();
      const liveStatus = liveHost?.getStatus();
      if (
        liveHost !== host ||
        !liveStatus ||
        !isAllowedLocalHostMode(liveStatus.mode, liveHost) ||
        liveStatus.state !== "running" ||
        liveHost.getOwnerAuthToken() !== bootToken ||
        !liveStatus.ownerUserId ||
        liveStatus.ownerUserId.trim().toLowerCase() !== pinned.userId.trim().toLowerCase()
      ) {
        throw new LocalProviderAuthError("local_host_changed", "Local host state changed.");
      }
      if (requiredProvider) {
        assertAllowedLocalProvider(requiredProvider, readPolicySnapshot().policy.allowed_providers);
      }
    };
    return {
      host,
      bootToken,
      allowedProviders,
      ownerUserId,
      deviceId,
      deviceGeneration,
      engineLeaseGeneration,
      policyFingerprint: initialPolicy.fingerprint,
      effectiveStateDir,
      assertCurrent,
    };
  }

  private async ensureSession(
    pinned: PinnedAccountContext,
    host: LocalProviderAuthHostPort,
    bootToken: string,
    assertCurrent: () => void,
  ): Promise<{ readonly session: ActiveProviderSession; readonly ephemeral: boolean }> {
    const existing = this.session;
    if (
      existing &&
      existing.loginId === pinned.loginId &&
      existing.ownerUserId === pinned.userId &&
      existing.bootToken === bootToken
    ) {
      assertCurrent();
      return { session: existing, ephemeral: false };
    }
    if (existing) {
      await this.teardownSessionUnlocked(existing);
    }
    assertCurrent();
    const opened = await host.openLocalOwnerEngineTransport(PROVIDER_SCOPES);
    try {
      assertCurrent();
    } catch (error) {
      await opened.close().catch(() => undefined);
      throw error;
    }
    const created: ActiveProviderSession = {
      loginId: pinned.loginId,
      ownerUserId: pinned.userId,
      bootToken,
      frame: null,
      transport: opened.transport,
      closeTransport: opened.close,
      auth: null,
      install: null,
    };
    return { session: created, ephemeral: true };
  }

  private async teardownSessionUnlocked(target: ActiveProviderSession): Promise<void> {
    this.invalidateProviderListCache();
    if (this.session === target) {
      this.session = null;
    }
    if (target.auth) {
      const auth = target.auth;
      target.auth = null;
      if (auth.flowId) {
        await target.transport
          .call("provider.auth.cancel", { instanceId: auth.instanceId, flowId: auth.flowId })
          .catch(() => undefined);
      }
      await auth.unsubscribe().catch(() => undefined);
    }
    if (target.install) {
      const install = target.install;
      target.install = null;
      if (install.operationId) {
        await target.transport
          .call("provider.install.cancel", { instanceId: install.instanceId, operationId: install.operationId })
          .catch(() => undefined);
      }
      await install.unsubscribe().catch(() => undefined);
    }
    const frame = target.frame;
    target.frame = null;
    if (frame) {
      // A view change, sign-out, host stop or shutdown ends every flow this owner view started.
      await Promise.allSettled([...frame.watches.values()].map(async (watch) => {
        const active = watch.active;
        watch.active = null;
        if (active) {
          await target.transport.call(
            watch.kind === "auth" ? "provider.auth.cancel" : "provider.install.cancel",
            watch.kind === "auth"
              ? { instanceId: watch.provider, flowId: active.id }
              : { instanceId: watch.provider, operationId: active.id },
          ).catch(() => undefined);
        }
        await watch.unsubscribe().catch(() => undefined);
        this.endFrameWatch(watch);
      }));
      frame.watches.clear();
    }
    await target.closeTransport().catch(() => undefined);
  }

  private async releaseSessionIfIdleUnlocked(target: ActiveProviderSession): Promise<void> {
    const frame = target.frame;
    if (frame) {
      for (const [key, watch] of frame.watches) {
        if (watch.listeners.size === 0 && !watch.active) {
          frame.watches.delete(key);
          await watch.unsubscribe().catch(() => undefined);
        }
      }
    }
    if (!target.auth && !target.install && (!frame || (frame.watches.size === 0 && frame.inflight === 0))) {
      await this.teardownSessionUnlocked(target);
    }
  }

  private endFrameWatch(watch: FrameWatch): void {
    for (const listener of watch.listeners) {
      if (listener.closed) continue;
      listener.closed = true;
      try { listener.onEnd(); } catch { /* The renderer stream is already gone. */ }
    }
    watch.listeners.clear();
  }

  private sameFrameView(a: PinnedAccountContext, b: PinnedAccountContext): boolean {
    return a.loginId === b.loginId && a.userId === b.userId && a.workspaceId === b.workspaceId &&
      a.viewGeneration === b.viewGeneration;
  }

  /** The owner session every frame call and stream of one pinned view shares. */
  private async frameSession(
    pinned: PinnedAccountContext,
    host: LocalProviderAuthHostPort,
    bootToken: string,
    assertCurrent: () => void,
  ): Promise<ActiveProviderSession> {
    const existing = this.session;
    if (existing?.frame && !this.sameFrameView(existing.frame.pinned, pinned)) {
      // Flows belong to the view that started them. Another view cancels them before it acts.
      await this.teardownSessionUnlocked(existing);
    }
    const { session } = await this.ensureSession(pinned, host, bootToken, assertCurrent);
    this.session = session;
    session.frame ??= { pinned, watches: new Map(), inflight: 0, recoveries: [], recovering: false };
    return session;
  }

  /** Records what the engine confirmed and fans the sanitized state out to the renderer streams. */
  private observeFrameState(
    session: ActiveProviderSession,
    watch: FrameWatch,
    raw: unknown,
  ): Record<string, unknown> | null {
    const state = frameRecord(raw);
    if (!state) return null;
    const phase = typeof state.phase === "string" ? state.phase : "";
    let sanitized: Record<string, unknown> | null;
    if (watch.kind === "auth") {
      if (Array.isArray(state.methods)) {
        watch.methods.clear();
        for (const entry of state.methods) {
          const method = frameRecord(entry);
          const id = frameId(method?.id);
          if (id && (method?.type === "agent" || method?.type === "credentials")) watch.methods.add(id);
        }
      }
      const flowId = frameId(state.flowId);
      if (isBlockedStockProviderAuthState(state)) {
        watch.active = null;
        if (flowId) {
          void this.serialize(async () => {
            if (this.session !== session) return;
            await session.transport
              .call("provider.auth.cancel", { instanceId: watch.provider, flowId })
              .catch(() => undefined);
          });
        }
      } else if (flowId && ACTIVE_AUTH_PHASES.has(phase)) {
        watch.active = { id: flowId, interactionId: frameId(frameRecord(state.interaction)?.id) };
      } else {
        watch.active = null;
      }
      sanitized = sanitizeStockProviderAuthState(state, watch.provider);
    } else {
      const operationId = frameId(state.operationId);
      watch.active = operationId && ACTIVE_INSTALL_PHASES.has(phase) ? { id: operationId, interactionId: null } : null;
      sanitized = sanitizeStockProviderInstallState(state, watch.provider);
    }
    if (!sanitized) return null;
    watch.latest = sanitized;
    if (phase === "succeeded") {
      this.invalidateProviderListCache();
      void this.serialize(async () => {
        if (this.session !== session) return;
        await session.transport.call("server.refreshProviders", { instanceId: watch.provider }).catch(() => undefined);
      });
    }
    return sanitized;
  }

  private async ensureFrameWatch(
    session: ActiveProviderSession,
    kind: "auth" | "install",
    provider: BuiltinLocalProviderId,
    assertCurrent: (requiredProvider?: BuiltinLocalProviderId) => void,
    beforeDispatch?: () => void,
  ): Promise<FrameWatch> {
    const frame = session.frame!;
    const key = `${kind}:${provider}`;
    const existing = frame.watches.get(key);
    if (existing) return existing;
    if (frame.watches.size >= MAX_FRAME_WATCHES || !session.transport.subscribe) {
      throw new LocalProviderAuthError("provider_setup_unavailable", "Provider setup is unavailable.");
    }
    const watch: FrameWatch = {
      kind, provider, listeners: new Set(), unsubscribe: async () => undefined, latest: null, active: null,
      methods: new Set(),
    };
    frame.watches.set(key, watch);
    await this.attachFrameWatch(session, watch, assertCurrent, beforeDispatch);
    return watch;
  }

  private async attachFrameWatch(
    session: ActiveProviderSession,
    watch: FrameWatch,
    assertCurrent: (requiredProvider?: BuiltinLocalProviderId) => void,
    beforeDispatch?: () => void,
  ): Promise<void> {
    const attached = () => this.session === session && session.frame?.watches.get(`${watch.kind}:${watch.provider}`) === watch;
    const preSend = () => {
      if (!attached()) {
        throw new LocalProviderAuthError("provider_setup_not_active", "Start provider setup again.");
      }
      beforeDispatch?.();
      assertCurrent(watch.provider);
    };
    try {
      preSend();
      const rawUnsubscribe = await session.transport.subscribe!(
        watch.kind === "auth" ? "provider.auth.subscribe" : "provider.install.subscribe",
        { instanceId: watch.provider },
        {
          onItem: (raw) => {
            if (!attached()) return;
            try {
              assertCurrent(watch.provider);
            } catch {
              void this.reset();
              return;
            }
            const sanitized = this.observeFrameState(session, watch, raw);
            if (!sanitized) return;
            for (const listener of [...watch.listeners]) {
              if (!listener.closed) listener.onItem(sanitized);
            }
            if (watch.listeners.size === 0 && !watch.active) {
              void this.serialize(() => this.releaseSessionIfIdleUnlocked(session));
            }
          },
          onError: () => { if (attached()) this.recoverFrameSession(session); },
          onEnd: () => { if (attached()) this.recoverFrameSession(session); },
        },
        preSend,
      );
      watch.unsubscribe = async () => { await Promise.resolve(rawUnsubscribe()); };
      preSend();
    } catch (error) {
      if (session.frame?.watches.get(`${watch.kind}:${watch.provider}`) === watch) {
        session.frame.watches.delete(`${watch.kind}:${watch.provider}`);
      }
      await watch.unsubscribe().catch(() => undefined);
      this.endFrameWatch(watch);
      throw error;
    }
  }

  /**
   * The engine keeps one owner session per subject, so another owner settings write can end this
   * one. Flows live on the engine and survive that: reopen the session and resume the streams.
   */
  private recoverFrameSession(dead: ActiveProviderSession): void {
    const frame = dead.frame;
    if (!frame || frame.recovering) return;
    frame.recovering = true;
    void this.serialize(async () => {
      if (this.session !== dead || dead.frame !== frame) return;
      const watches = [...frame.watches.values()];
      const giveUp = async () => {
        for (const watch of watches) watch.active = null;
        await this.teardownSessionUnlocked(dead);
      };
      const now = Date.now();
      const recent = frame.recoveries.filter((at) => now - at < FRAME_RECOVERY_WINDOW_MS);
      if (recent.length >= MAX_FRAME_RECOVERIES || dead.auth || dead.install) return giveUp();
      try {
        const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(frame.pinned);
        this.session = null;
        dead.frame = null;
        await dead.closeTransport().catch(() => undefined);
        const next = await this.frameSession(frame.pinned, host, bootToken, assertCurrent);
        const state = next.frame!;
        state.recoveries = [...recent, now];
        for (const watch of watches) {
          if (watch.listeners.size === 0 && !watch.active) continue;
          if (!allowedProviders.includes(watch.provider)) {
            watch.active = null;
            this.endFrameWatch(watch);
            continue;
          }
          watch.unsubscribe = async () => undefined;
          state.watches.set(`${watch.kind}:${watch.provider}`, watch);
          await this.attachFrameWatch(next, watch, assertCurrent);
        }
        await this.releaseSessionIfIdleUnlocked(next);
      } catch {
        for (const watch of watches) this.endFrameWatch(watch);
        if (this.session && this.session !== dead) await this.teardownSessionUnlocked(this.session);
      }
    });
  }

  private requireFrameInput<Method extends StockProviderSetupWrite | StockProviderSetupStream>(
    raw: StockProviderSetupInput,
    accepts: (method: unknown) => method is Method,
  ): StockProviderSetupInput<Method> {
    // The executor applies the allowlist itself: nothing reaches the engine on the caller's word.
    const input = raw && typeof raw === "object" ? stockProviderSetupInput(raw.method, raw.payload) : null;
    if (!input || !accepts(input.method) || input.provider !== raw.provider) {
      throw new LocalProviderAuthError("invalid_provider_setup_request", "Provider setup request is not supported.");
    }
    return input as StockProviderSetupInput<Method>;
  }

  /**
   * Frame port, write half: runs one admitted provider setup call on the owner session and returns
   * the sanitized upstream wire value. Authority and the provider allowlist are checked before
   * the call, immediately before it is dispatched, and after it returns.
   */
  async call(
    pinned: PinnedAccountContext,
    rawInput: StockProviderSetupInput,
    signal?: AbortSignal,
  ): Promise<unknown> {
    const input = this.requireFrameInput(rawInput, isStockProviderSetupWrite);
    const provider = input.provider;
    const method = input.method;
    if (method === "server.updateProvider") return this.updateFrameProvider(pinned, provider, signal);
    const stale = () => new LocalProviderAuthError("provider_setup_not_active", "Start provider setup again.");
    this.invalidateProviderListCache();
    return this.serialize(async () => {
      this.invalidateProviderListCache();
      signal?.throwIfAborted();
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      assertAllowedLocalProvider(provider, allowedProviders);
      const check = () => {
        signal?.throwIfAborted();
        assertCurrent(provider);
      };
      const kind = method.startsWith("provider.install.") ? "install" : "auth";
      const key = `${kind}:${provider}`;
      const opens = method === "provider.auth.start" || method === "provider.auth.logout" ||
        method === "provider.install.start" || method === "provider.install.remove";
      // Respond, complete, cancel and remove act only on what this view's own watch confirmed.
      // Without one there is nothing to act on, and no owner session is opened to find out.
      const held = this.session?.frame;
      if (!opens && !(held && this.sameFrameView(held.pinned, pinned) && held.watches.has(key))) throw stale();
      const session = await this.frameSession(pinned, host, bootToken, check);
      try {
        const watch = opens
          ? await this.ensureFrameWatch(session, kind, provider, assertCurrent, check)
          : session.frame?.watches.get(key);
        check();
        if (!watch) throw stale();
        const active = watch.active;
        if (method === "provider.auth.respond") {
          if (!active || active.id !== input.payload.flowId || active.interactionId !== input.payload.interactionId) throw stale();
        } else if (method === "provider.auth.complete" || method === "provider.auth.cancel") {
          if (!active || active.id !== input.payload.flowId) throw stale();
        } else if (method === "provider.install.cancel") {
          if (!active || active.id !== input.payload.operationId) throw stale();
        } else if (method === "provider.auth.removeMethod") {
          if (typeof input.payload.methodId !== "string" || !watch.methods.has(input.payload.methodId)) throw stale();
        } else if (method === "provider.auth.start") {
          const methodId = input.payload.methodId;
          if (typeof methodId === "string" && !watch.methods.has(methodId)) {
            throw new LocalProviderAuthError("auth_method_unavailable", "This sign-in method is not available here.");
          }
          if (active) {
            watch.active = null;
            await session.transport
              .call("provider.auth.cancel", { instanceId: provider, flowId: active.id })
              .catch(() => undefined);
            check();
          }
        }
        const raw = await session.transport.call<unknown>(method, { ...input.payload }, check);
        try {
          if (this.session !== session) throw stale();
          check();
        } catch (error) {
          // A flow that started while authority was lost is ended before anyone can answer it.
          const started = frameRecord(raw);
          const flowId = method === "provider.auth.start" ? frameId(started?.flowId) : null;
          const operationId = method === "provider.install.start" ? frameId(started?.operationId) : null;
          if (flowId) {
            await session.transport.call("provider.auth.cancel", { instanceId: provider, flowId }).catch(() => undefined);
          }
          if (operationId) {
            await session.transport
              .call("provider.install.cancel", { instanceId: provider, operationId })
              .catch(() => undefined);
          }
          throw error;
        }
        const sanitized = this.observeFrameState(session, watch, raw);
        if (!sanitized) {
          throw new LocalProviderAuthError("provider_setup_unavailable", "Provider setup state could not be read.");
        }
        for (const listener of [...watch.listeners]) {
          if (!listener.closed) listener.onItem(sanitized);
        }
        if (method === "provider.auth.logout" || method === "provider.auth.removeMethod" ||
            method === "provider.install.remove") {
          await session.transport.call("server.refreshProviders", { instanceId: provider }).catch(() => undefined);
          check();
        }
        return sanitized;
      } finally {
        if (this.session === session) await this.releaseSessionIfIdleUnlocked(session);
      }
    });
  }

  /**
   * Updates one provider with the installer the engine itself chose. The update can outlast the
   * owner session's call timeout, and a timed out call interrupts it, so it is awaited as a
   * stream that only ends. The fresh provider rows are read once it has.
   */
  private async updateFrameProvider(
    pinned: PinnedAccountContext,
    provider: BuiltinLocalProviderId,
    signal?: AbortSignal,
  ): Promise<{ readonly providers: readonly unknown[] }> {
    const stale = () => new LocalProviderAuthError("provider_setup_not_active", "Start provider setup again.");
    this.invalidateProviderListCache();
    const { session, frame, check } = await this.serialize(async () => {
      this.invalidateProviderListCache();
      signal?.throwIfAborted();
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      assertAllowedLocalProvider(provider, allowedProviders);
      const check = () => {
        signal?.throwIfAborted();
        assertCurrent(provider);
      };
      const session = await this.frameSession(pinned, host, bootToken, check);
      const frame = session.frame!;
      frame.inflight++;
      return { session, frame, check };
    });
    try {
      const transport = session.transport;
      const payload = { provider, instanceId: provider };
      check();
      if (transport.subscribe) {
        await new Promise<void>((resolve, reject) => {
          let settled = false;
          let failure: Error | null = null;
          let unsubscribe: (() => void | Promise<void>) | null = null;
          const finish = (error?: unknown) => {
            if (settled) return;
            settled = true;
            signal?.removeEventListener("abort", onAbort);
            if (error !== undefined) reject(error);
            else resolve();
          };
          const stop = () => {
            const handle = unsubscribe;
            unsubscribe = null;
            if (handle) void Promise.resolve(handle()).catch(() => undefined);
          };
          const onAbort = () => {
            stop();
            finish(signal?.reason ?? new LocalProviderAuthError("provider_setup_aborted", "Provider update was interrupted."));
          };
          if (signal?.aborted) {
            onAbort();
            return;
          }
          signal?.addEventListener("abort", onAbort, { once: true });
          const preSend = () => {
            if (settled || this.session !== session || session.frame !== frame) throw stale();
            check();
          };
          transport.subscribe!(
            "server.updateProvider",
            payload,
            {
              onItem: () => undefined,
              onError: (error) => { failure ??= error; },
              onEnd: () => finish(failure ?? undefined),
            },
            preSend,
          ).then((handle) => {
            unsubscribe = handle;
            if (settled || signal?.aborted) {
              stop();
              finish(signal?.reason ?? new LocalProviderAuthError("provider_setup_aborted", "Provider update was interrupted."));
            }
          }).catch((error) => finish(error));
        });
      } else {
        await transport.call("server.updateProvider", payload, check);
      }
      return await this.serialize(async () => {
        if (this.session !== session || session.frame !== frame) throw stale();
        check();
        const config = frameRecord(await transport.call<unknown>("server.getConfig", {}, check));
        check();
        const allowed = this.verifyOwnerAuthority(pinned).allowedProviders;
        const rows = Array.isArray(config?.providers) ? config.providers : [];
        return {
          providers: rows.filter((entry) => {
            const row = frameRecord(entry);
            return row !== null && row.instanceId === row.driver && isBuiltinLocalProviderId(row.instanceId) &&
              allowed.includes(row.instanceId);
          }),
        };
      });
    } finally {
      await this.serialize(async () => {
        frame.inflight--;
        if (this.session === session) await this.releaseSessionIfIdleUnlocked(session);
      });
    }
  }

  /**
   * Frame port, stream half: follows one provider's sign-in or install state. Items are the
   * sanitized upstream wire values. `onEnd` fires once when the stream cannot continue.
   */
  async subscribe(
    pinned: PinnedAccountContext,
    rawInput: StockProviderSetupInput,
    handlers: ProviderSetupFrameHandlers,
    signal?: AbortSignal,
  ): Promise<() => void> {
    const input = this.requireFrameInput(rawInput, isStockProviderSetupStream);
    const provider = input.provider;
    return this.serialize(async () => {
      signal?.throwIfAborted();
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      assertAllowedLocalProvider(provider, allowedProviders);
      const check = () => {
        signal?.throwIfAborted();
        assertCurrent(provider);
      };
      const session = await this.frameSession(pinned, host, bootToken, check);
      const listener: FrameListener = { onItem: handlers.onItem, onEnd: handlers.onEnd, closed: false };
      let watch: FrameWatch;
      try {
        watch = await this.ensureFrameWatch(
          session, input.method === "provider.auth.subscribe" ? "auth" : "install", provider, assertCurrent, check,
        );
        check();
        if (watch.listeners.size >= MAX_FRAME_LISTENERS) {
          throw new LocalProviderAuthError("provider_setup_unavailable", "Provider setup is unavailable.");
        }
      } catch (error) {
        await this.releaseSessionIfIdleUnlocked(session);
        throw error;
      }
      watch.listeners.add(listener);
      // A stream that joins a running watch starts from the state the engine last reported.
      if (watch.latest) listener.onItem(watch.latest);
      return () => {
        if (listener.closed) return;
        listener.closed = true;
        void this.serialize(async () => {
          watch.listeners.delete(listener);
          const owner = this.session;
          if (!owner?.frame || owner.frame.watches.get(`${watch.kind}:${watch.provider}`) !== watch) return;
          // Leaving the view that started a flow cancels it. Closing the page alone does not.
          if (!pinned.isCurrent()) await this.teardownSessionUnlocked(owner);
          else await this.releaseSessionIfIdleUnlocked(owner);
        });
      };
    });
  }

  async reset(): Promise<void> {
    this.invalidateProviderListCache();
    await this.serialize(async () => {
      this.invalidateProviderListCache();
      if (this.session) {
        await this.teardownSessionUnlocked(this.session);
      }
    });
  }

  async listProviders(
    pinned: PinnedAccountContext,
    options?: { readonly refresh?: boolean; readonly instanceId?: string },
  ): Promise<{ readonly providers: readonly LocalProviderSummary[] }> {
    return this.serialize(async () => {
      const authority = this.verifyOwnerAuthority(pinned);
      const { host, bootToken, allowedProviders, assertCurrent } = authority;
      const targetInstance =
        options?.instanceId !== undefined
          ? assertAllowedLocalProvider(options.instanceId, allowedProviders)
          : undefined;
      const assertTargetCurrent = targetInstance ? () => assertCurrent(targetInstance) : assertCurrent;
      const cacheKey = JSON.stringify([
        pinned.loginId,
        authority.ownerUserId,
        pinned.viewGeneration,
        bootToken,
        authority.effectiveStateDir,
        authority.deviceId,
        authority.deviceGeneration,
        authority.engineLeaseGeneration,
        authority.policyFingerprint,
        targetInstance ?? "*",
      ]);
      if (options?.refresh !== true) {
        const cached = this.providerListCache.get(cacheKey);
        if (cached && cached.generation === this.providerListCacheGeneration) {
          const age = this.now() - cached.fetchedAtMs;
          if (age >= 0 && age < PROVIDER_LIST_CACHE_TTL_MS) {
            assertTargetCurrent();
            return { providers: cached.providers };
          }
          this.providerListCache.delete(cacheKey);
        }
      }
      const fetchGeneration = this.providerListCacheGeneration;
      const fetchStartedAtMs = this.now();
      const { session, ephemeral } = await this.ensureSession(pinned, host, bootToken, assertTargetCurrent);
      let providers: readonly LocalProviderSummary[];
      try {
        providers = await listLocalEngineProviders(
          session.transport,
          allowedProviders,
          assertTargetCurrent,
          {
            refresh: options?.refresh === true,
            ...(targetInstance ? { instanceId: targetInstance } : {}),
          },
        );
      } finally {
        if (ephemeral && this.session !== session) {
          await session.closeTransport().catch(() => undefined);
        }
      }
      // Final authority, device, lease generation, policy fingerprint, and cache generation check
      // runs AFTER ephemeral transport cleanup settles so no post-check await can precede disclosure.
      assertTargetCurrent();
      const liveAfter = this.verifyOwnerAuthority(pinned);
      const authorityUnchanged =
        fetchGeneration === this.providerListCacheGeneration &&
        liveAfter.ownerUserId === authority.ownerUserId &&
        liveAfter.deviceId === authority.deviceId &&
        liveAfter.deviceGeneration === authority.deviceGeneration &&
        liveAfter.engineLeaseGeneration === authority.engineLeaseGeneration &&
        liveAfter.policyFingerprint === authority.policyFingerprint &&
        liveAfter.bootToken === bootToken &&
        liveAfter.effectiveStateDir === authority.effectiveStateDir;
      if (!authorityUnchanged) {
        this.invalidateProviderListCache();
        throw new LocalProviderAuthError(
          "local_host_unavailable",
          "Local host policy or session changed while reading providers. Try again.",
        );
      }
      const liveAge = this.now() - fetchStartedAtMs;
      if (liveAge >= 0 && liveAge < PROVIDER_LIST_CACHE_TTL_MS) {
        if (this.providerListCache.size >= 16) {
          const oldest = this.providerListCache.keys().next().value;
          if (oldest !== undefined) this.providerListCache.delete(oldest);
        }
        this.providerListCache.set(cacheKey, {
          generation: fetchGeneration,
          providers,
          fetchedAtMs: fetchStartedAtMs,
        });
      }
      return { providers };
    });
  }

  async configureProvider(
    pinned: PinnedAccountContext,
    input: {
      readonly instanceId: string;
      readonly enabled?: boolean;
      readonly binaryPath?: string | null;
      readonly usageAccess?: "allowed" | "denied";
    },
    signal?: AbortSignal,
  ): Promise<{ readonly provider: LocalProviderSummary }> {
    this.invalidateProviderListCache();
    return this.serialize(async () => {
      this.invalidateProviderListCache();
      signal?.throwIfAborted();
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const assertAllowedCurrent = () => {
        signal?.throwIfAborted();
        assertCurrent(instanceId);
      };
      const { session, ephemeral } = await this.ensureSession(pinned, host, bootToken, assertAllowedCurrent);
      try {
        const provider = await configureLocalEngineProvider(
          session.transport,
          input,
          allowedProviders,
          assertAllowedCurrent,
          this.binaryOptions,
        );
        return { provider };
      } finally {
        if (ephemeral && this.session !== session) {
          await session.closeTransport().catch(() => undefined);
        }
      }
    });
  }

  async startAuth(
    pinned: PinnedAccountContext,
    input: { readonly instanceId: string; readonly methodId?: string },
  ): Promise<{ readonly auth: LocalProviderAuthState }> {
    this.invalidateProviderListCache();
    return this.serialize(async () => {
      this.invalidateProviderListCache();
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const { session } = await this.ensureSession(pinned, host, bootToken, () => assertCurrent(instanceId));
      this.session = session;

      if (session.auth) {
        const prev = session.auth;
        session.auth = null;
        if (prev.flowId) {
          await session.transport
            .call("provider.auth.cancel", { instanceId: prev.instanceId, flowId: prev.flowId })
            .catch(() => undefined);
        }
        await prev.unsubscribe().catch(() => undefined);
      }

      const authSlot: NonNullable<ActiveProviderSession["auth"]> = {
        instanceId,
        flowId: null,
        unsubscribe: async () => undefined,
        latest: null,
      };
      session.auth = authSlot;

      try {
        if (!session.transport.subscribe) {
          throw new LocalProviderAuthError("provider_auth_unavailable", "Local engine does not support provider sign-in subscriptions.");
        }
        const rawUnsub = await session.transport.subscribe(
          "provider.auth.subscribe",
          { instanceId },
          {
            onItem: (raw) => {
              if (this.session !== session || session.auth !== authSlot) return;
              try {
                assertCurrent(instanceId);
              } catch {
                void this.reset();
                return;
              }
              const sanitized = sanitizeLocalProviderAuthState(raw, instanceId);
              if (!sanitized) return;
              if (sanitized.flowId) authSlot.flowId = sanitized.flowId;
              authSlot.latest = sanitized;
              this.onAuthEvent?.(sanitized);
              if (
                sanitized.phase === "succeeded" ||
                sanitized.phase === "failed" ||
                sanitized.phase === "cancelled"
              ) {
                const succeeded = sanitized.phase === "succeeded";
                void this.serialize(async () => {
                  if (this.session !== session || session.auth !== authSlot) return;
                  if (succeeded) {
                    this.invalidateProviderListCache();
                    await session.transport
                      .call("server.refreshProviders", { instanceId })
                      .catch(() => undefined);
                  }
                  session.auth = null;
                  await authSlot.unsubscribe().catch(() => undefined);
                  await this.releaseSessionIfIdleUnlocked(session);
                });
              }
            },
            onError: () => {
              if (this.session !== session || session.auth !== authSlot) return;
              void this.serialize(async () => {
                if (this.session !== session || session.auth !== authSlot) return;
                session.auth = null;
                await authSlot.unsubscribe().catch(() => undefined);
                await this.releaseSessionIfIdleUnlocked(session);
              });
            },
          },
          () => assertCurrent(instanceId),
        );
        authSlot.unsubscribe = async () => {
          await Promise.resolve(rawUnsub());
        };
        assertCurrent(instanceId);
        const methodId =
          typeof input.methodId === "string" && input.methodId.trim().length > 0 && input.methodId.trim().length <= 64
            ? input.methodId.trim()
            : undefined;
        const startedRaw = await session.transport.call<Record<string, unknown>>("provider.auth.start", {
          instanceId,
          callbackMode: "server",
          ...(methodId ? { methodId } : {}),
        });
        assertCurrent(instanceId);
        const started =
          sanitizeLocalProviderAuthState(startedRaw, instanceId) ??
          authSlot.latest ?? {
            instanceId,
            phase: "starting" as const,
            flowId: null,
            authorizationUrl: null,
            expiresAt: null,
            message: "Starting sign-in.",
            interaction: null,
          };
        // The interaction can arrive before the RPC returns its initial starting snapshot.
        if (started.phase === "starting" && authSlot.latest?.phase === "waiting" && authSlot.latest.flowId === started.flowId) {
          return { auth: authSlot.latest };
        }
        if (started.flowId) authSlot.flowId = started.flowId;
        authSlot.latest = started;
        return { auth: started };
      } catch (error) {
        if (session.auth === authSlot) {
          session.auth = null;
        }
        await authSlot.unsubscribe().catch(() => undefined);
        await this.releaseSessionIfIdleUnlocked(session);
        throw error;
      }
    });
  }

  async respondAuth(
    pinned: PinnedAccountContext,
    input: {
      readonly instanceId: string;
      readonly flowId: string;
      readonly interactionId: string;
      readonly response: unknown;
    },
  ): Promise<{ readonly auth: LocalProviderAuthState }> {
    return this.serialize(async () => {
      const { bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const response = validateResponseInput(input.response);
      const session = this.session;
      const flowId = typeof input.flowId === "string" ? input.flowId.trim() : "";
      const interactionId = typeof input.interactionId === "string" ? input.interactionId.trim() : "";
      if (
        !flowId ||
        !interactionId ||
        !session ||
        !session.auth ||
        session.loginId !== pinned.loginId ||
        session.ownerUserId !== pinned.userId ||
        session.bootToken !== bootToken ||
        session.auth.instanceId !== instanceId ||
        session.auth.flowId === null ||
        session.auth.flowId !== flowId
      ) {
        throw new LocalProviderAuthError("auth_flow_not_active", "Start provider sign-in again.");
      }
      assertCurrent(instanceId);
      const raw = await session.transport.call<Record<string, unknown>>("provider.auth.respond", {
        instanceId,
        flowId,
        interactionId,
        response,
      });
      assertCurrent(instanceId);
      const updated = sanitizeLocalProviderAuthState(raw, instanceId) ?? {
        instanceId,
        phase: "verifying" as const,
        flowId,
        authorizationUrl: null,
        expiresAt: null,
        message: "Verifying sign-in.",
        interaction: null,
      };
      session.auth.latest = updated;
      return { auth: updated };
    });
  }

  async cancelAuth(
    pinned: PinnedAccountContext,
    input: { readonly instanceId: string; readonly flowId: string },
  ): Promise<{ readonly cancelled: boolean }> {
    return this.serialize(async () => {
      const { bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const requestedFlowId = typeof input.flowId === "string" ? input.flowId.trim() : "";
      const session = this.session;
      if (
        !requestedFlowId ||
        !session ||
        !session.auth ||
        session.loginId !== pinned.loginId ||
        session.ownerUserId !== pinned.userId ||
        session.bootToken !== bootToken ||
        session.auth.instanceId !== instanceId ||
        session.auth.flowId === null ||
        session.auth.flowId !== requestedFlowId
      ) {
        return { cancelled: false };
      }
      assertCurrent(instanceId);
      const flowId = session.auth.flowId;
      const auth = session.auth;
      session.auth = null;
      await session.transport
        .call("provider.auth.cancel", { instanceId, flowId })
        .catch(() => undefined);
      await auth.unsubscribe().catch(() => undefined);
      await this.releaseSessionIfIdleUnlocked(session);
      return { cancelled: true };
    });
  }

  async logoutAuth(
    pinned: PinnedAccountContext,
    input: { readonly instanceId: string },
  ): Promise<{ readonly provider: LocalProviderSummary | null }> {
    this.invalidateProviderListCache();
    return this.serialize(async () => {
      this.invalidateProviderListCache();
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const { session, ephemeral } = await this.ensureSession(pinned, host, bootToken, () => assertCurrent(instanceId));
      try {
        assertCurrent(instanceId);
        await session.transport.call("provider.auth.logout", { instanceId });
        assertCurrent(instanceId);
        const providers = await listLocalEngineProviders(
          session.transport,
          allowedProviders,
          () => assertCurrent(instanceId),
          { refresh: true, instanceId },
        );
        return { provider: providers.find((entry) => entry.instanceId === instanceId) ?? null };
      } finally {
        if (ephemeral && this.session !== session) {
          await session.closeTransport().catch(() => undefined);
        }
      }
    });
  }

  async startInstall(
    pinned: PinnedAccountContext,
    input: { readonly instanceId: string },
  ): Promise<{ readonly install: LocalProviderInstallState }> {
    this.invalidateProviderListCache();
    return this.serialize(async () => {
      this.invalidateProviderListCache();
      const { host, bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const { session } = await this.ensureSession(pinned, host, bootToken, () => assertCurrent(instanceId));
      this.session = session;

      if (session.install) {
        const prev = session.install;
        session.install = null;
        if (prev.operationId) {
          await session.transport
            .call("provider.install.cancel", { instanceId: prev.instanceId, operationId: prev.operationId })
            .catch(() => undefined);
        }
        await prev.unsubscribe().catch(() => undefined);
      }

      const installSlot: NonNullable<ActiveProviderSession["install"]> = {
        instanceId,
        operationId: null,
        unsubscribe: async () => undefined,
        latest: null,
      };
      session.install = installSlot;

      let starting = true;
      let finished = false;
      const observeInstall = (state: LocalProviderInstallState) => {
        if (finished) return;
        if (installSlot.operationId !== null && state.operationId !== installSlot.operationId) return;
        // Subscribing replays the last snapshot, possibly a previous completion. Only
        // live progress can establish the ID before start confirms a terminal snapshot.
        if (!starting || ACTIVE_INSTALL_PHASES.has(state.phase)) {
          installSlot.operationId ??= state.operationId;
        }
        installSlot.latest = state;
        if (starting) return;
        if (TERMINAL_INSTALL_PHASES.has(state.phase)) {
          finished = true;
          void this.serialize(async () => {
            if (this.session !== session || session.install !== installSlot) return;
            if (state.phase === "installed") {
              this.invalidateProviderListCache();
              await session.transport.call("server.refreshProviders", { instanceId }).catch(() => undefined);
            }
            session.install = null;
            await installSlot.unsubscribe().catch(() => undefined);
            await this.releaseSessionIfIdleUnlocked(session);
          });
        }
        this.onInstallEvent?.(state);
      };

      try {
        if (!session.transport.subscribe) {
          throw new LocalProviderAuthError("provider_install_unavailable", "Local engine does not support provider install subscriptions.");
        }
        const rawUnsub = await session.transport.subscribe(
          "provider.install.subscribe",
          { instanceId },
          {
            onItem: (raw) => {
              if (this.session !== session || session.install !== installSlot) return;
              try {
                assertCurrent(instanceId);
              } catch {
                void this.reset();
                return;
              }
              const sanitized = sanitizeLocalProviderInstallState(raw, instanceId);
              if (sanitized) observeInstall(sanitized);
            },
            onError: () => {
              if (this.session !== session || session.install !== installSlot) return;
              void this.serialize(async () => {
                if (this.session !== session || session.install !== installSlot) return;
                session.install = null;
                await installSlot.unsubscribe().catch(() => undefined);
                await this.releaseSessionIfIdleUnlocked(session);
              });
            },
          },
          () => assertCurrent(instanceId),
        );
        installSlot.unsubscribe = async () => {
          await Promise.resolve(rawUnsub());
        };
        assertCurrent(instanceId);
        const raw = await session.transport.call<Record<string, unknown>>("provider.install.start", {
          instanceId,
        });
        assertCurrent(instanceId);
        starting = false;
        const reply = sanitizeLocalProviderInstallState(raw, instanceId);
        const early = installSlot.latest;
        // Only live progress or the reply may name the operation; a replayed snapshot may not.
        installSlot.operationId ??= reply?.operationId ?? null;
        const useEarly = early && early.phase !== "idle" && early.operationId === installSlot.operationId &&
          (!reply || !TERMINAL_INSTALL_PHASES.has(reply.phase));
        const started = (useEarly ? early : reply) ?? {
          instanceId,
          phase: "downloading" as const,
          operationId: null,
          version: null,
          installedVersion: null,
          downloadedBytes: null,
          totalBytes: null,
          canRemove: false,
          message: "Installing managed runtime.",
        };
        // Reusing a local runtime can succeed directly in the start reply.
        if (useEarly || TERMINAL_INSTALL_PHASES.has(started.phase)) observeInstall(started);
        return { install: started };
      } catch (error) {
        if (session.install === installSlot) {
          session.install = null;
        }
        await installSlot.unsubscribe().catch(() => undefined);
        await this.releaseSessionIfIdleUnlocked(session);
        throw error;
      }
    });
  }

  async cancelInstall(
    pinned: PinnedAccountContext,
    input: { readonly instanceId: string; readonly operationId: string },
  ): Promise<{ readonly cancelled: boolean }> {
    return this.serialize(async () => {
      const { bootToken, allowedProviders, assertCurrent } = this.verifyOwnerAuthority(pinned);
      const instanceId = assertAllowedLocalProvider(input.instanceId, allowedProviders);
      const requestedOperationId = typeof input.operationId === "string" ? input.operationId.trim() : "";
      const session = this.session;
      if (
        !requestedOperationId ||
        !session ||
        !session.install ||
        session.loginId !== pinned.loginId ||
        session.ownerUserId !== pinned.userId ||
        session.bootToken !== bootToken ||
        session.install.instanceId !== instanceId ||
        session.install.operationId === null ||
        session.install.operationId !== requestedOperationId
      ) {
        return { cancelled: false };
      }
      assertCurrent(instanceId);
      const operationId = session.install.operationId;
      const install = session.install;
      session.install = null;
      await session.transport
        .call("provider.install.cancel", { instanceId, operationId })
        .catch(() => undefined);
      await install.unsubscribe().catch(() => undefined);
      await this.releaseSessionIfIdleUnlocked(session);
      return { cancelled: true };
    });
  }
}
