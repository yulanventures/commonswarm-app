/**
 * Web shell bootstrap (Milestone A1).
 *
 * Security invariants enforced at startup:
 * - Public-anon-key-only config validated via validatePublicShellConfig (service_role refused).
 * - Isolated `commonswarm:shell:v1:` localStorage + navigator.locks namespace (zero collision
 *   with live `site/` `/app` slots).
 * - Synchronous OAuth callback URL scrub BEFORE initialize() or any React mount.
 */
import {
  shellAccountsStorageKey,
  validatePublicShellConfig,
  type ExclusiveLockPort,
  type KeyValueStoragePort,
  type LocalExecutionPort,
  type PublicShellConfig,
} from "../../../packages/contracts/src/index.ts";
import {
  CloudTransportAdapter,
  DirectGoTrueAuth,
  SupabaseMemberRealtimeClient,
} from "../../../packages/cloud-transport/src/index.ts";
import {
  LocalDaemonAdapter,
  type LocalDaemonRpcCaller,
} from "../../../packages/local-daemon/src/index.ts";
import {
  ComposerDraftStore,
  LastViewStore,
  ShellAccountManager,
  ShellConnectionManager,
  StaleContextError,
  WorkspaceController,
  accountInvitationApi,
  createInvitationReviewHost,
  type DraftStoragePort,
  type InvitationReviewHost,
} from "../../../packages/runtime/src/index.ts";
import {
  clearAgentMoveJournalForAccount,
  clearAllAgentMoveJournals,
  clearAllRemoteAgentLaunchJournals,
  clearRemoteAgentLaunchJournalForAccount,
  type RemoteAgentLaunchStorage,
  type ControlKeyStore,
  type RelayWebSocketFactory,
} from "../../../packages/session-client/src/index.ts";
import {
  createDesktopSessionWebSocketFactory,
  detectDesktopSessionBridge,
} from "./agent-dm/desktop-session-socket.ts";
import { scrubAuthCallbackUrlOnArrival } from "./lib/auth-callback.ts";
import {
  createWebControlKeyLifecycle,
  type CloudControlKeyRevokeResult,
  type CloudControlKeyRevoker,
  type PendingControlKeyRevocation,
} from "./agent-dm/fenced-control-key-store.ts";
import type { StockPairingConnectionPort, StockPairingController } from "./company/stock-pairing.ts";
import type { StockRelayPairing } from "./upstream-shims/lib/stock-remote.ts";
import { clearStockUiLocalStorage } from "./upstream-shims/lib/stock-settings-storage.ts";
import {
  DesktopAccountManagerAdapter,
  createSyncedDesktopTransport,
  desktopInvitationApi,
  detectDesktopShellBridge,
  type DesktopAuthController,
  type DesktopShellBridge,
} from "./desktop-bridge.ts";

/** The version this client reports, the same one its transport sends with every command. */
const SHELL_CLIENT_VERSION = "0.1.0";

export interface WebShellBootstrapOptions {
  /** A router entry can scrub its URL before the workspace route mounts. Null means no callback. */
  readonly capturedCallbackUrl?: string | null;
  /** Optional pre-configured Phase B local execution port (e.g. Desktop IPC or test adapter). */
  readonly localExecution?: LocalExecutionPort | null;
  /** Optional authenticated local `cswarm` daemon endpoint (`http://127.0.0.1:<port>/rpc` + token or custom RPC caller). */
  readonly localDaemon?: {
    readonly endpointUrl?: string;
    readonly bearerToken?: string;
    readonly rpcCaller?: LocalDaemonRpcCaller;
  } | null;
  /** Optional custom session WebSocket factory (defaults to Electron main IPC bridge when packaged in Desktop). */
  readonly sessionWebSocketFactory?: RelayWebSocketFactory;
  /** Optional explicit Desktop preload bridge override (defaults to `window.commonswarmDesktop` when present). */
  readonly desktopBridge?: DesktopShellBridge | null;
  readonly stockRelayPairing?: StockRelayPairing;
}

export interface WebShellRuntime {
  readonly config: PublicShellConfig;
  readonly accounts: ShellAccountManager;
  readonly connection: ShellConnectionManager;
  readonly controller: WorkspaceController;
  readonly drafts: ComposerDraftStore;
  readonly lastView?: LastViewStore;
  readonly localExecution: LocalExecutionPort | null;
  readonly authCallbackError: string | null;
  /** One shot after a successful Web redirect. The caller matches a current directory entry. */
  readonly takeVerifiedSelection?: (loginId: string, workspaceId: string) => string | undefined;
  readonly h0LinkJoinEnabled: boolean;
  /** Present when running inside packaged Electron Desktop (`window.commonswarmDesktop`): OAuth runs in external browser via main process. */
  readonly desktopAuth?: DesktopAuthController;
  /** Invitations to whoever is signed in, and the review that joining one requires. */
  readonly invitations: InvitationReviewHost;
  /** Scoped ECDSA P-256 OwnerControlKey + pinned host identity store (IndexedDB / memory), fenced across sign-out erasure. */
  readonly controlKeyStore?: ControlKeyStore;
  /** Optional desktop-main-backed WebSocket factory for Cloud Relay & local Host Broker UDS sessions. */
  readonly sessionWebSocketFactory?: RelayWebSocketFactory;
  readonly stockRelayPairing?: StockRelayPairing;
  readonly stockPairing?: StockPairingController;
  /** Sign out one account and await tracked IndexedDB private control-key erasure (retaining D5 public pins/floors; rejects if cleanup fails). */
  readonly signOutAccount?: (loginId: string) => Promise<void>;
  /** Sign out all accounts and await tracked IndexedDB private control-key erasure (retaining D5 public pins/floors; rejects if any cleanup fails). */
  readonly signOutAllAccounts?: () => Promise<void>;
  /** Per-owner cloud control keys whose local private key was erased while offline/failed server revocation is still pending. */
  readonly listPendingControlKeyRevocations?: (userId: string) => readonly PendingControlKeyRevocation[];
  /** Retry pending cloud control-key revocations for the pinned owner and clear acknowledged entries. */
  readonly retryPendingControlKeyRevocations?: (
    pinned: import("../../../packages/contracts/src/auth.ts").PinnedAccountContext,
    options?: { readonly signal?: AbortSignal },
  ) => Promise<{
    readonly cleared: readonly string[];
    readonly pending: readonly PendingControlKeyRevocation[];
  }>;
}

export type WebShellBootstrapResult =
  | { readonly status: "ready"; readonly runtime: WebShellRuntime }
  | { readonly status: "blocked_frame" }
  | { readonly status: "unconfigured" };

export function createBrowserRemoteAgentLaunchStorage(): RemoteAgentLaunchStorage | null {
  try {
    if (typeof window === "undefined" || !window.localStorage) return null;
    return window.localStorage;
  } catch {
    return null;
  }
}

/**
 * Runtime defense-in-depth clickjacking guard paired with HTTP `frame-ancestors 'none'`
 * and `X-Frame-Options: DENY`. Fails closed if window is framed or top access throws.
 */
export function detectEmbeddedFrame(win: { self?: unknown; top?: unknown } | undefined = typeof window !== "undefined" ? window : undefined): boolean {
  if (!win) return false;
  try {
    return win.self !== win.top;
  } catch {
    return true;
  }
}

function readMeta(name: string): string | undefined {
  if (typeof document === "undefined") return undefined;
  const el = document.querySelector<HTMLMetaElement>(`meta[name="${name}"]`);
  const content = el?.content?.trim();
  return content && content.length > 0 ? content : undefined;
}

export function resolveWebOAuthCallbackUrl(
  loc: { origin: string; pathname: string } | undefined = typeof window !== "undefined" ? window.location : undefined,
  baseUrl: string = ((import.meta.env ?? {}) as Record<string, string | undefined>).BASE_URL ?? "/",
): string {
  if (!loc) return "https://commonswarm.com/app";
  return `${loc.origin}${baseUrl.replace(/\/+$/, "") || "/"}`;
}

export function resolveH0LinkJoinEnabled(): boolean {
  const env = (import.meta.env ?? {}) as Record<string, string | undefined>;
  const raw = env.PUBLIC_H0_LINK_JOIN ?? env.VITE_PUBLIC_H0_LINK_JOIN ?? readMeta("commonswarm:h0-link-join");
  return raw !== "0";
}

export function resolveWebShellConfig(): PublicShellConfig | null {
  const env = (import.meta.env ?? {}) as Record<string, string | undefined>;
  const apiUrl = env.PUBLIC_SUPABASE_URL ?? env.VITE_PUBLIC_SUPABASE_URL ?? readMeta("commonswarm:url");
  const anonKey = env.PUBLIC_SUPABASE_ANON_KEY ?? env.VITE_PUBLIC_SUPABASE_ANON_KEY ?? readMeta("commonswarm:anon-key");
  const mcpOrigin = env.PUBLIC_MCP_ORIGIN ?? env.VITE_PUBLIC_MCP_ORIGIN ?? readMeta("commonswarm:mcp-origin");
  if (!apiUrl || !anonKey) return null;
  const allowLoopbackHttp = Boolean(env.DEV);
  return validatePublicShellConfig({ apiUrl, anonKey, mcpOrigin }, { allowLoopbackHttp });
}

function createBrowserStorage(): KeyValueStoragePort | null {
  try {
    if (typeof window === "undefined" || !window.localStorage) return null;
    return {
      getItem: (key) => window.localStorage.getItem(key),
      setItem: (key, value) => window.localStorage.setItem(key, value),
      removeItem: (key) => window.localStorage.removeItem(key),
    };
  } catch {
    return null;
  }
}

export function createBrowserDraftStorage(): DraftStoragePort | null {
  try {
    if (typeof window === "undefined" || !window.localStorage) return null;
    return {
      getItem: (key) => window.localStorage.getItem(key),
      setItem: (key, value) => window.localStorage.setItem(key, value),
      removeItem: (key) => window.localStorage.removeItem(key),
      keys: () => {
        const out: string[] = [];
        for (let i = 0; i < window.localStorage.length; i += 1) {
          const key = window.localStorage.key(i);
          if (key !== null) out.push(key);
        }
        return out;
      },
    };
  } catch {
    return null;
  }
}

function createBrowserLocks(): ExclusiveLockPort | null {
  try {
    if (typeof navigator === "undefined" || !navigator.locks) return null;
    return {
      request: <T,>(name: string, fn: () => Promise<T>): Promise<T> =>
        navigator.locks.request(name, { mode: "exclusive" }, () => fn()),
    };
  } catch {
    return null;
  }
}

function createBrowserSessionStorage(): KeyValueStoragePort | null {
  try {
    if (typeof window === "undefined" || !window.sessionStorage) return null;
    return {
      getItem: (key) => window.sessionStorage.getItem(key),
      setItem: (key, value) => window.sessionStorage.setItem(key, value),
      removeItem: (key) => window.sessionStorage.removeItem(key),
    };
  } catch {
    return null;
  }
}

function parseAuthoritativeRevokeAck(
  body: unknown,
  requestedKeyIdLower: string,
): CloudControlKeyRevokeResult | null {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return null;
  }
  const rec = body as Record<string, unknown>;
  const ackKeyId = typeof rec.key_id === "string" ? rec.key_id.trim().toLowerCase() : "";
  if (ackKeyId !== requestedKeyIdLower) {
    return null;
  }
  if (
    rec.status === "accepted" &&
    rec.ok === true &&
    (rec.already_revoked === true ||
      (typeof rec.revoked_at === "string" && rec.revoked_at.trim().length > 0))
  ) {
    return {
      status: rec.already_revoked === true ? "already_revoked" : "revoked",
      keyId: requestedKeyIdLower,
    };
  }
  return null;
}

/**
 * Create an authoritative `revoke_owner_control_key` revoker for Web bearer and Desktop IPC paths.
 *
 * Security invariants:
 * - Bearer POST uses `redirect: "error"` and explicitly refuses HTTP 300-399 responses without
 *   following redirects so bearer credentials are never forwarded across redirect hops.
 * - Clears a pending revocation ONLY on an authoritative HTTP 200 structured command response
 *   confirming revocation of that exact `key_id`, or an explicit typed command-handler JSON error
 *   specifically proving that exact `key_id` does not exist (`control_key_not_found` + matching
 *   `key_id`). NEVER clears on generic HTTP 404, 3xx, 5xx, malformed payloads, or wrong `key_id`.
 */
export function createCloudControlKeyRevoker(options: {
  readonly config: Pick<PublicShellConfig, "apiUrl" | "anonKey">;
  readonly getConnection?: () => ShellConnectionManager | null;
  readonly fetchFn?: typeof fetch;
  readonly timeoutMs?: number;
}): CloudControlKeyRevoker {
  const fetchFn = options.fetchFn ?? ((input, init) => globalThis.fetch(input, init));
  const timeoutMs = options.timeoutMs ?? 4_000;

  return async ({ keyId, accessToken, pinned, signal }) => {
    const requestedKeyIdLower = keyId.trim().toLowerCase();
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(new Error("Revocation timed out.")), timeoutMs);
    const onOuterAbort = () => abort.abort(signal?.reason);
    signal?.addEventListener("abort", onOuterAbort, { once: true });
    try {
      if (accessToken) {
        const endpoint = new URL("/functions/v1/command", options.config.apiUrl);
        const res = await fetchFn(endpoint, {
          method: "POST",
          redirect: "error",
          headers: {
            apikey: options.config.anonKey,
            authorization: `Bearer ${accessToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            command_id: globalThis.crypto.randomUUID(),
            client_version: SHELL_CLIENT_VERSION,
            command: { kind: "revoke_owner_control_key", key_id: requestedKeyIdLower },
          }),
          cache: "no-store",
          signal: abort.signal,
        });
        if (res.status >= 300 && res.status < 400) {
          throw new Error(`Refused redirect (HTTP ${res.status}) during control key revocation.`);
        }
        const rawBody = await res.json().catch(() => null);
        const body =
          rawBody && typeof rawBody === "object" && !Array.isArray(rawBody)
            ? (rawBody as Record<string, unknown>)
            : null;
        if (res.status === 200) {
          const ack = parseAuthoritativeRevokeAck(body, requestedKeyIdLower);
          if (ack) {
            return ack;
          }
          throw new Error("Control key revocation response did not confirm exact key_id.");
        }
        if (
          res.status === 404 &&
          body !== null &&
          body.error === "control_key_not_found" &&
          typeof body.key_id === "string" &&
          body.key_id.trim().toLowerCase() === requestedKeyIdLower
        ) {
          return { status: "key_not_found", keyId: requestedKeyIdLower };
        }
        throw new Error(typeof body?.error === "string" ? body.error : `HTTP ${res.status}`);
      }
      const connection = options.getConnection?.() ?? null;
      if (pinned && connection) {
        const body = await connection.command<Record<string, unknown>>(
          pinned,
          {
            commandId: globalThis.crypto.randomUUID(),
            workspaceId: "account",
            scope: "account",
            command: { kind: "revoke_owner_control_key", key_id: requestedKeyIdLower },
          },
          abort.signal,
        );
        const ack = parseAuthoritativeRevokeAck(body, requestedKeyIdLower);
        if (ack) {
          return ack;
        }
        throw new Error("Control key revocation response did not confirm exact key_id.");
      }
      throw new Error("No session credentials available to revoke control key.");
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onOuterAbort);
    }
  };
}

export async function bootstrapWebShell(options: WebShellBootstrapOptions = {}): Promise<WebShellBootstrapResult> {
  // Always scrub auth callback params synchronously BEFORE any async initialization or error return.
  const rawHref = options.capturedCallbackUrl === undefined
    ? scrubAuthCallbackUrlOnArrival()
    : options.capturedCallbackUrl;

  // Defense-in-depth against framing: never hydrate sessions or expose approval actions when framed.
  if (detectEmbeddedFrame()) {
    return { status: "blocked_frame" };
  }

  const config = resolveWebShellConfig();
  if (!config) return { status: "unconfigured" };

  const callbackOriginPath = resolveWebOAuthCallbackUrl();
  const h0LinkJoinEnabled = resolveH0LinkJoinEnabled();
  const allowLoopbackHttp = Boolean(((import.meta.env ?? {}) as Record<string, unknown>).DEV);

  const desktopShellBridge =
    options.desktopBridge !== undefined ? options.desktopBridge : detectDesktopShellBridge();
  const desktopAccounts = desktopShellBridge
    ? new DesktopAccountManagerAdapter({ bridge: desktopShellBridge, apiUrl: config.apiUrl })
    : null;

  let accounts: ShellAccountManager;
  let authCallbackError: string | null = null;
  let verified: { loginId: string; workspaceId: string | null; selection?: string } | undefined;
  let desktopAuth: DesktopAuthController | undefined;

  if (desktopAccounts) {
    accounts = desktopAccounts.asShellAccountManager();
    desktopAuth = desktopAccounts.createDesktopAuthController();
    try {
      await desktopAccounts.restorePersistedAccount();
    } catch (err) {
      authCallbackError = err instanceof Error ? err.message : String(err);
    }
  } else {
    const goTrue = new DirectGoTrueAuth({
      config,
      configOptions: { allowLoopbackHttp },
    });

    // Pass raw browser storage and Web Locks directly so ShellAccountManager fails closed
    // to isolated in-memory storage if EITHER localStorage or navigator.locks is unavailable.
    accounts = new ShellAccountManager({
      config,
      configOptions: { allowLoopbackHttp },
      goTrue,
      storage: createBrowserStorage(),
      locks: createBrowserLocks(),
      attemptStorage: createBrowserSessionStorage(),
      registeredCallbackUrls: [callbackOriginPath],
      replaceUrl: (cleanUrl) => {
        if (typeof window !== "undefined") {
          window.history.replaceState(null, "", cleanUrl);
        }
      },
    });

    if (rawHref) {
      try {
        const result = await accounts.completeOAuthCallback({
          rawCallbackUrl: rawHref,
          replaceUrl: () => {},
        });
        verified = result.verifiedExistingLogin;
      } catch (err) {
        authCallbackError = err instanceof Error ? err.message : String(err);
      }
    }

    if (!accounts.getActiveAccount()) {
      await accounts.restorePersistedAccount();
    }
  }

  // Persist composer drafts strictly per-account under `commonswarm:shell:v1:drafts:<originHash>:<loginId>`
  // serialized with ShellAccountManager's `registry -> slot` lock boundary, only when durable
  // multi-tab account persistence is available; fail closed to memory otherwise.
  const drafts = new ComposerDraftStore({
    originHash: accounts.originHash,
    storage: accounts.sharedPersistenceAvailable ? createBrowserDraftStorage() : null,
    accounts,
  });

  // Desktop's main-owned account adapter also implements the ownership lock
  // and sign-out erasure hooks. Only remember a workspace ID for that login.
  const lastView = new LastViewStore({
    originHash: accounts.originHash,
    storage: desktopAccounts || accounts.sharedPersistenceAvailable ? createBrowserDraftStorage() : null,
    accounts,
  });

  // Persist non-extractable ECDSA P-256 OwnerControlKey handles & pinned host Ed25519 identities
  // in IndexedDB ONLY when paired with durable localStorage fencing + Web Locks; fail closed to
  // ephemeral memory otherwise. Synchronously fence and track erasure as part of sign-out while
  // retaining per-owner public pins & protocol floors (D5) and tracking offline cloud revocations.
  let connectionRef: ShellConnectionManager | null = null;
  const revokeCloudControlKey = createCloudControlKeyRevoker({
    config,
    getConnection: () => connectionRef,
  });
  const keyLocks = createBrowserLocks();
  const durableKeys = (desktopAccounts || accounts.sharedPersistenceAvailable) && keyLocks;
  const controlKeyLifecycle = createWebControlKeyLifecycle({
    accounts,
    apiUrl: config.apiUrl,
    fenceStorage: durableKeys ? createBrowserDraftStorage() : null,
    locks: keyLocks,
    revokeCloudControlKey,
  });
  // Retry any durable pending-erasure fence left behind by an interrupted/failed prior tab.
  // Any scope that still fails stays fenced until a subsequent clearScope succeeds.
  void controlKeyLifecycle.reconcilePendingErasures();

  if (typeof window !== "undefined" && accounts.sharedPersistenceAvailable) {
    const accountsKey = shellAccountsStorageKey(accounts.originHash);
    window.addEventListener("storage", (event) => {
      if (event.key === null || event.key === accountsKey) {
        const currentAccounts = accounts.getAccounts();
        const activeLoginId = accounts.getActiveAccount()?.loginId ?? null;
        drafts.reconcileAccounts(currentAccounts, activeLoginId);
        lastView.reconcileAccounts(currentAccounts, activeLoginId);
        void controlKeyLifecycle.reconcileExternalAccountChange();
      }
    });
  }

  const controlKeyStore = controlKeyLifecycle.controlKeyStore;
  const launchJournalStorage = accounts.sharedPersistenceAvailable ? createBrowserRemoteAgentLaunchStorage() : null;
  clearStockUiLocalStorage();
  let lastStockScopeKey = `${accounts.getActiveAccount()?.loginId ?? ""}:${accounts.getActiveWorkspaceId() ?? ""}`;
  accounts.onChange(() => {
    const nextScopeKey = `${accounts.getActiveAccount()?.loginId ?? ""}:${accounts.getActiveWorkspaceId() ?? ""}`;
    if (nextScopeKey !== lastStockScopeKey) {
      lastStockScopeKey = nextScopeKey;
      clearStockUiLocalStorage();
    }
  });
  const signOutAccount = async (loginId: string): Promise<void> => {
    const targetAccount = accounts.getAccounts().find((a) => a.loginId === loginId) ?? null;
    await controlKeyLifecycle.signOutAccount(loginId);
    if (targetAccount) {
      clearRemoteAgentLaunchJournalForAccount(launchJournalStorage, accounts.originHash, targetAccount.userId);
      clearAgentMoveJournalForAccount(launchJournalStorage, accounts.originHash, targetAccount.userId);
    }
    clearStockUiLocalStorage();
  };
  const signOutAllAccounts = async (): Promise<void> => {
    await controlKeyLifecycle.signOutAllAccounts();
    clearAllRemoteAgentLaunchJournals(launchJournalStorage);
    clearAllAgentMoveJournals(launchJournalStorage);
    clearStockUiLocalStorage();
  };

  let realtime: SupabaseMemberRealtimeClient | undefined;
  if (
    !desktopShellBridge &&
    typeof WebSocket === "function" &&
    typeof config.apiUrl === "string" &&
    typeof config.anonKey === "string"
  ) {
    try {
      realtime = new SupabaseMemberRealtimeClient({
        apiUrl: config.apiUrl,
        anonKey: config.anonKey,
      });
    } catch {
      realtime = undefined;
    }
  }

  const transport =
    desktopShellBridge && desktopAccounts
      ? createSyncedDesktopTransport(desktopShellBridge, desktopAccounts)
      : new CloudTransportAdapter({
          config,
          configOptions: { allowLoopbackHttp },
          getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
          realtime,
        });

  let localExecution: LocalExecutionPort | null = options.localExecution ?? null;
  let localDaemonAdapter: LocalDaemonAdapter | null = null;
  if (!localExecution && options.localDaemon) {
    localDaemonAdapter = new LocalDaemonAdapter({
      endpointUrl: options.localDaemon.endpointUrl,
      bearerToken: options.localDaemon.bearerToken,
      rpcCaller: options.localDaemon.rpcCaller,
      realtimeDelegate: transport,
    });
    localExecution = localDaemonAdapter;
  }

  const connection = new ShellConnectionManager({ transport });
  connectionRef = connection;
  if (desktopShellBridge && typeof desktopShellBridge.onRealtimeEvent === "function") {
    desktopShellBridge.onRealtimeEvent((event) => {
      if (event.kind !== "system_resume") return;
      const active = accounts.getActiveAccount();
      if (
        !active ||
        active.loginId !== event.loginId ||
        accounts.getActiveWorkspaceId() !== event.workspaceId ||
        accounts.getViewGeneration() !== event.viewGeneration
      ) {
        return;
      }
      connection.reconnectIfActive("system_resume");
    });
  } else if (!desktopShellBridge) {
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener("online", () => {
        connection.reconnectIfActive("network_online");
      });
    }
    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      let hiddenAtMs: number | null = document.visibilityState === "hidden" ? Date.now() : null;
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "hidden") {
          hiddenAtMs = Date.now();
          return;
        }
        if (document.visibilityState === "visible") {
          const hiddenDurationMs = hiddenAtMs !== null ? Date.now() - hiddenAtMs : 0;
          hiddenAtMs = null;
          const status = connection.getStatus();
          if (status === "error" || status === "reconnecting" || hiddenDurationMs >= 5_000) {
            connection.reconnectIfActive("visibility_resume");
          }
        }
      });
    }
  }
  const swrStorage =
    accounts.sharedPersistenceAvailable || Boolean(desktopAccounts)
      ? createBrowserDraftStorage()
      : null;
  const controller = new WorkspaceController({
    accounts,
    connection,
    ...(swrStorage ? { storage: swrStorage } : {}),
  });
  // A command invalidates reads already in flight. Let the sidebar discover hosts and reuse
  // existing keys immediately, but never interrupt workspace startup to register a new key.
  let initialReads: Promise<void> = Promise.resolve();
  const pairingConnection: StockPairingConnectionPort = {
    read: connection.read.bind(connection),
    async command(pinned, request, signal) {
      if (request.command.kind === "register_owner_control_key" && request.command.account_trust === true) {
        if (signal?.aborted) throw new StaleContextError();
        const ready = initialReads.then(() => controller.waitForDirectoryReads(pinned, signal));
        if (signal) {
          // Leaving the directory must release the login lock even when an
          // unrelated file or roster read on the old screen is still pending.
          let stop!: () => void;
          const cancelled = new Promise<void>((resolve) => { stop = resolve; });
          signal.addEventListener("abort", stop, { once: true });
          try { await Promise.race([ready, cancelled]); }
          finally { signal.removeEventListener("abort", stop); }
        } else {
          await ready;
        }
        if (signal?.aborted || !pinned.isCurrent(pinned.workspaceId) || controller.getState().authRecoveryRequired ||
            connection.getStatus() === "auth_expired") {
          throw new StaleContextError();
        }
      }
      return connection.command(pinned, request, signal);
    },
  };
  let stockPairingPromise: Promise<StockPairingController> | null = null;
  const loadStockPairing = (): Promise<StockPairingController> => {
    stockPairingPromise ??= import("./company/stock-pairing.ts")
      .then(({ createStockPairing }) =>
        createStockPairing(config, controlKeyStore, pairingConnection, {
          locks: keyLocks,
          clientKind: desktopAccounts ? "desktop" : "web",
          awaitScopeErasure: (userId) => controlKeyLifecycle.awaitScopeErasureIfPending(userId),
          onCloudKeysObserved: (userId, keys) =>
            controlKeyLifecycle.reconcilePendingControlKeyRevocations(userId, keys),
        }),
      )
      .catch((error: unknown) => {
        stockPairingPromise = null;
        throw error;
      });
    return stockPairingPromise;
  };
  const stockPairing: StockPairingController = {
    ensureKey: (...args) => loadStockPairing().then((p) => p.ensureKey(...args)),
    pinHost: (...args) => loadStockPairing().then((p) => p.pinHost(...args)),
    resolve: (...args) => loadStockPairing().then((p) => p.resolve(...args)),
    pair: (...args) => loadStockPairing().then((p) => p.pair(...args)),
    isActive: (...args) => loadStockPairing().then((p) => p.isActive(...args)),
    sendHostUpdate: (...args) => loadStockPairing().then((p) => p.sendHostUpdate(...args)),
  };

  // Invitations have their own client: the edge takes a different envelope for them, and each
  // request must be tied to one account. A different account gets a different client.
  const invitations = createInvitationReviewHost({
    activeAccount: () => {
      const active = accounts.getActiveAccount();
      return active ? { userId: active.userId, loginId: active.loginId } : null;
    },
    onAccountsChange: (listener) => accounts.onChange(listener),
    apiFor: (account) =>
      desktopShellBridge && desktopAccounts
        ? desktopInvitationApi({
            bridge: desktopShellBridge,
            accounts: desktopAccounts,
            account,
            uuid: () => globalThis.crypto.randomUUID(),
            onSessionExpired: () => controller.noteSessionExpired(),
          })
        : accountInvitationApi({
            apiUrl: config.apiUrl,
            anonKey: config.anonKey,
            clientVersion: SHELL_CLIENT_VERSION,
            account,
            session: {
              pin: () => accounts.pinContext(),
              getAccessToken: (pinned) => accounts.getValidAccessToken(pinned),
              onSessionExpired: () => controller.noteSessionExpired(),
            },
            uuid: () => globalThis.crypto.randomUUID(),
          }),
  });

  let lastSaved: { loginId: string; workspaceId: string } | null = null;
  controller.subscribe(() => {
    const state = controller.getState();
    const loginId = state.activeAccount?.loginId;
    const workspaceId = state.activeWorkspaceId;
    if (!loginId || !workspaceId || state.authRecoveryRequired) {
      lastSaved = null;
      return;
    }
    if (lastSaved?.loginId === loginId && lastSaved.workspaceId === workspaceId) return;
    if (!state.listsLoaded || !state.workspaces.some((ws) => ws.workspaceId === workspaceId && !ws.archivedAt)) return;
    lastSaved = { loginId, workspaceId };
    lastView.rememberWorkspace(loginId, workspaceId);
  });
  const startWorkspace = () => {
    const pinned = accounts.pinContext();
    if (!pinned) return;
    initialReads = controller.bootstrapInitialWorkspace({
      preferredWorkspaceId: pinned.workspaceId,
      workspaceHint: (verified?.loginId === pinned.loginId ? verified.workspaceId : null) ??
        lastView.getAccountView(pinned.loginId)?.lastWorkspaceId ?? null,
    });
    // With a workspace, directory sync enrolls even on the first computer. Onboarding has
    // no directory. Use the same account-scoped proof while the primary sign-in is fresh.
    void initialReads.then(async () => {
      const state = controller.getState();
      if (options.stockRelayPairing || !pinned.isCurrent(null) || state.authRecoveryRequired ||
          state.loading || state.error || state.workspaces.length !== 0) return;
      await stockPairing.ensureKey(pinned);
    }).catch(() => {
      // Workspace startup owns its errors. A later directory sync retries transient failures.
    });
  };

  if (desktopAccounts) {
    let lastDesktopLoginId = accounts.getActiveAccount()?.loginId ?? null;
    accounts.onChange(() => {
      const nextLoginId = accounts.getActiveAccount()?.loginId ?? null;
      if (nextLoginId && nextLoginId !== lastDesktopLoginId) {
        lastDesktopLoginId = nextLoginId;
        startWorkspace();
      } else {
        lastDesktopLoginId = nextLoginId;
      }
    });
  }

  const desktopBridge = detectDesktopSessionBridge();
  const sessionWebSocketFactory: RelayWebSocketFactory | undefined =
    options.sessionWebSocketFactory ??
    (desktopBridge
      ? createDesktopSessionWebSocketFactory(desktopBridge, () => {
          const active = accounts.getActiveAccount();
          if (!active) return null;
          return {
            loginId: active.loginId,
            workspaceId: accounts.getActiveWorkspaceId(),
            viewGeneration: accounts.getViewGeneration(),
          };
        })
      : undefined);

  if (accounts.getActiveAccount()) {
    const pinned = accounts.pinContext();
    if (localDaemonAdapter && pinned) {
      await localDaemonAdapter.connect(pinned).catch(() => {});
    }
    startWorkspace();
  }

  return {
    status: "ready",
    runtime: {
      config,
      accounts,
      connection,
      controller,
      drafts,
      lastView,
      localExecution,
      authCallbackError,
      takeVerifiedSelection(loginId, workspaceId) {
        const completed = verified;
        verified = undefined;
        return completed?.loginId === loginId && completed.workspaceId === workspaceId ? completed.selection : undefined;
      },
      h0LinkJoinEnabled,
      ...(desktopAuth ? { desktopAuth } : {}),
      invitations,
      controlKeyStore,
      ...(sessionWebSocketFactory ? { sessionWebSocketFactory } : {}),
      stockPairing,
      stockRelayPairing: options.stockRelayPairing ?? stockPairing.resolve,
      signOutAccount,
      signOutAllAccounts,
      listPendingControlKeyRevocations: controlKeyLifecycle.listPendingControlKeyRevocations,
      retryPendingControlKeyRevocations: controlKeyLifecycle.retryPendingControlKeyRevocations,
    },
  };
}
