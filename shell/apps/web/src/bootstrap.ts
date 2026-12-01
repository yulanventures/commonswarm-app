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
  validatePublicShellConfig,
  type ExclusiveLockPort,
  type KeyValueStoragePort,
  type LocalExecutionPort,
  type PublicShellConfig,
} from "../../../packages/contracts/src/index.ts";
import {
  CloudTransportAdapter,
  DirectGoTrueAuth,
} from "../../../packages/cloud-transport/src/index.ts";
import {
  LocalDaemonAdapter,
  type LocalDaemonRpcCaller,
} from "../../../packages/local-daemon/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  accountInvitationApi,
  createInvitationReviewHost,
  scrubAuthCallbackUrl,
  type InvitationReviewHost,
} from "../../../packages/runtime/src/index.ts";

/** The version this client reports, the same one its transport sends with every command. */
const SHELL_CLIENT_VERSION = "0.1.0";

export interface WebShellBootstrapOptions {
  /** Optional pre-configured Phase B local execution port (e.g. Desktop IPC or test adapter). */
  readonly localExecution?: LocalExecutionPort | null;
  /** Optional authenticated local `cswarm` daemon endpoint (`http://127.0.0.1:<port>/rpc` + token or custom RPC caller). */
  readonly localDaemon?: {
    readonly endpointUrl?: string;
    readonly bearerToken?: string;
    readonly rpcCaller?: LocalDaemonRpcCaller;
  } | null;
}

export interface WebShellRuntime {
  readonly config: PublicShellConfig;
  readonly accounts: ShellAccountManager;
  readonly connection: ShellConnectionManager;
  readonly controller: WorkspaceController;
  readonly localExecution: LocalExecutionPort | null;
  readonly authCallbackError: string | null;
  readonly h0LinkJoinEnabled: boolean;
  /** Invitations to whoever is signed in, and the review that joining one requires. */
  readonly invitations: InvitationReviewHost;
}

export type WebShellBootstrapResult =
  | { readonly status: "ready"; readonly runtime: WebShellRuntime }
  | { readonly status: "blocked_frame" }
  | { readonly status: "unconfigured" };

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
  baseUrl: string = (import.meta.env as Record<string, string | undefined>).BASE_URL ?? "/",
): string {
  if (!loc) return "https://commonswarm.com/app";
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  if (normalizedBase.length > 0 && normalizedBase !== "/") {
    if (
      loc.pathname === normalizedBase ||
      loc.pathname === `${normalizedBase}/` ||
      loc.pathname === `${normalizedBase}/index.html` ||
      loc.pathname === `${normalizedBase}/index.html/`
    ) {
      return `${loc.origin}${normalizedBase}`;
    }
  }
  return `${loc.origin}${loc.pathname}`;
}

export function resolveH0LinkJoinEnabled(): boolean {
  const env = import.meta.env as Record<string, string | undefined>;
  const raw = env.PUBLIC_H0_LINK_JOIN ?? env.VITE_PUBLIC_H0_LINK_JOIN ?? readMeta("commonswarm:h0-link-join");
  return raw !== "0";
}

export function resolveWebShellConfig(): PublicShellConfig | null {
  const env = import.meta.env as Record<string, string | undefined>;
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

export async function bootstrapWebShell(options: WebShellBootstrapOptions = {}): Promise<WebShellBootstrapResult> {
  // Always scrub auth callback params synchronously BEFORE any async initialization or error return.
  const rawHref = typeof window !== "undefined" ? window.location.href : null;
  const scrubbed = rawHref ? scrubAuthCallbackUrl(rawHref) : null;
  if (scrubbed?.hadAuthParams && typeof window !== "undefined") {
    window.history.replaceState(null, "", scrubbed.cleanUrl);
  }

  // Defense-in-depth against framing: never hydrate sessions or expose approval actions when framed.
  if (detectEmbeddedFrame()) {
    return { status: "blocked_frame" };
  }

  const config = resolveWebShellConfig();
  if (!config) return { status: "unconfigured" };

  const callbackOriginPath = resolveWebOAuthCallbackUrl();
  const h0LinkJoinEnabled = resolveH0LinkJoinEnabled();
  const allowLoopbackHttp = Boolean((import.meta.env as Record<string, unknown>).DEV);

  const goTrue = new DirectGoTrueAuth({
    config,
    configOptions: { allowLoopbackHttp },
  });

  // Pass raw browser storage and Web Locks directly so ShellAccountManager fails closed
  // to isolated in-memory storage if EITHER localStorage or navigator.locks is unavailable.
  const accounts = new ShellAccountManager({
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

  let authCallbackError: string | null = null;
  if (rawHref && scrubbed?.hadAuthParams) {
    try {
      await accounts.completeOAuthCallback({
        rawCallbackUrl: rawHref,
        replaceUrl: () => {},
      });
    } catch (err) {
      authCallbackError = err instanceof Error ? err.message : String(err);
    }
  }

  if (!accounts.getActiveAccount()) {
    await accounts.restorePersistedAccount();
  }

  const transport = new CloudTransportAdapter({
    config,
    configOptions: { allowLoopbackHttp },
    getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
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
  const controller = new WorkspaceController({ accounts, connection });

  // Invitations have their own client: the edge takes a different envelope for them, and each
  // request must be tied to one account. A different account gets a different client.
  const invitations = createInvitationReviewHost({
    activeAccount: () => {
      const active = accounts.getActiveAccount();
      return active ? { userId: active.userId, loginId: active.loginId } : null;
    },
    onAccountsChange: (listener) => accounts.onChange(listener),
    apiFor: (account) =>
      accountInvitationApi({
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

  if (accounts.getActiveAccount()) {
    const pinned = accounts.pinContext();
    if (localDaemonAdapter && pinned) {
      await localDaemonAdapter.connect(pinned).catch(() => {});
    }
    void controller.loadAccountOverview();
  }

  return {
    status: "ready",
    runtime: { config, accounts, connection, controller, localExecution, authCallbackError, h0LinkJoinEnabled, invitations },
  };
}
