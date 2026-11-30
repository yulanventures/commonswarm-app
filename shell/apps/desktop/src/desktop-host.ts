/**
 * Main-process authoritative DesktopHost for CommonSwarm Desktop (Milestone A2).
 *
 * Owns ALL credentials, OAuth flows, account/workspace authority, and cloud transport
 * exclusively inside the Electron main process:
 * - Credentials encrypted via `EncryptedDesktopCredentialStore` (Electron `safeStorage`;
 *   fails closed on unavailable or `basic_text` backends).
 * - Every IPC invocation passes `assertTrustedIpcSender` (top-level `mainFrame` + exact
 *   trusted origin), strict payload schema validation, and authoritative
 *   `(loginId, workspaceId, viewGeneration)` comparison before touching network/state.
 * - Responses and errors pass through `stripSecretsFromIpcResponse` / `sanitizeIpcError`
 *   so refresh tokens, access tokens, and JWTs NEVER cross renderer IPC.
 * - Sign-out and sign-out-all wipe credential slots, stop active loopback listeners,
 *   disconnect transport, and clear the Electron HTTP/storage cache partition.
 */
import {
  SIGN_IN_ATTEMPT_TTL_MS,
  validatePublicShellConfig,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type ExclusiveLockPort,
  type GoTrueAuthPort,
  type PinnedAccountContext,
  type PublicShellConfig,
  type ShellAccountRecord,
  type ValidatePublicShellConfigOptions,
} from "../../../packages/contracts/src/index.ts";
import {
  CloudTransportAdapter,
  DirectGoTrueAuth,
} from "../../../packages/cloud-transport/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  createInProcessLockPort,
} from "../../../packages/runtime/src/index.ts";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_CUSTOM_CALLBACK_URL,
  DESKTOP_IPC_CHANNELS,
  type DesktopIpcChannel,
} from "./constants.ts";
import {
  DesktopIpcSecurityError,
  assertAuthoritativeState,
  assertPinnedContextCurrent,
  assertStrictPayloadObject,
  assertTrustedIpcSender,
  parseAuthoritativeClaim,
  parseBeginOAuthPayload,
  parseCommandPayload,
  parseReadPayload,
  sanitizeIpcError,
  stripSecretsFromIpcResponse,
  type IpcEventLike,
  type IpcFrameLike,
  type SanitizedIpcError,
} from "./ipc-guard.ts";
import {
  resolvePreferredCallbackMode,
  startEphemeralLoopbackCallbackServer,
  validateExternalAuthorizeUrl,
  type EphemeralLoopbackHandle,
} from "./oauth-loopback.ts";
import {
  DesktopPrefsStore,
  EncryptedDesktopCredentialStore,
  type DesktopUiPrefs,
  type ElectronSafeStoragePort,
} from "./safe-storage.ts";
import { isAllowedExternalUrl } from "./window-security.ts";

export interface DesktopAuthStateSnapshot {
  readonly accounts: readonly ShellAccountRecord[];
  readonly activeAccount: ShellAccountRecord | null;
  readonly activeWorkspaceId: string | null;
  readonly viewGeneration: number;
}

export type DesktopIpcResult<T = unknown> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly error: SanitizedIpcError };

export interface DesktopHostOptions {
  readonly config: { apiUrl?: unknown; anonKey?: unknown; mcpOrigin?: unknown };
  readonly configOptions?: ValidatePublicShellConfigOptions;
  readonly safeStorage: ElectronSafeStoragePort;
  readonly dataDir: string;
  readonly platform?: NodeJS.Platform;
  readonly trustedOrigins?: readonly string[];
  readonly claimedHttpsCallbackUrl?: string | null;
  readonly allowLoopbackCallback?: boolean;
  readonly getMainFrame: () => IpcFrameLike | null;
  readonly openExternal: (url: string) => Promise<void> | void;
  readonly clearCachePartition?: () => Promise<void> | void;
  readonly onStateChanged?: (snapshot: DesktopAuthStateSnapshot) => void;
  readonly goTrue?: GoTrueAuthPort;
  readonly transport?: EnvironmentTransportPort;
  readonly locks?: ExclusiveLockPort;
  readonly now?: () => number;
}

export class DesktopHost {
  readonly config: PublicShellConfig;
  readonly trustedOrigins: ReadonlySet<string>;
  readonly accounts: ShellAccountManager;
  readonly connection: ShellConnectionManager;
  readonly credentials: EncryptedDesktopCredentialStore;
  readonly prefs: DesktopPrefsStore;

  private readonly getMainFrame: () => IpcFrameLike | null;
  private readonly openExternal: (url: string) => Promise<void> | void;
  private readonly clearCachePartition: (() => Promise<void> | void) | null;
  private readonly onStateChanged: ((snapshot: DesktopAuthStateSnapshot) => void) | null;
  private readonly claimedHttpsCallbackUrl: string | null;
  private readonly allowLoopbackCallback: boolean;
  private activeLoopback: EphemeralLoopbackHandle | null = null;
  private readonly unsubAccounts: () => void;

  constructor(options: DesktopHostOptions) {
    this.config = validatePublicShellConfig(options.config, options.configOptions);
    this.trustedOrigins = new Set(options.trustedOrigins ?? [DESKTOP_APP_ORIGIN]);
    this.getMainFrame = options.getMainFrame;
    this.openExternal = options.openExternal;
    this.clearCachePartition = options.clearCachePartition ?? null;
    this.onStateChanged = options.onStateChanged ?? null;
    this.claimedHttpsCallbackUrl = options.claimedHttpsCallbackUrl ?? null;
    this.allowLoopbackCallback = options.allowLoopbackCallback ?? true;

    // Fails closed immediately if safeStorage is unavailable or weak (e.g. Linux basic_text).
    this.credentials = new EncryptedDesktopCredentialStore({
      safeStorage: options.safeStorage,
      dataDir: options.dataDir,
      platform: options.platform,
    });
    this.prefs = new DesktopPrefsStore(options.dataDir);

    const staticCallbacks: string[] = [DESKTOP_CUSTOM_CALLBACK_URL];
    if (this.claimedHttpsCallbackUrl) {
      staticCallbacks.push(this.claimedHttpsCallbackUrl);
    }

    const goTrue =
      options.goTrue ??
      new DirectGoTrueAuth({
        config: this.config,
        configOptions: options.configOptions,
      });

    this.accounts = new ShellAccountManager({
      config: this.config,
      configOptions: options.configOptions,
      goTrue,
      storage: this.credentials,
      locks: options.locks ?? createInProcessLockPort(),
      registeredCallbackUrls: staticCallbacks,
      now: options.now,
    });

    const transport =
      options.transport ??
      new CloudTransportAdapter({
        config: this.config,
        configOptions: options.configOptions,
        getAccessToken: (pinned, signal) => this.accounts.getValidAccessToken(pinned, { signal }),
      });

    this.connection = new ShellConnectionManager({ transport });
    this.unsubAccounts = this.accounts.onChange(() => {
      this.onStateChanged?.(this.getAuthStateSnapshot());
    });
  }

  async initialize(): Promise<DesktopAuthStateSnapshot> {
    await this.accounts.restorePersistedAccount();
    return this.getAuthStateSnapshot();
  }

  getAuthStateSnapshot(): DesktopAuthStateSnapshot {
    return Object.freeze({
      accounts: this.accounts.getAccounts(),
      activeAccount: this.accounts.getActiveAccount(),
      activeWorkspaceId: this.accounts.getActiveWorkspaceId(),
      viewGeneration: this.accounts.getViewGeneration(),
    });
  }

  private async closeActiveLoopback(): Promise<void> {
    if (this.activeLoopback) {
      const handle = this.activeLoopback;
      this.activeLoopback = null;
      await handle.close();
    }
  }

  /**
   * Handle an incoming native callback URL (claimed HTTPS, ephemeral loopback, or
   * `commonswarm://auth/callback`) strictly inside the main process.
   */
  async handleNativeOAuthCallback(
    rawCallbackUrl: string,
    options: { readonly fromLoopback?: boolean } = {},
  ): Promise<{ account: ShellAccountRecord }> {
    try {
      const res = await this.accounts.completeOAuthCallback({ rawCallbackUrl });
      return { account: res.account };
    } finally {
      if (options.fromLoopback) {
        // Loopback server closes itself immediately after sending the HTTP response.
        this.activeLoopback = null;
      } else {
        await this.closeActiveLoopback();
      }
    }
  }

  /**
   * Single guarded IPC dispatcher for ALL Desktop IPC channels.
   * Validates senderFrame === mainFrame, trusted origin, strict payload schema,
   * authoritative main-owned state, and scrubs all secrets from responses and errors.
   */
  async handleIpc(
    channel: DesktopIpcChannel,
    event: IpcEventLike,
    rawPayload?: unknown,
  ): Promise<DesktopIpcResult> {
    try {
      assertTrustedIpcSender(event, this.getMainFrame(), this.trustedOrigins);

      switch (channel) {
        case DESKTOP_IPC_CHANNELS.AUTH_GET_STATE: {
          if (rawPayload !== undefined) {
            assertStrictPayloadObject(rawPayload, new Set(), "auth:getState");
          }
          return { ok: true, data: stripSecretsFromIpcResponse(this.getAuthStateSnapshot()) };
        }

        case DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH: {
          const { provider, purpose } = parseBeginOAuthPayload(rawPayload);
          await this.closeActiveLoopback();
          const strategy = resolvePreferredCallbackMode({
            claimedHttpsCallbackUrl: this.claimedHttpsCallbackUrl,
            allowLoopback: this.allowLoopbackCallback,
          });
          let callbackUrl: string;
          if (strategy.mode === "loopback") {
            const handle = await startEphemeralLoopbackCallbackServer({
              timeoutMs: SIGN_IN_ATTEMPT_TTL_MS,
              onCallbackUrl: async (url) => {
                await this.handleNativeOAuthCallback(url, { fromLoopback: true });
              },
            });
            this.activeLoopback = handle;
            this.accounts.setEphemeralLoopbackCallback(handle.callbackUrl);
            callbackUrl = handle.callbackUrl;
          } else {
            this.accounts.setEphemeralLoopbackCallback(null);
            callbackUrl = strategy.staticCallbackUrl!;
          }

          const { authorizeUrl } = this.accounts.beginOAuthSignIn({
            provider,
            purpose,
            callbackUrl,
          });
          const safeAuthUrl = validateExternalAuthorizeUrl(authorizeUrl, this.config);
          await this.openExternal(safeAuthUrl);
          return {
            ok: true,
            data: Object.freeze({
              started: true,
              callbackMode: strategy.mode,
            }),
          };
        }

        case DESKTOP_IPC_CHANNELS.AUTH_SWITCH_ACCOUNT: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "targetLoginId"]), "auth:switchAccount");
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          if (typeof obj.targetLoginId !== "string" || obj.targetLoginId.length === 0) {
            throw new DesktopIpcSecurityError("invalid_payload", "targetLoginId is required.");
          }
          await this.connection.disconnect("account_switch");
          assertPinnedContextCurrent(pinned);
          await this.accounts.switchAccount(obj.targetLoginId, { expectedContext: pinned });
          return { ok: true, data: stripSecretsFromIpcResponse(this.getAuthStateSnapshot()) };
        }

        case DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "targetLoginId"]), "auth:signOut");
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          const targetLoginId = typeof obj.targetLoginId === "string" && obj.targetLoginId.length > 0
            ? obj.targetLoginId
            : claim.loginId;
          await this.connection.disconnect("sign_out");
          assertPinnedContextCurrent(pinned);
          await this.accounts.signOut(targetLoginId, { expectedContext: pinned });
          await this.clearCachePartition?.();
          return { ok: true, data: stripSecretsFromIpcResponse(this.getAuthStateSnapshot()) };
        }

        case DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT_ALL: {
          let pinned: PinnedAccountContext | null = null;
          if (rawPayload !== undefined) {
            const obj = assertStrictPayloadObject(rawPayload, new Set(["context"]), "auth:signOutAll");
            if (obj.context !== undefined) {
              pinned = assertAuthoritativeState(this.accounts, parseAuthoritativeClaim(obj.context));
            }
          }
          await this.closeActiveLoopback();
          await this.connection.disconnect("sign_out_all");
          if (pinned) {
            assertPinnedContextCurrent(pinned);
          }
          await this.accounts.signOutAll(pinned ? { expectedContext: pinned } : undefined);
          await this.clearCachePartition?.();
          return { ok: true, data: stripSecretsFromIpcResponse(this.getAuthStateSnapshot()) };
        }

        case DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["context", "workspaceId"]), "workspace:setActive");
          const claim = parseAuthoritativeClaim(obj.context);
          const pinned = assertAuthoritativeState(this.accounts, claim);
          if (obj.workspaceId !== null && (typeof obj.workspaceId !== "string" || obj.workspaceId.length === 0)) {
            throw new DesktopIpcSecurityError("invalid_payload", "workspaceId must be a non-empty string or null.");
          }
          await this.connection.disconnect("workspace_switch");
          assertPinnedContextCurrent(pinned);
          this.accounts.setActiveWorkspace(obj.workspaceId, { expectedContext: pinned });
          return { ok: true, data: stripSecretsFromIpcResponse(this.getAuthStateSnapshot()) };
        }

        case DESKTOP_IPC_CHANNELS.TRANSPORT_CAPABILITIES: {
          const caps: EnvironmentCapabilities = this.connection.getCapabilities();
          return { ok: true, data: caps };
        }

        case DESKTOP_IPC_CHANNELS.TRANSPORT_READ: {
          const req = parseReadPayload(rawPayload);
          const pinned = assertAuthoritativeState(this.accounts, req.context, req.workspaceId);
          const data = await this.connection.read(pinned, {
            resource: req.resource,
            ...(req.workspaceId ? { workspaceId: req.workspaceId } : {}),
            ...(req.payload ? { payload: req.payload } : {}),
          });
          return { ok: true, data: stripSecretsFromIpcResponse(data) };
        }

        case DESKTOP_IPC_CHANNELS.TRANSPORT_COMMAND: {
          const req = parseCommandPayload(rawPayload);
          const expectedWorkspace = req.scope === "account" ? undefined : req.workspaceId;
          const pinned = assertAuthoritativeState(this.accounts, req.context, expectedWorkspace);
          const data = await this.connection.command(pinned, {
            commandId: req.commandId,
            workspaceId: req.workspaceId,
            ...(req.scope ? { scope: req.scope } : {}),
            command: req.command,
          });
          return { ok: true, data: stripSecretsFromIpcResponse(data) };
        }

        case DESKTOP_IPC_CHANNELS.PREFS_GET: {
          const prefs: DesktopUiPrefs = this.prefs.read();
          return { ok: true, data: prefs };
        }

        case DESKTOP_IPC_CHANNELS.PREFS_SET: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["theme", "windowBounds"]), "prefs:set");
          const saved = this.prefs.write(obj);
          return { ok: true, data: saved };
        }

        case DESKTOP_IPC_CHANNELS.SHELL_OPEN_EXTERNAL: {
          const obj = assertStrictPayloadObject(rawPayload, new Set(["url"]), "shell:openExternal");
          if (typeof obj.url !== "string" || !isAllowedExternalUrl(obj.url)) {
            throw new DesktopIpcSecurityError("invalid_external_url", "Only https:// URLs without credentials may open externally.");
          }
          await this.openExternal(obj.url);
          return { ok: true, data: { opened: true } };
        }

        default: {
          throw new DesktopIpcSecurityError("unknown_channel", "Unsupported IPC channel.");
        }
      }
    } catch (error) {
      return { ok: false, error: sanitizeIpcError(error) };
    }
  }

  async destroy(): Promise<void> {
    this.unsubAccounts();
    await this.closeActiveLoopback();
    await this.connection.disconnect("desktop_shutdown");
    this.accounts.destroy();
  }
}
