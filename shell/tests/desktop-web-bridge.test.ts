import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type {
  EnvironmentTransportPort,
  GoTrueAuthPort,
  PinnedAccountContext,
  ShellSessionTokens,
  TransportCommandRequest,
  TransportReadRequest,
} from "../packages/contracts/src/index.ts";
import {
  ComposerDraftStore,
  LastViewStore,
  ShellConnectionManager,
  WorkspaceController,
} from "../packages/runtime/src/index.ts";
import { createWebControlKeyLifecycle } from "../apps/web/src/agent-dm/fenced-control-key-store.ts";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_EVENT_CHANNELS,
  DESKTOP_IPC_CHANNELS,
  type DesktopIpcChannel,
} from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { createDesktopPreloadApi } from "../apps/desktop/src/preload.ts";
import {
  DesktopAccountManagerAdapter,
  createSyncedDesktopTransport,
  detectDesktopShellBridge,
} from "../apps/web/src/desktop-bridge.ts";

const FAKE_ANON_JWT = [
  Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm-test" })).toString("base64url"),
  "signature",
].join(".");

const PUBLIC_CONFIG = {
  apiUrl: "https://api.commonswarm.com",
  anonKey: FAKE_ANON_JWT,
  mcpOrigin: "https://mcp.commonswarm.com",
};

function makeSafeStorageMock() {
  return {
    isEncryptionAvailable: () => true,
    getSelectedStorageBackend: () => "keychain",
    encryptString: (plaintext: string) => Buffer.from(`enc:${plaintext}`, "utf8"),
    decryptString: (ciphertext: Buffer) => {
      const s = ciphertext.toString("utf8");
      if (!s.startsWith("enc:")) throw new Error("corrupt");
      return s.slice(4);
    },
  };
}

class FakeGoTrue implements GoTrueAuthPort {
  signOutMode: "revoked" | "refused" | "offline" = "revoked";

  buildPkceAuthorizeUrl(input: {
    provider: string;
    redirectTo: string;
    codeChallenge: string;
    state: string;
  }): string {
    const u = new URL("/auth/v1/authorize", PUBLIC_CONFIG.apiUrl);
    u.searchParams.set("provider", input.provider);
    u.searchParams.set("redirect_to", input.redirectTo);
    u.searchParams.set("code_challenge", input.codeChallenge);
    u.searchParams.set("code_challenge_method", "S256");
    u.searchParams.set("state", input.state);
    return u.toString();
  }
  async exchangePkceCode(input: { code: string; codeVerifier: string }): Promise<ShellSessionTokens> {
    assert.ok(input.codeVerifier.length >= 43);
    const email = input.code.startsWith("bob") ? "bob@example.com" : "alice@example.com";
    const userId = input.code.startsWith("bob")
      ? "20000000-0000-4000-8000-000000000002"
      : "10000000-0000-4000-8000-000000000001";
    const accessToken = [
      Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
      Buffer.from(JSON.stringify({ sub: userId, email, session_id: `sess-${input.code}`, exp: Math.floor(Date.now() / 1000) + 3600 })).toString("base64url"),
      "sig",
    ].join(".");
    return {
      accessToken,
      refreshToken: `refresh-${input.code}`,
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
      user: { id: userId, email, displayName: email.split("@")[0]! },
    };
  }
  async refreshSession(): Promise<ShellSessionTokens> {
    throw new Error("not used");
  }
  async verifyUser(accessToken: string) {
    const payload = JSON.parse(Buffer.from(accessToken.split(".")[1]!, "base64url").toString("utf8"));
    return { id: payload.sub, email: payload.email, displayName: payload.email.split("@")[0]! };
  }
  async signOutLocal(): Promise<{ revoked: boolean }> {
    if (this.signOutMode === "offline") {
      throw new Error("network_offline");
    }
    return { revoked: this.signOutMode === "revoked" };
  }
}

class FakeCloudTransport implements EnvironmentTransportPort {
  readonly reads: Array<{ workspaceId?: string; resource: string; loginId: string }> = [];

  getCapabilities() {
    return {
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    };
  }
  async connect(): Promise<void> {}
  async disconnect(): Promise<void> {}
  async read<T = Record<string, unknown>>(pinned: PinnedAccountContext, request: TransportReadRequest): Promise<T> {
    this.reads.push({ workspaceId: request.workspaceId, resource: request.resource, loginId: pinned.loginId });
    if (request.resource === "workspaces") {
      return {
        workspaces: [
          { workspace_id: "30000000-0000-4000-8000-000000000001", name: "Alpha", role: "owner" },
          { workspace_id: "30000000-0000-4000-8000-000000000002", name: "Beta", role: "owner" },
        ],
      } as T;
    }
    if (request.resource === "home_overview") {
      return {
        workspace_id: request.workspaceId,
        channels: [],
        conversations: [],
        agents: [],
        members: [],
        waiting_asks: [],
        waiting_todos: [],
        files: [],
      } as T;
    }
    return {} as T;
  }
  async command<T = Record<string, unknown>>(_pinned: PinnedAccountContext, _request: TransportCommandRequest): Promise<T> {
    return {} as T;
  }
  async subscribeWorkspaceSignals() {
    return { unsubscribe() {} };
  }
}

test("detectDesktopShellBridge requires full preload auth + transport contract", () => {
  assert.equal(detectDesktopShellBridge(undefined), null);
  assert.equal(detectDesktopShellBridge({}), null);
  assert.equal(detectDesktopShellBridge({ commonswarmDesktop: { openExternal: () => {} } }), null);

  const listeners = new Map<string, Set<(_ev: unknown, data: unknown) => void>>();
  const bridge = createDesktopPreloadApi({
    invoke: async () => ({ ok: true, data: {} }),
    on: (ch, fn) => {
      if (!listeners.has(ch)) listeners.set(ch, new Set());
      listeners.get(ch)!.add(fn);
    },
    removeListener: (ch, fn) => {
      listeners.get(ch)?.delete(fn);
    },
  });
  assert.equal(detectDesktopShellBridge({ commonswarmDesktop: bridge }), bridge);
});

test("DesktopAccountManagerAdapter + createSyncedDesktopTransport complete external-browser PKCE OAuth, sync workspace switches, and refuse renderer token access", async () => {
  const dataDir = await mkdtemp(join(tmpdir(), "cs-desktop-web-bridge-"));
  const opened: string[] = [];
  let onOpen: ((url: URL) => void) | undefined;
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const transport = new FakeCloudTransport();
  const stateListeners = new Set<(_ev: unknown, data: unknown) => void>();

  const host = new DesktopHost({
    config: PUBLIC_CONFIG,
    safeStorage: makeSafeStorageMock(),
    dataDir,
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      opened.push(url);
      onOpen?.(new URL(url));
    },
    goTrue: new FakeGoTrue(),
    transport,
    onStateChanged: (snapshot) => {
      for (const listener of stateListeners) {
        listener(null, snapshot);
      }
    },
  });

  const preloadBridge = createDesktopPreloadApi({
    invoke: (channel, payload) => host.handleIpc(channel as DesktopIpcChannel, { senderFrame: mainFrame }, payload),
    on: (channel, listener) => {
      if (channel === DESKTOP_EVENT_CHANNELS.STATE_CHANGED) {
        stateListeners.add(listener);
      }
    },
    removeListener: (channel, listener) => {
      if (channel === DESKTOP_EVENT_CHANNELS.STATE_CHANGED) {
        stateListeners.delete(listener);
      }
    },
  });

  const desktopAccounts = new DesktopAccountManagerAdapter({
    bridge: preloadBridge,
    apiUrl: PUBLIC_CONFIG.apiUrl,
  });
  const shellAccounts = desktopAccounts.asShellAccountManager();
  const drafts = new ComposerDraftStore({
    originHash: shellAccounts.originHash,
    storage: null,
    accounts: shellAccounts,
  });
  const lastView = new LastViewStore({
    originHash: shellAccounts.originHash,
    storage: null,
    accounts: shellAccounts,
  });
  const controlKeyLifecycle = createWebControlKeyLifecycle({
    accounts: shellAccounts,
    apiUrl: PUBLIC_CONFIG.apiUrl,
    fenceStorage: null,
    locks: null,
  });
  const erasedEvents: Array<{ loginIds: readonly string[]; all: boolean }> = [];
  const unsubErase = desktopAccounts.onLockedLoginErasure((loginIds, opts) => {
    erasedEvents.push({ loginIds: [...loginIds], all: opts.all });
  });
  const syncedTransport = createSyncedDesktopTransport(preloadBridge, desktopAccounts);
  const connection = new ShellConnectionManager({ transport: syncedTransport });
  const controller = new WorkspaceController({
    accounts: shellAccounts,
    connection,
  });

  try {
    await host.initialize();
    assert.equal(await desktopAccounts.restorePersistedAccount(), null);
    assert.equal(controller.getState().activeAccount, null);

    // Renderer must never obtain bearer tokens directly.
    await assert.rejects(() => desktopAccounts.getValidAccessToken(), /never holds access tokens/i);

    // 1. Start external-browser Google OAuth through preload IPC.
    const desktopAuth = desktopAccounts.createDesktopAuthController();
    const started = await desktopAuth.beginOAuthSignIn({ provider: "google", purpose: "signed-out" });
    assert.equal(started.callbackMode, "loopback");
    assert.equal(opened.length, 1);

    const authUrl = new URL(opened[0]!);
    const redirectTo = new URL(authUrl.searchParams.get("redirect_to")!);
    const state = authUrl.searchParams.get("state")!;

    // 2. Complete via manual fallback callback URL (also tests main -> renderer state sync).
    await desktopAuth.completeManualCallback(
      `${redirectTo.origin}${redirectTo.pathname}?code=alice-1&state=${state}`,
    );
    assert.equal(desktopAccounts.getActiveAccount()?.email, "alice@example.com");
    assert.equal(controller.getState().activeAccount?.email, "alice@example.com");

    // 3. Load account overview and select workspace through synced IPC transport (no stale_context race).
    await controller.loadAccountOverview();
    assert.equal(controller.getState().workspaces.length, 2);

    await controller.selectWorkspace("30000000-0000-4000-8000-000000000001");
    assert.equal(host.accounts.getActiveWorkspaceId(), "30000000-0000-4000-8000-000000000001");
    assert.equal(controller.getState().activeWorkspaceId, "30000000-0000-4000-8000-000000000001");
    assert.equal(controller.getState().error, null);
    assert.ok(
      transport.reads.some(
        (r) => r.resource === "conversations" && r.workspaceId === "30000000-0000-4000-8000-000000000001",
      ),
    );

    // 4. Rapid back-to-back workspace switches commit cleanly in order and land on workspace 2.
    desktopAccounts.setActiveWorkspace("30000000-0000-4000-8000-000000000002");
    await desktopAccounts.waitForPendingSync();
    assert.equal(host.accounts.getActiveWorkspaceId(), "30000000-0000-4000-8000-000000000002");
    assert.equal(desktopAccounts.getActiveWorkspaceId(), "30000000-0000-4000-8000-000000000002");

    // 5. Ownership lock + erasure hooks fire cleanly across ComposerDraftStore, LastViewStore, and ControlKeyLifecycle.
    const aliceLoginId = desktopAccounts.getActiveAccount()!.loginId;
    assert.equal(desktopAccounts.hasDurableOwnership(aliceLoginId), true);
    const lockOwned = await desktopAccounts.withOwnedLoginLock(aliceLoginId, (owned) => owned);
    assert.equal(lockOwned, true);
    const genBeforeSignOutAll = desktopAccounts.getAllSignOutGeneration();

    // A restored login needs fresh primary auth to enroll a client. A second interactive
    // sign-in must refresh that slot without clearing the workspace, drafts or keys.
    const pinned = host.accounts.pinContext()!;
    const priorAccess = await host.accounts.getValidAccessToken(pinned);
    const verify = async (code: string) => {
      const launched = Promise.withResolvers<URL>();
      onOpen = launched.resolve;
      const verifying = desktopAuth.beginOAuthSignIn({ provider: "github", purpose: "verify-account" });
      const auth = await Promise.race([launched.promise, verifying.then(() => { throw new Error("returned before callback"); })]);
      const callback = new URL(auth.searchParams.get("redirect_to")!);
      callback.searchParams.set("state", auth.searchParams.get("state")!);
      callback.searchParams.set("code", code);
      const result = await Promise.allSettled([verifying, fetch(callback)]);
      assert.equal(result[1].status, "fulfilled");
      if (result[0].status === "rejected") throw result[0].reason;
      return result[0].value;
    };
    await assert.rejects(verify("bob-wrong"), { code: "identity_mismatch" });
    assert.equal(await host.accounts.getValidAccessToken(pinned), priorAccess);
    assert.deepEqual(await verify("alice-fresh"), { callbackMode: "loopback" });
    assert.notEqual(await host.accounts.getValidAccessToken(pinned), priorAccess);
    assert.equal(pinned.isCurrent(pinned.workspaceId), true);
    assert.equal(desktopAccounts.getActiveAccount()!.loginId, aliceLoginId);
    assert.equal(desktopAccounts.getActiveWorkspaceId(), pinned.workspaceId);
    assert.equal(desktopAccounts.getAccounts().length, 1);
    assert.deepEqual(erasedEvents, []);
    const openedBefore = opened.length;
    for (const payload of [
      { provider: "github", purpose: "verify-account" },
      { provider: "github", purpose: "verify-account", context: {
        loginId: aliceLoginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration - 1,
      } },
      { provider: "github", purpose: "add-account", context: {} },
    ]) {
      const refused = await host.handleIpc(DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH, { senderFrame: mainFrame }, payload);
      assert.equal(refused.ok, false);
    }
    assert.equal(opened.length, openedBefore);

    // Sign out clears both main-process and renderer adapter state and fires locked erasure hooks.
    await controlKeyLifecycle.signOutAllAccounts();
    assert.equal(desktopAccounts.getActiveAccount(), null);
    assert.equal(host.accounts.getActiveAccount(), null);
    assert.equal(controller.getState().activeAccount, null);
    assert.equal(desktopAccounts.hasDurableOwnership(aliceLoginId), false);
    assert.ok(desktopAccounts.getAllSignOutGeneration() > genBeforeSignOutAll);
    assert.equal(desktopAccounts.getAllSignOutGeneration(), host.accounts.getAllSignOutGeneration());
    assert.ok(erasedEvents.some((ev) => ev.loginIds.includes(aliceLoginId)));
    assert.ok(erasedEvents.some((ev) => ev.all === true));
  } finally {
    unsubErase();
    controlKeyLifecycle.dispose();
    controller.destroy();
    desktopAccounts.destroy();
    await host.destroy();
    await rm(dataDir, { recursive: true, force: true });
  }
});

test("DesktopAccountManagerAdapter.signOut propagates actual ShellSignOutResult.remoteRevoked from DesktopHost (refused/offline vs revoked)", async () => {
  const dataDir = await mkdtemp(join(tmpdir(), "cs-desktop-signout-revoke-"));
  const opened: string[] = [];
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const goTrue = new FakeGoTrue();
  const stateListeners = new Set<(_ev: unknown, data: unknown) => void>();

  const host = new DesktopHost({
    config: PUBLIC_CONFIG,
    safeStorage: makeSafeStorageMock(),
    dataDir,
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      opened.push(url);
    },
    goTrue,
    transport: new FakeCloudTransport(),
    onStateChanged: (snapshot) => {
      for (const listener of stateListeners) {
        listener(null, snapshot);
      }
    },
  });

  const preloadBridge = createDesktopPreloadApi({
    invoke: (channel, payload) => host.handleIpc(channel as DesktopIpcChannel, { senderFrame: mainFrame }, payload),
    on: (channel, listener) => {
      if (channel === DESKTOP_EVENT_CHANNELS.STATE_CHANGED) stateListeners.add(listener);
    },
    removeListener: (channel, listener) => {
      if (channel === DESKTOP_EVENT_CHANNELS.STATE_CHANGED) stateListeners.delete(listener);
    },
  });

  const desktopAccounts = new DesktopAccountManagerAdapter({
    bridge: preloadBridge,
    apiUrl: PUBLIC_CONFIG.apiUrl,
  });
  const desktopAuth = desktopAccounts.createDesktopAuthController();

  const signInAs = async (code: string) => {
    await desktopAuth.beginOAuthSignIn({ provider: "google", purpose: "signed-out" });
    const authUrl = new URL(opened.at(-1)!);
    const redirectTo = new URL(authUrl.searchParams.get("redirect_to")!);
    const state = authUrl.searchParams.get("state")!;
    await desktopAuth.completeManualCallback(
      `${redirectTo.origin}${redirectTo.pathname}?code=${code}&state=${state}`,
    );
    return desktopAccounts.getActiveAccount()!.loginId;
  };

  try {
    await host.initialize();

    // 1. Remote revocation refused ({ revoked: false }) MUST propagate remoteRevoked: false after local clear.
    const refusedLoginId = await signInAs("alice-refused");
    goTrue.signOutMode = "refused";
    const refusedResult = await desktopAccounts.signOut(refusedLoginId);
    assert.equal(refusedResult.loginId, refusedLoginId);
    assert.equal(refusedResult.localCleared, true);
    assert.equal(refusedResult.remoteRevoked, false);
    assert.equal(refusedResult.nextActiveLoginId, null);
    assert.equal(desktopAccounts.getActiveAccount(), null);

    // 2. Remote revocation offline throw MUST propagate remoteRevoked: false after local clear.
    const offlineLoginId = await signInAs("alice-offline");
    goTrue.signOutMode = "offline";
    const offlineResult = await desktopAccounts.signOut(offlineLoginId);
    assert.equal(offlineResult.loginId, offlineLoginId);
    assert.equal(offlineResult.localCleared, true);
    assert.equal(offlineResult.remoteRevoked, false);
    assert.equal(desktopAccounts.getActiveAccount(), null);

    // 3. Remote revocation succeeded ({ revoked: true }) propagates remoteRevoked: true.
    const revokedLoginId = await signInAs("alice-revoked");
    goTrue.signOutMode = "revoked";
    const revokedResult = await desktopAccounts.signOut(revokedLoginId);
    assert.equal(revokedResult.loginId, revokedLoginId);
    assert.equal(revokedResult.localCleared, true);
    assert.equal(revokedResult.remoteRevoked, true);
    assert.equal(desktopAccounts.getActiveAccount(), null);
  } finally {
    desktopAccounts.destroy();
    await host.destroy();
    await rm(dataDir, { recursive: true, force: true });
  }
});
