import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ALLOWED_DIAGNOSTIC_READ_RESOURCES, type PinnedAccountContext } from "../packages/contracts/src/index.ts";
import { CloudTransportAdapter } from "../packages/cloud-transport/src/cloud-adapter.ts";
import {
  AgentThreadStore,
  DESKTOP_MAIN_AUTH_SENTINEL,
  MemoryControlKeyStore,
  RELAY_PROTOCOL,
  WorkspaceStatusBeaconStore,
  type RelayWebSocketLike,
} from "../packages/session-client/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  type EnvironmentTransportPort,
} from "../packages/runtime/src/index.ts";
import { fetchDesktopLocalDirectory } from "../apps/web/src/agent-dm/host-directory.ts";
import {
  createDesktopSessionWebSocketFactory,
  type DesktopSessionBridgeEvent,
  type DesktopSessionBridgeLike,
} from "../apps/web/src/agent-dm/desktop-session-socket.ts";
import { OwnerSessionRegistry } from "../apps/web/src/agent-dm/owner-session-registry.ts";
import { DESKTOP_IPC_CHANNELS } from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import {
  isGenericHostLabel,
  readDefaultComputerName,
  resolveDistinctHostLabel,
  sanitizeHostLabel,
  syncGenericEmbeddedHostLabelIfNeeded,
} from "../apps/desktop/src/local-host-onboarding.ts";
import { generateHostDeviceIdentity } from "../../src/host/broker/crypto.ts";
import {
  ensureHostStateDir,
  readHostEnrollmentFile,
  writeHostEnrollmentFile,
  writeHostIdentityFile,
} from "../../src/host/cli/state.ts";

const API_URL = "https://api.commonswarm.example";
const ANON_KEY = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig";
const USER_ID = "10000000-0000-4000-8000-000000000001";
const WS_ID = "20000000-0000-4000-8000-000000000001";
const WS_OTHER = "20000000-0000-4000-8000-000000000002";
const LOCAL_DEVICE_ID = "30000000-0000-4000-8000-000000000001";
const REMOTE_DEVICE_ID = "30000000-0000-4000-8000-000000000002";
const REVOKED_DEVICE_ID = "30000000-0000-4000-8000-000000000003";
const REMOTE_BINDING_ID = "40000000-0000-4000-8000-000000000002";
const PRINCIPAL_ID = "50000000-0000-4000-8000-000000000002";
const ACCESS_TOKEN_SECRET = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.super_secret_access_token_payload.sig";

class FakeRelaySocket implements RelayWebSocketLike {
  readyState = 0;
  readonly sent: string[] = [];
  private readonly listeners = {
    open: new Set<() => void>(),
    message: new Set<(ev: { readonly data: unknown }) => void>(),
    close: new Set<(ev: { readonly code?: number; readonly reason?: string }) => void>(),
    error: new Set<(ev: unknown) => void>(),
  };

  constructor(
    readonly url: string,
    private readonly onSend?: (raw: string, sock: FakeRelaySocket) => void,
  ) {}

  emitOpen(): void {
    if (this.readyState !== 0) return;
    this.readyState = 1;
    for (const fn of this.listeners.open) fn();
  }

  emitMessage(frame: unknown): void {
    const data = typeof frame === "string" ? frame : JSON.stringify(frame);
    for (const fn of this.listeners.message) fn({ data });
  }

  send(data: string): void {
    this.sent.push(data);
    this.onSend?.(data, this);
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    for (const fn of this.listeners.close) fn({ code, reason });
  }

  addEventListener(type: "open", listener: () => void): void;
  addEventListener(type: "message", listener: (ev: { readonly data: unknown }) => void): void;
  addEventListener(type: "close", listener: (ev: { readonly code?: number; readonly reason?: string }) => void): void;
  addEventListener(type: "error", listener: (ev: unknown) => void): void;
  addEventListener(type: keyof FakeRelaySocket["listeners"], listener: (...args: any[]) => void): void {
    (this.listeners[type] as Set<(...args: any[]) => void>).add(listener);
  }
}

function makeFakeSafeStorage() {
  return {
    isEncryptionAvailable: () => true,
    encryptString: (plain: string) => Buffer.from(`enc:${plain}`, "utf8"),
    decryptString: (buf: Buffer) => {
      const s = buf.toString("utf8");
      assert.ok(s.startsWith("enc:"));
      return s.slice(4);
    },
  };
}

function makeFakeGoTrue(userId = USER_ID, accessToken = ACCESS_TOKEN_SECRET) {
  return {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }: any) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("code_challenge_method", "S256");
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode() {
      return {
        accessToken,
        refreshToken: "refresh-secret-token-value",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: userId, email: "owner@example.com", displayName: "The Owner" },
      };
    },
    async verifyUser() {
      return { id: userId, email: "owner@example.com", displayName: "The Owner" };
    },
    async refreshSession() {
      return {
        accessToken,
        refreshToken: "refresh-secret-token-value",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: userId, email: "owner@example.com", displayName: "The Owner" },
      };
    },
    async signOut() {},
  };
}

function makeHostRow(deviceId: string, label: string, pubChar: string) {
  return {
    device_id: deviceId,
    user_id: USER_ID,
    label,
    device_generation: 1,
    identity_pubkey_ed25519: pubChar.repeat(43),
    secret_box_pubkey_x25519: "X".repeat(43),
    secret_box_pubkey_sig: "S".repeat(86),
    control_key_epoch: 1,
    capabilities: { platform: "darwin", providers: ["codex"] },
    last_seen_at: new Date().toISOString(),
    revoked_at: null,
  };
}

test("CloudTransportAdapter routes my_agent_thread_bindings alongside my_host_devices and debug allowlist includes it", async () => {
  assert.equal(ALLOWED_DIAGNOSTIC_READ_RESOURCES.has("my_host_devices"), true);
  assert.equal(ALLOWED_DIAGNOSTIC_READ_RESOURCES.has("my_agent_thread_bindings"), true);

  const calledUrls: string[] = [];
  const calledHeaders: Array<Record<string, string>> = [];
  let active = true;
  const pinned: PinnedAccountContext = {
    userId: USER_ID,
    loginId: "login-1",
    workspaceId: WS_ID,
    viewGeneration: 1,
    isCurrent: (ws) => active && (ws === undefined || ws === WS_ID),
  };

  const adapter = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    getAccessToken: async () => ACCESS_TOKEN_SECRET,
    fetcher: async (input, init) => {
      calledUrls.push(String(input));
      calledHeaders.push(Object.fromEntries(new Headers(init?.headers).entries()));
      const url = String(input);
      const body = url.endsWith("/my_host_devices")
        ? { devices: [makeHostRow(LOCAL_DEVICE_ID, "Owner MacBook Pro", "A")] }
        : { bindings: [{ binding_id: REMOTE_BINDING_ID }] };
      return new Response(JSON.stringify(body), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
  });

  const devices = await adapter.read<{ devices: unknown[] }>(pinned, { resource: "my_host_devices" });
  const bindings = await adapter.read<{ bindings: unknown[] }>(pinned, { resource: "my_agent_thread_bindings" });
  assert.equal(devices.devices.length, 1);
  assert.equal(bindings.bindings.length, 1);
  assert.deepEqual(calledUrls, [
    `${API_URL}/rest/v1/rpc/my_host_devices`,
    `${API_URL}/rest/v1/rpc/my_agent_thread_bindings`,
  ]);
  assert.equal(calledHeaders[0]!["accept-profile"], "swarm_read");
  assert.equal(calledHeaders[1]!["content-profile"], "swarm_read");

  active = false;
  await assert.rejects(
    () => adapter.read(pinned, { resource: "my_agent_thread_bindings" }),
    (err: any) => err?.code === "stale_context" && err?.status === 409,
  );
});

test("fetchDesktopLocalDirectory merges cloud multi-host directory with local provider overlay, never touches renderer tokens, and never resurrects revoked hosts", async () => {
  const store = new MemoryControlKeyStore();
  const scope = { origin: API_URL, userId: USER_ID };
  await store.putPinnedHost(scope, {
    deviceId: LOCAL_DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519: "A".repeat(43),
    identityFingerprintSha256: "1".repeat(64),
    identitySasFingerprint: "1111:1111:1111:1111",
    pinnedAt: new Date().toISOString(),
  });
  await store.putPinnedHost(scope, {
    deviceId: REVOKED_DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519: "R".repeat(43),
    identityFingerprintSha256: "3".repeat(64),
    identitySasFingerprint: "3333:3333:3333:3333",
    pinnedAt: new Date().toISOString(),
  });

  let active = true;
  const pinned: PinnedAccountContext = {
    userId: USER_ID,
    loginId: "login-1",
    workspaceId: WS_ID,
    viewGeneration: 2,
    isCurrent: (ws) => active && (ws === undefined || ws === WS_ID),
  };

  let discoverHostPayload: {
    deviceId: string;
    deviceGeneration: number;
    identityPubEd25519: string;
    label?: string;
    providers?: readonly string[];
    bindings: readonly any[];
  } | null = {
    deviceId: LOCAL_DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519: "A".repeat(43),
    label: "Owner MacBook Pro",
    providers: ["codex", "claudeAgent"],
    bindings: [],
  };

  const bridge: DesktopSessionBridgeLike = {
    discoverLocalHost: async () => ({ ok: true, data: discoverHostPayload }),
    openSessionSocket: async () => ({ ok: false }),
    sendSessionFrame: async () => ({ ok: false }),
    closeSessionSocket: async () => ({ ok: true, data: { closed: true } }),
    onSessionEvent: () => () => {},
  };

  // 1. Multi-host cloud directory succeeds: both Macs visible, local providers overlaid, generic label upgraded.
  const merged = await fetchDesktopLocalDirectory(
    {
      apiUrl: API_URL,
      anonKey: ANON_KEY,
      pinned,
      expectedWorkspaceId: WS_ID,
      getAccessToken: async () => {
        throw new Error("Desktop renderer must NEVER request access tokens for host directory.");
      },
      readOwnerDirectoryRpc: async (rpcName) => {
        if (rpcName === "my_host_devices") {
          return {
            devices: [
              makeHostRow(LOCAL_DEVICE_ID, "This Mac", "A"),
              makeHostRow(REMOTE_DEVICE_ID, "Yulan Mac mini", "B"),
            ],
          };
        }
        return {
          bindings: [
            {
              binding_id: REMOTE_BINDING_ID,
              binding_epoch: 1,
              primary_workspace_id: WS_ID,
              owner_user_id: USER_ID,
              principal_id: PRINCIPAL_ID,
              device_id: REMOTE_DEVICE_ID,
              device_generation: 1,
              engine_env_id: "env-mini",
              engine_project_id: "proj-mini",
              engine_thread_id: "thread-mini",
              inbound_policy: "owner_only",
            },
          ],
        };
      },
    },
    store,
    bridge,
  );

  assert.equal(merged.kind, "ok");
  if (merged.kind !== "ok") throw new Error("expected ok");
  assert.equal(merged.directory.devices.length, 2);
  const localDev = merged.directory.devices.find((d) => d.deviceId === LOCAL_DEVICE_ID)!;
  const remoteDev = merged.directory.devices.find((d) => d.deviceId === REMOTE_DEVICE_ID)!;
  assert.equal(localDev.label, "Owner MacBook Pro");
  assert.deepEqual(localDev.capabilities?.providers, ["codex", "claudeAgent"]);
  assert.equal(remoteDev.label, "Yulan Mac mini");
  assert.equal(merged.directory.bindings.length, 1);
  assert.equal(merged.directory.bindings[0]!.deviceId, REMOTE_DEVICE_ID);

  // 2. Cloud revoked a local device (absent from my_host_devices): MUST NOT resurrect it from local socket!
  discoverHostPayload = {
    deviceId: REVOKED_DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519: "R".repeat(43),
    label: "Revoked Mac",
    providers: ["codex"],
    bindings: [],
  };
  const noResurrect = await fetchDesktopLocalDirectory(
    {
      apiUrl: API_URL,
      anonKey: ANON_KEY,
      pinned,
      expectedWorkspaceId: WS_ID,
      getAccessToken: async () => {
        throw new Error("must not call getAccessToken");
      },
      readOwnerDirectoryRpc: async (rpcName) =>
        rpcName === "my_host_devices"
          ? { devices: [makeHostRow(REMOTE_DEVICE_ID, "Yulan Mac mini", "B")] }
          : { bindings: [] },
    },
    store,
    bridge,
  );
  assert.equal(noResurrect.kind, "ok");
  if (noResurrect.kind !== "ok") throw new Error("expected ok");
  assert.deepEqual(
    noResurrect.directory.devices.map((d) => d.deviceId),
    [REMOTE_DEVICE_ID],
  );

  // 3. Offline cloud transient error falls back to local discovered host cleanly.
  discoverHostPayload = {
    deviceId: LOCAL_DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519: "A".repeat(43),
    label: "Owner MacBook Pro",
    providers: ["codex"],
    bindings: [],
  };
  const offlineFallback = await fetchDesktopLocalDirectory(
    {
      apiUrl: API_URL,
      anonKey: ANON_KEY,
      pinned,
      expectedWorkspaceId: WS_ID,
      getAccessToken: async () => {
        throw new Error("must not call getAccessToken");
      },
      readOwnerDirectoryRpc: async () => {
        throw new Error("ECONNREFUSED");
      },
    },
    store,
    bridge,
  );
  // The outage stays transient so retained remote rows are never dropped; local facts ride along.
  assert.equal(offlineFallback.kind, "transient_error");
  if (offlineFallback.kind !== "transient_error" || !offlineFallback.localFacts) {
    throw new Error("expected transient error with local facts");
  }
  assert.equal(offlineFallback.localFacts.devices.length, 1);
  assert.equal(offlineFallback.localFacts.devices[0]!.label, "Owner MacBook Pro");

  // 4. 401 unauthenticated MUST NOT fall back to local discovery.
  const unauth = await fetchDesktopLocalDirectory(
    {
      apiUrl: API_URL,
      anonKey: ANON_KEY,
      pinned,
      expectedWorkspaceId: WS_ID,
      getAccessToken: async () => {
        throw new Error("must not call getAccessToken");
      },
      readOwnerDirectoryRpc: async () => {
        const err = new Error("Unauthorized") as Error & { status: number; code: string };
        err.status = 401;
        err.code = "unauthenticated";
        throw err;
      },
    },
    store,
    bridge,
  );
  assert.equal(unauth.kind, "unauthenticated");

  // 5. Context becomes stale mid-flight -> returns stale_context.
  const stale = await fetchDesktopLocalDirectory(
    {
      apiUrl: API_URL,
      anonKey: ANON_KEY,
      pinned,
      expectedWorkspaceId: WS_ID,
      getAccessToken: async () => {
        throw new Error("must not call getAccessToken");
      },
      readOwnerDirectoryRpc: async () => {
        active = false;
        return { devices: [], bindings: [] };
      },
    },
    store,
    bridge,
  );
  assert.equal(stale.kind, "stale_context");
});

test("DesktopHost mints relay-auth tickets strictly in main for WorkspaceStatusBeaconStore and remote Owner sessions, never leaks secrets over IPC, and fails closed on forged tickets or stale context", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-multihost-relay-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));

  const mainFrame = { url: "app://commonswarm/index.html" };
  const ipcEvent = { senderFrame: mainFrame };
  const sessionEventListeners = new Set<(ev: DesktopSessionBridgeEvent) => void>();
  const emittedEvents: DesktopSessionBridgeEvent[] = [];
  const ipcResponses: unknown[] = [];
  const remoteSockets: FakeRelaySocket[] = [];
  const relayAuthRequests: Array<{ url: string; authHeader: string | null; body: Record<string, unknown> }> = [];
  let ticketCounter = 0;
  const mintedTickets: string[] = [];
  let customRelayAuthResponse: ((reqBody: Record<string, unknown>, signal?: AbortSignal | null) => Promise<Response>) | null = null;

  const desktopHost = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: makeFakeSafeStorage(),
    dataDir,
    getMainFrame: () => mainFrame,
    openExternal: () => {},
    goTrue: makeFakeGoTrue(),
    locks: createInProcessLockPort(),
    transport: {
      read: async () => ({} as any),
      command: async () => ({} as any),
      subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
      disconnect: () => {},
    },
    localBrokerSocketPath: null,
    relayAuthFetchFn: async (input, init) => {
      const headers = new Headers(init?.headers);
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      relayAuthRequests.push({
        url: String(input),
        authHeader: headers.get("authorization"),
        body,
      });
      if (customRelayAuthResponse) {
        return customRelayAuthResponse(body, init?.signal);
      }
      ticketCounter += 1;
      const ticket = `es256.relay_ticket_secret_${ticketCounter}.sig`;
      mintedTickets.push(ticket);
      return new Response(
        JSON.stringify({
          ticket,
          role: "viewer",
          lane: body.lane,
          ...(body.workspace_id ? { workspace_id: body.workspace_id } : {}),
          ...(body.device_id ? { device_id: body.device_id } : {}),
          ...(body.binding_id ? { binding_id: body.binding_id, device_id: REMOTE_DEVICE_ID } : {}),
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          ttl_seconds: 60,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    },
    remoteSessionWebSocketFactory: (url) => {
      const ws = new FakeRelaySocket(url, (raw, sock) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          sock.emitMessage({
            type: "auth_ok",
            protocol: RELAY_PROTOCOL,
            role: "viewer",
            lane: "workspace_status",
            expires_at_ms: Date.now() + 60_000,
            server_time_ms: Date.now(),
          });
        } else if (msg.type === "reauth") {
          sock.emitMessage({
            type: "reauth_ok",
            expires_at_ms: Date.now() + 60_000,
            server_time_ms: Date.now(),
          });
        }
      });
      remoteSockets.push(ws);
      queueMicrotask(() => ws.emitOpen());
      return ws;
    },
    onSessionEvent: (event) => {
      emittedEvents.push(event);
      for (const listener of sessionEventListeners) listener(event);
    },
  });
  t.after(() => desktopHost.destroy());

  const { attempt } = desktopHost.accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: "commonswarm://auth/callback",
  });
  await desktopHost.handleNativeOAuthCallback(
    `commonswarm://auth/callback?code=ok&state=${encodeURIComponent(attempt.state)}`,
  );
  desktopHost.accounts.setActiveWorkspace(WS_ID);

  const rendererBridge: DesktopSessionBridgeLike = {
    openSessionSocket: async (input) => {
      const res = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, input);
      ipcResponses.push(res);
      return res as any;
    },
    sendSessionFrame: async (input) => {
      const res = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, input);
      ipcResponses.push(res);
      return res as any;
    },
    closeSessionSocket: async (input) => {
      const res = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_CLOSE, ipcEvent, input);
      ipcResponses.push(res);
      return res as any;
    },
    onSessionEvent: (listener) => {
      sessionEventListeners.add(listener);
      return () => sessionEventListeners.delete(listener);
    },
  };

  const wsFactory = createDesktopSessionWebSocketFactory(rendererBridge, () => {
    const snap = desktopHost.getAuthStateSnapshot();
    if (!snap.activeAccount) return null;
    return {
      loginId: snap.activeAccount.loginId,
      workspaceId: snap.activeWorkspaceId,
      viewGeneration: snap.viewGeneration,
    };
  });
  t.after(() => wsFactory.dispose());

  // 1. WorkspaceStatusBeaconStore on Desktop connects with mainProcessAuth: true (ZERO tokens in renderer).
  const beaconStore = new WorkspaceStatusBeaconStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    workspaceId: WS_ID,
    pinned: desktopHost.accounts.pinContext()!,
    getAccessToken: async () => {
      throw new Error("Renderer must NEVER request access tokens for WorkspaceStatusBeaconStore.");
    },
    webSocketFactory: wsFactory,
    mainProcessAuth: true,
    reauthIntervalMs: 0,
    autoReconnect: false,
  });
  t.after(() => beaconStore.dispose());

  await beaconStore.connect();
  assert.equal(beaconStore.getSnapshot().connected, true);
  assert.equal(relayAuthRequests.length, 1);
  assert.equal(relayAuthRequests[0]!.authHeader, `Bearer ${ACCESS_TOKEN_SECRET}`);
  assert.deepEqual(relayAuthRequests[0]!.body, { lane: "workspace_status", workspace_id: WS_ID });
  assert.equal(remoteSockets.length, 1);
  const firstAuthSent = JSON.parse(remoteSockets[0]!.sent[0]!) as Record<string, unknown>;
  assert.equal(firstAuthSent.type, "auth");
  assert.equal(firstAuthSent.ticket, mintedTickets[0]);
  assert.notEqual(firstAuthSent.ticket, DESKTOP_MAIN_AUTH_SENTINEL);

  // Inbound live beacon arrives over main-authenticated socket!
  remoteSockets[0]!.emitMessage({
    type: "agent_status_beacon",
    workspace_id: WS_ID,
    principal_id: PRINCIPAL_ID,
    binding_epoch: 1,
    state: "working",
    updated_at: new Date().toISOString(),
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(beaconStore.getBeacon(WS_ID, PRINCIPAL_ID)?.state, "working");

  // Trigger reauth -> main mints a second fresh ticket and sends it without exposing it to renderer!
  await beaconStore.getRelayClient().reauthNow();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(relayAuthRequests.length, 2);
  const reauthSent = JSON.parse(remoteSockets[0]!.sent[1]!) as Record<string, unknown>;
  assert.equal(reauthSent.type, "reauth");
  assert.equal(reauthSent.ticket, mintedTickets[1]);

  // Verify ZERO secrets ever crossed IPC in either responses or events!
  const ipcDump = JSON.stringify({ ipcResponses, emittedEvents });
  assert.equal(ipcDump.includes(ACCESS_TOKEN_SECRET), false, "access token must NEVER cross IPC");
  for (const ticket of mintedTickets) {
    assert.equal(ipcDump.includes(ticket), false, "relay ticket must NEVER cross IPC");
  }

  // 2. Negative security tests:
  const snap = desktopHost.getAuthStateSnapshot();
  const claim = {
    loginId: snap.activeAccount!.loginId,
    workspaceId: snap.activeWorkspaceId,
    viewGeneration: snap.viewGeneration,
  };

  // 2a. Missing or mismatched workspaceId on workspace_status MUST fail before relay-auth.
  const callsBeforeBadWs = relayAuthRequests.length;
  const missingWs = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "workspace_status",
  });
  assert.equal(missingWs.ok, false);
  const wrongWs = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "workspace_status",
    workspaceId: WS_OTHER,
  });
  assert.equal(wrongWs.ok, false);
  assert.equal(relayAuthRequests.length, callsBeforeBadWs, "rejected workspace_status open must make 0 relay-auth calls");

  // 2b. Forged renderer-supplied raw ticket on auth/reauth MUST be rejected with forbidden_session_frame!
  const openedRaw = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "owner",
    deviceId: REMOTE_DEVICE_ID,
  });
  assert.equal(openedRaw.ok, true);
  const rawSessionId = (openedRaw as any).data.sessionId as string;
  const forgedSocket = remoteSockets[remoteSockets.length - 1]!;
  const nonAuthFirst = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, {
    context: claim,
    sessionId: rawSessionId,
    frameJson: JSON.stringify({ type: "ping" }),
  });
  assert.equal(nonAuthFirst.ok, false);
  const forgedAuth = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, {
    context: claim,
    sessionId: rawSessionId,
    frameJson: JSON.stringify({ type: "auth", protocol: RELAY_PROTOCOL, ticket: "forged-renderer-jwt" }),
  });
  assert.equal(forgedAuth.ok, false);
  assert.equal((forgedAuth as any).error.code, "forbidden_session_frame");
  assert.equal(forgedSocket.sent.length, 0, "forged auth frame must NEVER reach the relay WebSocket");

  // 2c. relay-auth returning mismatched target device_id fails closed and opens ZERO sockets!
  const socketsBeforeMismatch = remoteSockets.length;
  customRelayAuthResponse = async () =>
    new Response(
      JSON.stringify({
        ticket: "es256.wrong_device_ticket.sig",
        role: "viewer",
        lane: "owner",
        device_id: LOCAL_DEVICE_ID,
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        ttl_seconds: 60,
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  const mismatchOpen = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "owner",
    deviceId: REMOTE_DEVICE_ID,
  });
  assert.equal(mismatchOpen.ok, false);
  assert.equal(remoteSockets.length, socketsBeforeMismatch);

  // 2d. Workspace switch while relay-auth is in-flight aborts and rejects with stale_context (ZERO sockets opened).
  const socketsBeforeStale = remoteSockets.length;
  let releaseMint!: () => void;
  let mintStarted!: () => void;
  const mintStartedPromise = new Promise<void>((r) => {
    mintStarted = r;
  });
  customRelayAuthResponse = async (body, signal) => {
    mintStarted();
    await new Promise<void>((resolve) => {
      releaseMint = resolve;
      signal?.addEventListener("abort", () => resolve(), { once: true });
    });
    return new Response(
      JSON.stringify({
        ticket: "es256.stale_ticket.sig",
        role: "viewer",
        lane: body.lane,
        device_id: REMOTE_DEVICE_ID,
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };
  const pendingOpen = desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "owner",
    deviceId: REMOTE_DEVICE_ID,
  });
  await mintStartedPromise;
  await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, ipcEvent, {
    context: claim,
    workspaceId: WS_OTHER,
  });
  releaseMint();
  const staleResult = await pendingOpen;
  assert.equal(staleResult.ok, false);
  assert.equal(remoteSockets.length, socketsBeforeStale, "stale in-flight mint must open ZERO sockets");
});

test("OwnerSessionRegistry uses installation signInDesktop only for localDeviceId and falls back to ControlKeyStore for remote hosts", () => {
  const pinned: PinnedAccountContext = {
    userId: USER_ID,
    loginId: "login-1",
    workspaceId: WS_ID,
    viewGeneration: 1,
    isCurrent: () => true,
  };
  const registry = new OwnerSessionRegistry({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    workspaceId: WS_ID,
    pinned,
    getAccessToken: async () => {
      throw new Error("must not call getAccessToken");
    },
    installationKey: {
      keyId: "60000000-0000-4000-8000-000000000001",
      publicKeyP256: "K".repeat(86),
      fingerprintSha256: "f".repeat(64),
      sasFingerprint: "aaaa:bbbb:cccc:dddd",
      clientKind: "desktop",
      createdAt: new Date().toISOString(),
    },
    localDeviceId: LOCAL_DEVICE_ID,
    mainProcessAuth: true,
    controlKeyStore: new MemoryControlKeyStore(),
    autoConnectHostShells: false,
    autoConnectBindings: false,
  });

  const localSigner = (registry as any).signerForDevice(LOCAL_DEVICE_ID);
  const remoteSigner = (registry as any).signerForDevice(REMOTE_DEVICE_ID);
  assert.deepEqual(localSigner, {
    keyId: "60000000-0000-4000-8000-000000000001",
    signInDesktop: true,
  });
  assert.equal(remoteSigner, undefined, "remote hosts must use ControlKeyStore rather than local DesktopOwnerCommand");
  registry.dispose();
});

test("Host label helpers produce distinct computer names and upgrade generic 'This Mac' enrollments without rotating identity/SAS pins", async (t) => {
  assert.equal(isGenericHostLabel("This Mac"), true);
  assert.equal(isGenericHostLabel("Local host"), true);
  assert.equal(isGenericHostLabel("Mac.lan"), true);
  assert.equal(isGenericHostLabel("Yulan Mac mini"), false);

  assert.equal(sanitizeHostLabel("  MacBook\u0007Pro.local  ", { stripDomainSuffix: true }), "MacBook Pro");
  assert.equal(
    readDefaultComputerName({
      platform: "darwin",
      readMacComputerName: () => "Yulan MacBook Pro",
      getHostname: () => "Mac.lan",
    }),
    "Yulan MacBook Pro",
  );
  assert.equal(
    readDefaultComputerName({
      platform: "darwin",
      readMacComputerName: () => null,
      getHostname: () => "studio-mini.local",
    }),
    "studio-mini",
  );
  assert.equal(
    readDefaultComputerName({
      platform: "darwin",
      readMacComputerName: () => "This Mac",
      getHostname: () => "localhost",
    }),
    "This Mac",
  );
  assert.equal(
    resolveDistinctHostLabel({
      requestedLabel: "This Mac",
      existingLabel: "Local host",
      computerName: "Yulan Mac mini",
    }),
    "Yulan Mac mini",
  );
  assert.equal(
    resolveDistinctHostLabel({
      requestedLabel: "  ",
      existingLabel: "Custom Studio Rig",
      computerName: "Yulan Mac mini",
    }),
    "Custom Studio Rig",
  );

  // End-to-end generic enrollment upgrade preserves device_id, device_generation, and identity pubkeys!
  const stateDir = mkdtempSync(join(tmpdir(), "cs-label-sync-"));
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));
  const paths = ensureHostStateDir(stateDir);
  const identity = generateHostDeviceIdentity({ deviceGeneration: 3 });
  writeHostIdentityFile(paths, identity);
  writeHostEnrollmentFile(paths, {
    version: 1,
    device_id: identity.deviceId,
    device_generation: identity.deviceGeneration,
    owner_user_id: USER_ID,
    label: "This Mac",
    cloud_url: API_URL,
    relay_url: "wss://api.commonswarm.example/relay/v1",
    engine_version: "0.3.19",
    enrolled_at: "2026-12-07T00:00:00.000Z",
    updated_at: "2026-12-07T00:00:00.000Z",
  });

  const sentCommands: Array<Record<string, unknown>> = [];
  const upgraded = await syncGenericEmbeddedHostLabelIfNeeded({
    stateDir,
    userId: USER_ID,
    appVersion: "0.3.19",
    transport: {
      command: async (req) => {
        sentCommands.push(req.command);
        return { ok: true };
      },
    },
    assertCurrent: () => {},
    resolveComputerName: () => "Yulan Mac mini",
  });

  assert.equal(upgraded.updated, true);
  assert.equal(upgraded.label, "Yulan Mac mini");
  assert.equal(sentCommands.length, 1);
  assert.equal(sentCommands[0]!.kind, "enroll_host_device");
  assert.equal(sentCommands[0]!.device_id, identity.deviceId);
  assert.equal(sentCommands[0]!.device_generation, 3);
  assert.equal(sentCommands[0]!.identity_pubkey_ed25519, identity.identityPubEd25519);
  assert.equal(sentCommands[0]!.label, "Yulan Mac mini");
  const updatedEnrollment = readHostEnrollmentFile(paths)!;
  assert.equal(updatedEnrollment.label, "Yulan Mac mini");
  assert.equal(updatedEnrollment.device_id, identity.deviceId);
  assert.equal(updatedEnrollment.device_generation, 3);

  assert.equal(updatedEnrollment.label_source, "auto");

  // Second call is a no-op while the computer name is unchanged.
  const second = await syncGenericEmbeddedHostLabelIfNeeded({
    stateDir,
    userId: USER_ID,
    appVersion: "0.3.19",
    transport: {
      command: async () => {
        throw new Error("must not call enroll_host_device again for an unchanged computer name");
      },
    },
    assertCurrent: () => {},
    resolveComputerName: () => "Yulan Mac mini",
  });
  assert.equal(second.updated, false);
  assert.equal(second.label, "Yulan Mac mini");
});

test("WorkspaceController fails fast with HTTP status on non-409 attachment PUT failures and allows 409 retry fallthrough to post_signal", async (t) => {
  const commandsSent: string[] = [];
  let putStatus = 400;
  let putOk = false;

  const convId = "80000000-0000-4000-8000-000000000001";
  const transport: EnvironmentTransportPort = {
    read: async (_pinned, req) => {
      if (req.resource === "workspaces") {
        return { workspaces: [{ workspace_id: WS_ID, name: "Yulan Ventures", role: "owner" }] } as any;
      }
      if (req.resource === "channels") {
        return {
          channels: [
            {
              channel_id: null,
              slug: "general",
              is_general: true,
              conversation_id: convId,
              joined: true,
              archived_at: null,
            },
          ],
        } as any;
      }
      if (req.resource === "conversations") {
        return {
          conversations: [
            {
              kind: "general",
              slug: "general",
              conversation_id: convId,
              channel_id: null,
              joined: true,
              members: [],
            },
          ],
        } as any;
      }
      return { members: [], roster: [], signals: [], files: [], todos: [], messages: [] } as any;
    },
    command: async (_pinned, req) => {
      const kind = String(req.command.kind);
      commandsSent.push(kind);
      if (kind === "attachment_stage_create") {
        return {
          upload_id: String(req.command.upload_id),
          upload_path: "/storage/v1/desktop-grant/upload/11111111-1111-4111-8111-111111111111",
        } as any;
      }
      if (kind === "post_signal") {
        return { signal: { id: "sig-1", body: "posted", created_at: new Date().toISOString() } } as any;
      }
      return {} as any;
    },
    uploadStorageBytes: async () => ({ ok: putOk, status: putStatus }),
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
    getCapabilities: () => ({ realtime: false, localDaemon: false, desktopBridge: false }),
    disconnect: () => {},
  };

  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: makeFakeGoTrue(),
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: ["https://commonswarm.example/auth/callback"],
  });
  const { attempt } = accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: "https://commonswarm.example/auth/callback",
  });
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `https://commonswarm.example/auth/callback?code=c&state=${encodeURIComponent(attempt.state)}`,
  });

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });
  t.after(() => {
    controller.destroy();
    accounts.destroy();
  });
  await controller.selectWorkspace(WS_ID);
  const pngFile = new File([new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10])], "01-about-0.3.17.png", {
    type: "image/png",
  });
  const pending = [
    {
      localId: "a1",
      file: pngFile,
      name: pngFile.name,
      sizeBytes: pngFile.size,
      contentType: pngFile.type,
      uploadId: "70000000-0000-4000-8000-000000000001",
      stageCommandId: "70000000-0000-4000-8000-000000000002",
    },
  ];

  // HTTP 400, 403, and 500 fail immediately with clear HTTP status and do NOT invoke post_signal.
  for (const status of [400, 403, 500]) {
    commandsSent.length = 0;
    putOk = false;
    putStatus = status;
    pending[0]!.staged = undefined;
    pending[0]!.uploaded = undefined;
    await assert.rejects(
      () =>
        controller.postSignal({
          body: "hi",
          attachments: pending,
        }),
      (err: any) =>
        err?.name === "ChatSendRefusedError" &&
        String(err?.message).includes(`(HTTP ${status})`),
    );
    assert.deepEqual(commandsSent, ["attachment_stage_create"]);
  }

  // HTTP 409 ("already exists" retry) proceeds to post_signal for authoritative verification.
  commandsSent.length = 0;
  putOk = false;
  putStatus = 409;
  pending[0]!.staged = undefined;
  pending[0]!.uploaded = undefined;
  const posted = await controller.postSignal({
    body: "hi",
    attachments: pending,
  });
  assert.equal(posted, true);
  assert.deepEqual(commandsSent, ["attachment_stage_create", "post_signal"]);
});

test("mintRelayTicketInMain sets redirect:'error', enforces a single end-to-end deadline across headers+body, bounds streaming body bytes, cancels streams, and releases slots on open and reauth", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-relay-auth-bounds-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));

  const mainFrame = { url: "app://commonswarm/index.html" };
  const ipcEvent = { senderFrame: mainFrame };
  const remoteSockets: FakeRelaySocket[] = [];
  const observedRedirects: Array<RequestRedirect | undefined> = [];
  let mode: "ok" | "redirect_302" | "redirect_throw" | "stalled_body" | "oversized_stream" | "oversized_cl" = "ok";
  let ticketSeq = 0;
  let streamCancelCount = 0;
  let oversizedChunksEmitted = 0;

  const desktopHost = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: makeFakeSafeStorage(),
    dataDir,
    getMainFrame: () => mainFrame,
    openExternal: () => {},
    goTrue: makeFakeGoTrue(),
    locks: createInProcessLockPort(),
    transport: {
      read: async () => ({} as any),
      command: async () => ({} as any),
      subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
      disconnect: () => {},
    },
    localBrokerSocketPath: null,
    relayAuthTimeoutMs: 80,
    relayAuthFetchFn: async (_input, init) => {
      observedRedirects.push(init?.redirect);
      const reqBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;

      if (mode === "redirect_throw") {
        assert.equal(init?.redirect, "error");
        throw new TypeError("Failed to fetch: redirect mode is error");
      }
      if (mode === "redirect_302") {
        assert.equal(init?.redirect, "error");
        return new Response(null, {
          status: 302,
          headers: { location: "https://evil.example/steal" },
        });
      }
      if (mode === "stalled_body") {
        const stalledStream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('{"ticket":'));
          },
          cancel() {
            streamCancelCount += 1;
          },
        });
        return new Response(stalledStream, {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (mode === "oversized_cl") {
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new Uint8Array(64));
          },
          cancel() {
            streamCancelCount += 1;
          },
        });
        return new Response(stream, {
          status: 200,
          headers: {
            "content-type": "application/json",
            "content-length": String(64 * 1024),
          },
        });
      }
      if (mode === "oversized_stream") {
        oversizedChunksEmitted = 0;
        const stream = new ReadableStream<Uint8Array>({
          pull(controller) {
            oversizedChunksEmitted += 1;
            controller.enqueue(new Uint8Array(4096).fill(65));
          },
          cancel() {
            streamCancelCount += 1;
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }

      ticketSeq += 1;
      return new Response(
        JSON.stringify({
          ticket: `es256.bounded_ticket_${ticketSeq}.sig`,
          role: "viewer",
          lane: reqBody.lane,
          ...(reqBody.device_id ? { device_id: reqBody.device_id } : {}),
          ...(reqBody.workspace_id ? { workspace_id: reqBody.workspace_id } : {}),
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          ttl_seconds: 60,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    },
    remoteSessionWebSocketFactory: (url) => {
      const ws = new FakeRelaySocket(url, (raw, sock) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          sock.emitMessage({ type: "auth_ok", protocol: RELAY_PROTOCOL });
        } else if (msg.type === "reauth") {
          sock.emitMessage({ type: "reauth_ok" });
        }
      });
      remoteSockets.push(ws);
      queueMicrotask(() => ws.emitOpen());
      return ws;
    },
  });
  t.after(() => desktopHost.destroy());

  const { attempt } = desktopHost.accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: "commonswarm://auth/callback",
  });
  await desktopHost.handleNativeOAuthCallback(
    `commonswarm://auth/callback?code=ok&state=${encodeURIComponent(attempt.state)}`,
  );
  desktopHost.accounts.setActiveWorkspace(WS_ID);

  const snap = desktopHost.getAuthStateSnapshot();
  const claim = {
    loginId: snap.activeAccount!.loginId,
    workspaceId: snap.activeWorkspaceId,
    viewGeneration: snap.viewGeneration,
  };

  // --- OPEN PATH REGRESSIONS ---
  // 1a. Redirect (both fetch error and raw 302) fails closed, opens 0 sockets, and leaves 0 pending opens.
  mode = "redirect_throw";
  const openRedirThrow = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "owner",
    deviceId: REMOTE_DEVICE_ID,
  });
  assert.equal(openRedirThrow.ok, false);

  mode = "redirect_302";
  const openRedir302 = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "owner",
    deviceId: REMOTE_DEVICE_ID,
  });
  assert.equal(openRedir302.ok, false);
  assert.equal((openRedir302 as any).error.code, "relay_auth_redirect_blocked");

  // 1b. Stalled body hits the single end-to-end deadline, cancels the stream, and releases pendingSessionOpens.
  const cancelsBeforeStallOpen = streamCancelCount;
  mode = "stalled_body";
  const openStalled = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "owner",
    deviceId: REMOTE_DEVICE_ID,
  });
  assert.equal(openStalled.ok, false);
  assert.equal((openStalled as any).error.code, "relay_auth_timeout");
  assert.ok(streamCancelCount > cancelsBeforeStallOpen, "stalled open stream must be cancelled on deadline");

  // 1c. Oversized body (content-length and unbounded streaming) cancels stream immediately and fails closed with 502.
  const cancelsBeforeClOpen = streamCancelCount;
  mode = "oversized_cl";
  const openOversizedCl = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "owner",
    deviceId: REMOTE_DEVICE_ID,
  });
  assert.equal(openOversizedCl.ok, false);
  assert.equal((openOversizedCl as any).error.code, "relay_auth_response_too_large");
  assert.ok(streamCancelCount > cancelsBeforeClOpen);

  const cancelsBeforeStreamOpen = streamCancelCount;
  mode = "oversized_stream";
  const openOversizedStream = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "owner",
    deviceId: REMOTE_DEVICE_ID,
  });
  assert.equal(openOversizedStream.ok, false);
  assert.equal((openOversizedStream as any).error.code, "relay_auth_response_too_large");
  assert.ok(streamCancelCount > cancelsBeforeStreamOpen);
  assert.ok(oversizedChunksEmitted <= 8, `expected bounded chunk reads before cancel, got ${oversizedChunksEmitted}`);
  assert.equal(remoteSockets.length, 0, "failed open attempts must open 0 remote WebSockets");
  assert.equal(desktopHost.sessionTransport.getActiveSessionCount(), 0);

  // --- REAUTH PATH REGRESSIONS ---
  // Open a real healthy session (proving pendingSessionOpens slot was cleanly released after all failures above).
  mode = "ok";
  const opened = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "owner",
    deviceId: REMOTE_DEVICE_ID,
  });
  assert.equal(opened.ok, true);
  const sessionId = (opened as any).data.sessionId as string;
  const authRes = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, {
    context: claim,
    sessionId,
    frameJson: JSON.stringify({ type: "auth", protocol: RELAY_PROTOCOL, ticket: DESKTOP_MAIN_AUTH_SENTINEL }),
  });
  assert.equal(authRes.ok, true);
  const sock = remoteSockets[0]!;
  assert.equal(sock.sent.length, 1);

  // 2a. Redirect on reauth fails closed without sending a frame and releases reauthInFlight.
  mode = "redirect_302";
  const reauthRedir = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, {
    context: claim,
    sessionId,
    frameJson: JSON.stringify({ type: "reauth", ticket: DESKTOP_MAIN_AUTH_SENTINEL }),
  });
  assert.equal(reauthRedir.ok, false);
  assert.equal((reauthRedir as any).error.code, "relay_auth_redirect_blocked");
  assert.equal(sock.sent.length, 1);

  // 2b. Stalled body on reauth times out under the same deadline, cancels the stream, and releases reauthInFlight.
  const cancelsBeforeStallReauth = streamCancelCount;
  mode = "stalled_body";
  const reauthStalled = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, {
    context: claim,
    sessionId,
    frameJson: JSON.stringify({ type: "reauth", ticket: DESKTOP_MAIN_AUTH_SENTINEL }),
  });
  assert.equal(reauthStalled.ok, false);
  assert.equal((reauthStalled as any).error.code, "relay_auth_timeout");
  assert.ok(streamCancelCount > cancelsBeforeStallReauth);
  assert.equal(sock.sent.length, 1);

  // 2c. Oversized body on reauth cancels stream immediately, rejects, and releases reauthInFlight.
  const cancelsBeforeOversizedReauth = streamCancelCount;
  mode = "oversized_stream";
  const reauthOversized = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, {
    context: claim,
    sessionId,
    frameJson: JSON.stringify({ type: "reauth", ticket: DESKTOP_MAIN_AUTH_SENTINEL }),
  });
  assert.equal(reauthOversized.ok, false);
  assert.equal((reauthOversized as any).error.code, "relay_auth_response_too_large");
  assert.ok(streamCancelCount > cancelsBeforeOversizedReauth);
  assert.equal(sock.sent.length, 1);

  // 2d. Subsequent healthy reauth succeeds immediately (proving reauthInFlight slot was cleanly released!).
  mode = "ok";
  const reauthOk = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, {
    context: claim,
    sessionId,
    frameJson: JSON.stringify({ type: "reauth", ticket: DESKTOP_MAIN_AUTH_SENTINEL }),
  });
  assert.equal(reauthOk.ok, true);
  assert.equal(sock.sent.length, 2);
  assert.equal(JSON.parse(sock.sent[1]!).type, "reauth");

  // Every single relay-auth fetch call explicitly passed redirect: "error".
  assert.ok(observedRedirects.length >= 9);
  assert.equal(observedRedirects.every((r) => r === "error"), true);
});

test("mintRelayTicketInMain never hangs on pending stream cancel promises and fails closed on non-stream unreadable bodies across open and reauth", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-relay-auth-cancel-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));

  const mainFrame = { url: "app://commonswarm/index.html" };
  const ipcEvent = { senderFrame: mainFrame };
  const remoteSockets: FakeRelaySocket[] = [];
  type Mode =
    | "ok"
    | "pending_cancel_oversized_cl"
    | "pending_cancel_oversized_stream"
    | "pending_cancel_redirect"
    | "pending_cancel_non_ok"
    | "unreadable_null_body";
  let mode: Mode = "ok";
  let ticketSeq = 0;
  let pendingCancelCalls = 0;
  let forbiddenTextCalls = 0;

  const makePendingCancelStream = (onPull?: (controller: ReadableStreamDefaultController<Uint8Array>) => void) =>
    new ReadableStream<Uint8Array>({
      pull(controller) {
        if (onPull) {
          onPull(controller);
        } else {
          controller.enqueue(new Uint8Array(4096).fill(66));
        }
      },
      cancel() {
        pendingCancelCalls += 1;
        // Intentionally never settles: awaiting this cancel would wedge open/reauth slots forever.
        return new Promise<void>(() => {});
      },
    });

  const desktopHost = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: makeFakeSafeStorage(),
    dataDir,
    getMainFrame: () => mainFrame,
    openExternal: () => {},
    goTrue: makeFakeGoTrue(),
    locks: createInProcessLockPort(),
    transport: {
      read: async () => ({} as any),
      command: async () => ({} as any),
      subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
      disconnect: () => {},
    },
    localBrokerSocketPath: null,
    relayAuthTimeoutMs: 120,
    relayAuthFetchFn: async (_input, init) => {
      const reqBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      if (mode === "pending_cancel_oversized_cl") {
        return new Response(makePendingCancelStream(), {
          status: 200,
          headers: { "content-type": "application/json", "content-length": String(64 * 1024) },
        });
      }
      if (mode === "pending_cancel_oversized_stream") {
        return new Response(makePendingCancelStream(), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (mode === "pending_cancel_redirect") {
        return {
          ok: false,
          status: 302,
          type: "default",
          redirected: true,
          headers: new Headers({ location: "https://evil.example/redirect" }),
          body: makePendingCancelStream(),
          text: async () => {
            forbiddenTextCalls += 1;
            return "";
          },
        } as unknown as Response;
      }
      if (mode === "pending_cancel_non_ok") {
        return new Response(makePendingCancelStream(), {
          status: 503,
          headers: { "content-type": "text/plain" },
        });
      }
      if (mode === "unreadable_null_body") {
        return {
          ok: true,
          status: 200,
          type: "default",
          redirected: false,
          headers: new Headers({ "content-type": "application/json" }),
          body: null,
          text: async () => {
            forbiddenTextCalls += 1;
            return JSON.stringify({ ticket: "should-never-buffer-via-text" });
          },
        } as unknown as Response;
      }
      ticketSeq += 1;
      return new Response(
        JSON.stringify({
          ticket: `es256.healthy_after_cancel_${ticketSeq}.sig`,
          role: "viewer",
          lane: reqBody.lane,
          ...(reqBody.device_id ? { device_id: reqBody.device_id } : {}),
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          ttl_seconds: 60,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    },
    remoteSessionWebSocketFactory: (url) => {
      const ws = new FakeRelaySocket(url, (raw, sock) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          sock.emitMessage({ type: "auth_ok", protocol: RELAY_PROTOCOL });
        } else if (msg.type === "reauth") {
          sock.emitMessage({ type: "reauth_ok" });
        }
      });
      remoteSockets.push(ws);
      queueMicrotask(() => ws.emitOpen());
      return ws;
    },
  });
  t.after(() => desktopHost.destroy());

  const { attempt } = desktopHost.accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: "commonswarm://auth/callback",
  });
  await desktopHost.handleNativeOAuthCallback(
    `commonswarm://auth/callback?code=ok&state=${encodeURIComponent(attempt.state)}`,
  );
  desktopHost.accounts.setActiveWorkspace(WS_ID);

  const snap = desktopHost.getAuthStateSnapshot();
  const claim = {
    loginId: snap.activeAccount!.loginId,
    workspaceId: snap.activeWorkspaceId,
    viewGeneration: snap.viewGeneration,
  };

  // Every open failure with a never-settling cancel() promise must reject immediately without hanging!
  const openModes: Array<{ mode: Mode; code: string; expectsCancel: boolean }> = [
    { mode: "pending_cancel_oversized_cl", code: "relay_auth_response_too_large", expectsCancel: true },
    { mode: "pending_cancel_oversized_stream", code: "relay_auth_response_too_large", expectsCancel: true },
    { mode: "pending_cancel_redirect", code: "relay_auth_redirect_blocked", expectsCancel: true },
    { mode: "pending_cancel_non_ok", code: "relay_auth_failed", expectsCancel: true },
    { mode: "unreadable_null_body", code: "relay_auth_unreadable_body", expectsCancel: false },
  ];
  for (const entry of openModes) {
    const beforeCancels = pendingCancelCalls;
    mode = entry.mode;
    const res = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
      context: claim,
      lane: "owner",
      deviceId: REMOTE_DEVICE_ID,
    });
    assert.equal(res.ok, false);
    assert.equal((res as any).error.code, entry.code);
    if (entry.expectsCancel) {
      assert.equal(pendingCancelCalls, beforeCancels + 1, `expected cancel initiated for open ${entry.mode}`);
    }
  }
  assert.equal(forbiddenTextCalls, 0, "unreadable null-body fallback must NEVER call response.text()");
  assert.equal(remoteSockets.length, 0);

  // Subsequent healthy open succeeds immediately (slot released cleanly).
  mode = "ok";
  const opened = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_OPEN, ipcEvent, {
    context: claim,
    lane: "owner",
    deviceId: REMOTE_DEVICE_ID,
  });
  assert.equal(opened.ok, true);
  const sessionId = (opened as any).data.sessionId as string;
  const authRes = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, {
    context: claim,
    sessionId,
    frameJson: JSON.stringify({ type: "auth", protocol: RELAY_PROTOCOL, ticket: DESKTOP_MAIN_AUTH_SENTINEL }),
  });
  assert.equal(authRes.ok, true);
  const sock = remoteSockets[0]!;
  assert.equal(sock.sent.length, 1);

  // Every reauth failure with a never-settling cancel() promise must reject immediately and release reauthInFlight!
  for (const entry of openModes) {
    const beforeCancels = pendingCancelCalls;
    mode = entry.mode;
    const res = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, {
      context: claim,
      sessionId,
      frameJson: JSON.stringify({ type: "reauth", ticket: DESKTOP_MAIN_AUTH_SENTINEL }),
    });
    assert.equal(res.ok, false);
    assert.equal((res as any).error.code, entry.code);
    if (entry.expectsCancel) {
      assert.equal(pendingCancelCalls, beforeCancels + 1, `expected cancel initiated for reauth ${entry.mode}`);
    }
  }
  assert.equal(forbiddenTextCalls, 0);
  assert.equal(sock.sent.length, 1);

  // Subsequent healthy reauth succeeds immediately (proving reauthInFlight was cleanly released).
  mode = "ok";
  const reauthOk = await desktopHost.handleIpc(DESKTOP_IPC_CHANNELS.SESSION_SEND, ipcEvent, {
    context: claim,
    sessionId,
    frameJson: JSON.stringify({ type: "reauth", ticket: DESKTOP_MAIN_AUTH_SENTINEL }),
  });
  assert.equal(reauthOk.ok, true);
  assert.equal(sock.sent.length, 2);
  assert.equal(JSON.parse(sock.sent[1]!).type, "reauth");
});
