/**
 * Live Realtime Sidebar Channel Refresh Verification Suite:
 * 1. `SupabaseMemberRealtimeClient`:
 *    - Enforces `wss:` (or loopback `ws:`) and NEVER puts the Bearer JWT in the WebSocket URL.
 *    - Joins exact private member topic `realtime:cswarm-member:<ws>:<user>` with `private: true`.
 *    - Delivers bare `{"v": 1}` broadcast `"signal"` frames to `onSignal` and ignores foreign topics.
 *    - Routes auth-rejected `phx_reply` to `onAuthExpired` and unexpected socket close to `onDisconnect`.
 *    - Sends bearer-free `phx_leave` on `unsubscribe()` and suppresses all subsequent callbacks/frames.
 * 2. `WorkspaceController.handleRealtimeSignal`:
 *    - Immediately calls `refreshConversations()` when a bare `{"v": 1}` member-topic frame arrives
 *      so newly created or invited channels (e.g. `#chartingalpha`) appear live in the sidebar
 *      without any manual browser reload (even while viewing `#general` or another section).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type {
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  GoTrueAuthPort,
  PinnedAccountContext,
  ShellSessionTokens,
  SubscriptionHandle,
  TransportCommandRequest,
  TransportReadRequest,
  WorkspaceSignalEvent,
} from "../packages/contracts/src/index.ts";
import {
  CloudTransportAdapter,
  CloudTransportError,
  REALTIME_REASON_CODE_SET,
  SupabaseMemberRealtimeClient,
  buildRealtimeWebSocketUrl,
  memberRealtimeTopic,
  type RealtimeWebSocketLike,
} from "../packages/cloud-transport/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
} from "../packages/runtime/src/index.ts";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_EVENT_CHANNELS,
  DESKTOP_IPC_CHANNELS,
  type DesktopIpcChannel,
} from "../apps/desktop/src/constants.ts";
import { DesktopHost, type DesktopRealtimeEvent } from "../apps/desktop/src/desktop-host.ts";
import { createDesktopPreloadApi } from "../apps/desktop/src/preload.ts";
import { DesktopIpcTransportAdapter } from "../apps/desktop/src/renderer-transport.ts";
import {
  DesktopAccountManagerAdapter,
  createSyncedDesktopTransport,
  type DesktopShellBridge,
} from "../apps/web/src/desktop-bridge.ts";

const API_URL = "https://api.commonswarm.com";
const CALLBACK_URL = "https://commonswarm.com/app";
const ANON_KEY = `${Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url")}.${Buffer.from(
  JSON.stringify({ role: "anon", iss: "supabase" }),
).toString("base64url")}.sig`;
const WS_ID = "4ee87734-f8f3-46a5-8c9f-5ff7744e403c";
const USER_ID = "10000000-0000-4000-8000-000000000011";
const GENERAL_ID = "20000000-0000-4000-8000-000000000001";
const NEW_CH_ID = "20000000-0000-4000-8000-000000000099";

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

class FakeWebSocket implements RealtimeWebSocketLike {
  static instances: FakeWebSocket[] = [];
  readyState = 0;
  readonly url: string;
  readonly sent: string[] = [];
  closed = false;
  closeCode: number | undefined;
  closeReason: string | undefined;
  private readonly listeners = new Map<string, Array<(ev: unknown) => void>>();

  constructor(url: string) {
    this.url = url;
    FakeWebSocket.instances.push(this);
  }

  addEventListener(type: string, listener: (ev: any) => void): void {
    const arr = this.listeners.get(type) ?? [];
    arr.push(listener);
    this.listeners.set(type, arr);
  }

  send(data: string): void {
    this.sent.push(data);
  }

  close(code?: number, reason?: string): void {
    this.closed = true;
    this.readyState = 3;
    this.closeCode = code;
    this.closeReason = reason;
  }

  emitOpen(): void {
    this.readyState = 1;
    for (const fn of this.listeners.get("open") ?? []) fn(undefined);
  }

  emitMessage(frame: unknown): void {
    const data = typeof frame === "string" ? frame : JSON.stringify(frame);
    for (const fn of this.listeners.get("message") ?? []) fn({ data });
  }

  emitClose(code = 1006, reason = "dropped"): void {
    this.readyState = 3;
    for (const fn of this.listeners.get("close") ?? []) fn({ code, reason });
  }
}

test("SupabaseMemberRealtimeClient enforces URL/token hygiene, private member topic, signal delivery, and clean teardown", async () => {
  FakeWebSocket.instances = [];

  // Rejects non-loopback http:// and invalid UUIDs.
  assert.throws(() => buildRealtimeWebSocketUrl("http://api.example.com", "anon-key"));
  assert.throws(() => memberRealtimeTopic("not-a-uuid", USER_ID));
  assert.equal(
    buildRealtimeWebSocketUrl("https://api.commonswarm.com", "anon-pub"),
    "wss://api.commonswarm.com/realtime/v1/websocket?apikey=anon-pub&vsn=1.0.0",
  );

  const client = new SupabaseMemberRealtimeClient({
    apiUrl: "https://api.commonswarm.com",
    anonKey: "anon-pub",
    heartbeatMs: 0,
    webSocketCtor: FakeWebSocket,
  });

  const signals: WorkspaceSignalEvent[] = [];
  const disconnects: string[] = [];
  const authExpiries: string[] = [];
  let subscribedCount = 0;

  const sub = await client.subscribeWorkspace({
    accessToken: "jwt-secret-token-123",
    workspaceId: WS_ID,
    userId: USER_ID,
    onSubscribed: () => {
      subscribedCount += 1;
    },
    onSignal: (ev) => signals.push(ev),
    onDisconnect: (reason) => disconnects.push(reason),
    onAuthExpired: (reason) => authExpiries.push(reason),
  });

  assert.equal(FakeWebSocket.instances.length, 1);
  const ws = FakeWebSocket.instances[0]!;
  // Bearer JWT must NEVER appear in the WebSocket URL query string.
  assert.ok(!ws.url.includes("jwt-secret-token-123"));

  ws.emitOpen();
  assert.equal(ws.sent.length, 1);
  const joinFrame = JSON.parse(ws.sent[0]!) as Record<string, any>;
  assert.equal(joinFrame.event, "phx_join");
  assert.equal(joinFrame.topic, `realtime:cswarm-member:${WS_ID}:${USER_ID}`);
  assert.equal(joinFrame.payload.config.private, true);
  assert.deepEqual(joinFrame.payload.config.presence, { key: "", enabled: false });
  assert.deepEqual(joinFrame.payload.config.postgres_changes, []);
  assert.equal(joinFrame.payload.access_token, "jwt-secret-token-123");

  // Confirm join + deliver bare {"v": 1} broadcast signal frame.
  ws.emitMessage({
    topic: joinFrame.topic,
    event: "phx_reply",
    payload: { status: "ok", response: {} },
    ref: joinFrame.ref,
    join_ref: joinFrame.join_ref,
  });
  assert.equal(subscribedCount, 1);
  // Foreign topic frame is ignored.
  ws.emitMessage({
    topic: `realtime:cswarm-member:${WS_ID}:99999999-0000-4000-8000-000000000000`,
    event: "broadcast",
    payload: { event: "signal", payload: { v: 1 } },
  });
  assert.equal(signals.length, 0);

  // Member-topic bare {"v": 1} signal frame triggers onSignal with workspaceId + null conversationId.
  ws.emitMessage({
    topic: joinFrame.topic,
    event: "broadcast",
    payload: { event: "signal", payload: { v: 1 } },
  });
  assert.equal(signals.length, 1);
  assert.equal(signals[0]!.workspaceId, WS_ID);
  assert.equal(signals[0]!.conversationId, null);

  // Unsubscribe sends bearer-free phx_leave and ignores subsequent frames/closes.
  sub.unsubscribe();
  assert.equal(ws.sent.length, 2);
  const leaveFrame = JSON.parse(ws.sent[1]!) as Record<string, any>;
  assert.equal(leaveFrame.event, "phx_leave");
  assert.deepEqual(leaveFrame.payload, {});
  assert.equal(ws.closed, true);

  ws.emitMessage({
    topic: joinFrame.topic,
    event: "broadcast",
    payload: { event: "signal", payload: { v: 1 } },
  });
  ws.emitClose(1006, "late");
  assert.equal(signals.length, 1);
  assert.equal(disconnects.length, 0);

  // Auth failure reply invokes onAuthExpired cleanly.
  await client.subscribeWorkspace({
    accessToken: "expired-jwt",
    workspaceId: WS_ID,
    userId: USER_ID,
    onSignal: (ev) => signals.push(ev),
    onDisconnect: (reason) => disconnects.push(reason),
    onAuthExpired: (reason) => authExpiries.push(reason),
  });
  const ws2 = FakeWebSocket.instances[1]!;
  ws2.emitOpen();
  ws2.emitMessage({
    topic: `realtime:cswarm-member:${WS_ID}:${USER_ID}`,
    event: "phx_reply",
    payload: { status: "error", response: { reason: "Unauthorized: invalid jwt" } },
  });
  assert.equal(authExpiries.length, 1);
  assert.equal(disconnects.length, 0);
});

test("WorkspaceController refreshes sidebar channels immediately on realtime member-topic signal without reload", async () => {
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode() {
      const tokens: ShellSessionTokens = {
        accessToken: fakeJwt({ sub: USER_ID, session_id: "sess-1" }),
        refreshToken: "ref-1",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
      return tokens;
    },
    async verifyUser() {
      return { id: USER_ID, email: "owner@example.test", displayName: "Owner" };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: fakeJwt({ sub: USER_ID, session_id: "sess-2" }),
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };

  let serverHasNewChannel = false;
  let onSignalHandler: ((ev: WorkspaceSignalEvent) => void) | null = null;

  const transport: EnvironmentTransportPort = {
    getCapabilities(): EnvironmentCapabilities {
      return {
        supportsCloudWorkspaces: true,
        supportsRealtimeSignals: true,
        supportsLocalWorktrees: false,
        supportsInlineDiffs: false,
        supportsTerminal: false,
        supportsAcpProviders: false,
      };
    },
    async connect() {},
    async disconnect() {
      onSignalHandler = null;
    },
    async read<T = Record<string, unknown>>(_pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> {
      if (req.resource === "workspaces") {
        return { workspaces: [{ workspace_id: WS_ID, name: "Yulan Ventures", archived_at: null }] } as T;
      }
      if (req.resource === "conversations") {
        const list = [
          { conversation_id: GENERAL_ID, kind: "general", slug: "general", joined: true, unread_count: 0 },
          ...(serverHasNewChannel
            ? [{ conversation_id: NEW_CH_ID, kind: "public_channel", slug: "chartingalpha", joined: true, unread_count: 0 }]
            : []),
        ];
        return { conversations: list } as T;
      }
      if (req.resource === "conversation_history") {
        return { messages: [], has_more: false } as T;
      }
      return {} as T;
    },
    async command<T = Record<string, unknown>>(_pinned: PinnedAccountContext, _req: TransportCommandRequest): Promise<T> {
      return { ok: true } as T;
    },
    async subscribeWorkspaceSignals(_pinned, _workspaceId, handlers): Promise<SubscriptionHandle> {
      onSignalHandler = handlers.onSignal;
      return {
        unsubscribe() {
          onSignalHandler = null;
        },
      };
    },
  };

  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue,
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [CALLBACK_URL],
  });
  const { attempt } = accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: CALLBACK_URL,
  });
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `${CALLBACK_URL}?code=c1&state=${attempt.state}`,
    replaceUrl: () => {},
  });

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });
  await controller.loadAccountOverview();
  await controller.selectWorkspace(WS_ID);

  // Initially only #general exists in the sidebar.
  assert.deepEqual(
    controller.getState().channels.map((c) => c.slug),
    ["general"],
  );
  assert.ok(onSignalHandler, "realtime handler must be subscribed");

  // Even while viewing the Agents section (activePlace could still be general or non-chat),
  // an agent creates #chartingalpha and Postgres pushes bare {"v": 1} on the member topic.
  controller.setSection("agents");
  serverHasNewChannel = true;
  onSignalHandler!({
    id: "",
    workspaceId: WS_ID,
    conversationId: null,
    threadRootId: null,
    kind: "signal",
    createdAt: new Date().toISOString(),
  });

  // Flush microtasks for refreshConversations() without any manual reload!
  for (let i = 0; i < 10; i++) {
    await new Promise((r) => setTimeout(r, 5));
    if (controller.getState().channels.some((c) => c.slug === "chartingalpha")) break;
  }
  assert.deepEqual(
    controller.getState().channels.map((c) => c.slug),
    ["general", "chartingalpha"],
    "newly created/invited channel must appear in sidebar live upon realtime wake",
  );
});

test("SupabaseMemberRealtimeClient detects zombie heartbeats, join timeouts, and pushes proactive JWT access_token refresh", async () => {
  FakeWebSocket.instances = [];

  // 1. Heartbeat ack keeps socket alive; unanswered heartbeat triggers heartbeat_timeout.
  const hbDisconnects: string[] = [];
  const hbClient = new SupabaseMemberRealtimeClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    heartbeatMs: 30,
    joinTimeoutMs: 0,
    webSocketCtor: FakeWebSocket,
  });
  const hbSub = await hbClient.subscribeWorkspace({
    accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
    workspaceId: WS_ID,
    userId: USER_ID,
    onSignal: () => {},
    onDisconnect: (reason) => hbDisconnects.push(reason),
    onAuthExpired: () => {},
  });
  const wsHb = FakeWebSocket.instances[0]!;
  wsHb.emitOpen();
  const joinFrame = JSON.parse(wsHb.sent[0]!) as Record<string, any>;
  wsHb.emitMessage({
    topic: joinFrame.topic,
    event: "phx_reply",
    payload: { status: "ok", response: {} },
    ref: joinFrame.ref,
    join_ref: joinFrame.join_ref,
  });

  // Wait for first heartbeat and ack it.
  for (let i = 0; i < 20 && wsHb.sent.length < 2; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  const hb1 = JSON.parse(wsHb.sent[1]!) as Record<string, any>;
  assert.equal(hb1.topic, "phoenix");
  assert.equal(hb1.event, "heartbeat");
  wsHb.emitMessage({ topic: "phoenix", event: "phx_reply", ref: hb1.ref, payload: { status: "ok", response: {} } });

  // Wait for second heartbeat (sent cleanly) and do NOT ack it -> third tick detects zombie socket.
  for (let i = 0; i < 30 && hbDisconnects.length === 0; i += 1) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.deepEqual(hbDisconnects, ["heartbeat_timeout"]);
  assert.equal(wsHb.closed, true);
  hbSub.unsubscribe();

  // 2. Join timeout fires join_timeout if phx_reply never arrives.
  const joinTimeouts: string[] = [];
  const jtClient = new SupabaseMemberRealtimeClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    heartbeatMs: 0,
    joinTimeoutMs: 35,
    webSocketCtor: FakeWebSocket,
  });
  const jtSub = await jtClient.subscribeWorkspace({
    accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
    workspaceId: WS_ID,
    userId: USER_ID,
    onSignal: () => {},
    onDisconnect: (reason) => joinTimeouts.push(reason),
    onAuthExpired: () => {},
  });
  const wsJt = FakeWebSocket.instances[1]!;
  wsJt.emitOpen();
  for (let i = 0; i < 20 && joinTimeouts.length === 0; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.deepEqual(joinTimeouts, ["join_timeout"]);
  assert.equal(wsJt.closed, true);
  jtSub.unsubscribe();

  // 3. Proactive JWT access_token refresh pushes new token on live socket without re-calling onSubscribed.
  const nowSec = Math.floor(Date.now() / 1000);
  const initialToken = fakeJwt({ sub: USER_ID, exp: nowSec + 1 });
  const refreshedToken = fakeJwt({ sub: USER_ID, exp: nowSec + 3600 });
  let subscribedCount = 0;
  let refreshCalls = 0;
  const trClient = new SupabaseMemberRealtimeClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    heartbeatMs: 0,
    joinTimeoutMs: 0,
    tokenRefreshLeadMs: 950,
    tokenRefreshRetryMs: 40,
    webSocketCtor: FakeWebSocket,
  });
  const trSub = await trClient.subscribeWorkspace({
    accessToken: initialToken,
    getAccessToken: async () => {
      refreshCalls += 1;
      return refreshedToken;
    },
    workspaceId: WS_ID,
    userId: USER_ID,
    onSubscribed: () => {
      subscribedCount += 1;
    },
    onSignal: () => {},
    onDisconnect: () => {},
    onAuthExpired: () => {},
  });
  const wsTr = FakeWebSocket.instances[2]!;
  wsTr.emitOpen();
  const trJoin = JSON.parse(wsTr.sent[0]!) as Record<string, any>;
  wsTr.emitMessage({
    topic: trJoin.topic,
    event: "phx_reply",
    payload: { status: "ok", response: {} },
    ref: trJoin.ref,
    join_ref: trJoin.join_ref,
  });
  assert.equal(subscribedCount, 1);

  for (let i = 0; i < 30 && wsTr.sent.length < 2; i += 1) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.ok(refreshCalls >= 1);
  assert.equal(wsTr.sent.length, 2);
  const accessFrame = JSON.parse(wsTr.sent[1]!) as Record<string, any>;
  assert.equal(accessFrame.event, "access_token");
  assert.equal(accessFrame.topic, trJoin.topic);
  assert.equal(accessFrame.payload.access_token, refreshedToken);
  wsTr.emitMessage({
    topic: trJoin.topic,
    event: "phx_reply",
    payload: { status: "ok", response: {} },
    ref: accessFrame.ref,
    join_ref: accessFrame.join_ref,
  });
  assert.equal(subscribedCount, 1, "access_token ack must not re-fire onSubscribed");
  trSub.unsubscribe();
});

test("WorkspaceController serializes rapid bursts without single-flight drop, refreshes reactions live, invalidates cached feeds on member signals, and catches up on reconnect", async () => {
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode() {
      return {
        accessToken: fakeJwt({ sub: USER_ID, session_id: "sess-burst" }),
        refreshToken: "ref-burst",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async verifyUser() {
      return { id: USER_ID, email: "owner@example.test", displayName: "Owner" };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: fakeJwt({ sub: USER_ID, session_id: "sess-burst-2" }),
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };

  const MSG_1_ID = "30000000-0000-4000-8000-000000000001";
  const MSG_2_ID = "30000000-0000-4000-8000-000000000002";
  const MSG_3_ID = "30000000-0000-4000-8000-000000000003";
  const MSG_4_ID = "30000000-0000-4000-8000-000000000004";
  const MSG_5_ID = "30000000-0000-4000-8000-000000000005";

  const messagesByConv = new Map<string, Array<Record<string, unknown>>>([
    [
      GENERAL_ID,
      [
        {
          id: MSG_1_ID,
          workspace_id: WS_ID,
          kind: "note",
          body: "first message",
          created_at: "2026-12-11T10:00:00.000Z",
          from: USER_ID,
          from_kind: "user",
        },
      ],
    ],
    [NEW_CH_ID, []],
  ]);
  let reactionRows: Array<Record<string, unknown>> = [];
  let holdNextAfterRead = false;
  let releaseHeldAfterRead: (() => void) | null = null;
  let afterReadCount = 0;

  let activeHandlers: {
    onSubscribed?: () => void;
    onSignal: (ev: WorkspaceSignalEvent) => void;
    onDisconnect: (reason: string) => void;
    onAuthExpired: (reason: string) => void;
  } | null = null;

  const transport: EnvironmentTransportPort = {
    getCapabilities(): EnvironmentCapabilities {
      return {
        supportsCloudWorkspaces: true,
        supportsRealtimeSignals: true,
        supportsLocalWorktrees: false,
        supportsInlineDiffs: false,
        supportsTerminal: false,
        supportsAcpProviders: false,
      };
    },
    async connect() {},
    async disconnect() {
      activeHandlers = null;
    },
    async read<T = Record<string, unknown>>(_pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> {
      if (req.resource === "workspaces") {
        return { workspaces: [{ workspace_id: WS_ID, name: "Yulan Ventures", archived_at: null }] } as T;
      }
      if (req.resource === "conversations") {
        return {
          conversations: [
            { conversation_id: GENERAL_ID, kind: "general", slug: "general", joined: true, unread_count: 0 },
            { conversation_id: NEW_CH_ID, kind: "public_channel", slug: "chartingalpha", joined: true, unread_count: 0 },
          ],
        } as T;
      }
      if (req.resource === "conversation_history") {
        const convId = String(req.payload?.conversation_id ?? GENERAL_ID);
        const afterCreatedAt = typeof req.payload?.after_created_at === "string" ? req.payload.after_created_at : null;
        if (afterCreatedAt) {
          afterReadCount += 1;
          const snapshot = [...(messagesByConv.get(convId) ?? [])];
          if (holdNextAfterRead) {
            holdNextAfterRead = false;
            await new Promise<void>((resolve) => {
              releaseHeldAfterRead = resolve;
            });
          }
          const newer = snapshot.filter((m) => String(m.created_at) > afterCreatedAt);
          const last = newer[newer.length - 1];
          return {
            messages: newer,
            has_more: false,
            ...(last ? { next_after: { created_at: last.created_at, id: last.id } } : {}),
          } as T;
        }
        const rows = [...(messagesByConv.get(convId) ?? [])];
        const last = rows[rows.length - 1];
        return {
          messages: rows,
          has_more: false,
          ...(last ? { next_after: { created_at: last.created_at, id: last.id } } : {}),
        } as T;
      }
      if (req.resource === "signal_reactions") {
        return { reactions: [...reactionRows], truncated: false } as T;
      }
      return {} as T;
    },
    async command<T = Record<string, unknown>>(): Promise<T> {
      return { ok: true } as T;
    },
    async subscribeWorkspaceSignals(_pinned, _workspaceId, handlers): Promise<SubscriptionHandle> {
      activeHandlers = handlers;
      return {
        unsubscribe() {
          if (activeHandlers === handlers) activeHandlers = null;
        },
      };
    },
  };

  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue,
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [CALLBACK_URL],
  });
  const { attempt } = accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: CALLBACK_URL,
  });
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `${CALLBACK_URL}?code=c-burst&state=${attempt.state}`,
    replaceUrl: () => {},
  });

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });
  await controller.loadAccountOverview();
  await controller.selectWorkspace(WS_ID);
  assert.deepEqual(controller.getState().signals.map((m) => m.id), [MSG_1_ID]);

  // 1. Rapid burst while first readNewerSignals is in flight: second message MUST NOT be dropped by single-flight coalescing.
  holdNextAfterRead = true;
  messagesByConv.get(GENERAL_ID)!.push({
    id: MSG_2_ID,
    workspace_id: WS_ID,
    kind: "note",
    body: "second message",
    created_at: "2026-12-11T10:00:01.000Z",
    from: USER_ID,
    from_kind: "user",
  });
  activeHandlers!.onSignal({
    id: "",
    workspaceId: WS_ID,
    conversationId: null,
    threadRootId: null,
    kind: "signal",
    createdAt: "2026-12-11T10:00:01.000Z",
  });
  for (let i = 0; i < 20 && !releaseHeldAfterRead; i += 1) {
    await new Promise((r) => setTimeout(r, 5));
  }
  assert.ok(releaseHeldAfterRead, "first readNewerSignals must be in flight");

  // While read #1 is still in flight, message #3 + a live reaction commit and another signal arrives.
  messagesByConv.get(GENERAL_ID)!.push({
    id: MSG_3_ID,
    workspace_id: WS_ID,
    kind: "note",
    body: "third message during flight",
    created_at: "2026-12-11T10:00:02.000Z",
    from: USER_ID,
    from_kind: "user",
  });
  reactionRows = [
    {
      reaction_id: "40000000-0000-4000-8000-000000000001",
      signal_id: MSG_1_ID,
      kind: "user",
      id: USER_ID,
      emoji: "🔥",
      created_at: "2026-12-11T10:00:02.500Z",
    },
  ];
  activeHandlers!.onSignal({
    id: "",
    workspaceId: WS_ID,
    conversationId: null,
    threadRootId: null,
    kind: "signal",
    createdAt: "2026-12-11T10:00:02.000Z",
  });
  releaseHeldAfterRead!();
  releaseHeldAfterRead = null;

  for (let i = 0; i < 30; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
    const msg1 = controller.getState().signals.find((m) => m.id === MSG_1_ID);
    if (
      controller.getState().signals.some((m) => m.id === MSG_3_ID) &&
      (msg1?.reactions?.length ?? 0) > 0
    ) {
      break;
    }
  }
  assert.deepEqual(
    controller.getState().signals.map((m) => m.id),
    [MSG_1_ID, MSG_2_ID, MSG_3_ID],
    "trailing rerun must deliver message #3 that arrived during in-flight read #1",
  );
  assert.ok(afterReadCount >= 2, "must execute a second uncoalesced after read for trailing burst");
  assert.equal(controller.getState().signals.find((m) => m.id === MSG_1_ID)?.reactions?.[0]?.emoji, "🔥");

  // 2. Member-topic signal (conversationId === null) arriving while viewing #chartingalpha
  //    marks #general's warm feed cache dirty so switching back immediately loads MSG_4_ID.
  await controller.selectFeed({ kind: "channel", channelId: NEW_CH_ID });
  messagesByConv.get(GENERAL_ID)!.push({
    id: MSG_4_ID,
    workspace_id: WS_ID,
    kind: "note",
    body: "posted while user viewed another channel",
    created_at: "2026-12-11T10:00:03.000Z",
    from: USER_ID,
    from_kind: "user",
  });
  activeHandlers!.onSignal({
    id: "",
    workspaceId: WS_ID,
    conversationId: null,
    threadRootId: null,
    kind: "signal",
    createdAt: "2026-12-11T10:00:03.000Z",
  });
  await controller.selectFeed({ kind: "channel", channelId: GENERAL_ID });
  for (let i = 0; i < 20 && !controller.getState().signals.some((m) => m.id === MSG_4_ID); i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(
    controller.getState().signals.some((m) => m.id === MSG_4_ID),
    "switching back to #general after member-topic signal must revalidate cached feed immediately",
  );

  // 3. Reconnect catch-up: message posted during disconnect lands automatically on reconnectIfActive + onSubscribed.
  messagesByConv.get(GENERAL_ID)!.push({
    id: MSG_5_ID,
    workspace_id: WS_ID,
    kind: "note",
    body: "posted while disconnected",
    created_at: "2026-12-11T10:00:04.000Z",
    from: USER_ID,
    from_kind: "user",
  });
  connection.reconnectIfActive("browser_resume");
  for (let i = 0; i < 20 && !activeHandlers; i += 1) {
    await new Promise((r) => setTimeout(r, 5));
  }
  activeHandlers!.onSubscribed?.();
  for (let i = 0; i < 25 && !controller.getState().signals.some((m) => m.id === MSG_5_ID); i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(
    controller.getState().signals.some((m) => m.id === MSG_5_ID),
    "reconnect catch-up must fetch messages missed while disconnected",
  );
  await connection.disconnect();
});

test("Electron Desktop main-process Realtime IPC delivers live channel updates with zero JWT leakage, strict scope fencing, and powerMonitor resume catch-up", async (t) => {
  FakeWebSocket.instances = [];
  const tempDir = mkdtempSync(join(tmpdir(), "cs-desktop-rt-"));
  t.after(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  const SECRET_ACCESS_JWT = fakeJwt({
    sub: USER_ID,
    session_id: "sess-desktop-1",
    exp: Math.floor(Date.now() / 1000) + 3600,
    secret_marker: "NEVER_CROSS_IPC",
  });
  const SECRET_REFRESH_TOKEN = "refresh-secret-never-cross-ipc";
  const MSG_INIT_ID = "50000000-0000-4000-8000-000000000001";
  const MSG_LIVE_ID = "50000000-0000-4000-8000-000000000002";
  const MSG_SLEEP_ID = "50000000-0000-4000-8000-000000000003";
  const WS_B_ID = "4ee87734-f8f3-46a5-8c9f-5ff7744e403d";

  const serverMessages: Array<Record<string, unknown>> = [
    {
      id: MSG_INIT_ID,
      workspace_id: WS_ID,
      kind: "note",
      body: "desktop initial message",
      created_at: "2026-12-11T11:00:00.000Z",
      from: USER_ID,
      from_kind: "user",
    },
  ];

  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode() {
      return {
        accessToken: SECRET_ACCESS_JWT,
        refreshToken: SECRET_REFRESH_TOKEN,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async verifyUser() {
      return { id: USER_ID, email: "owner@example.test", displayName: "Owner" };
    },
    async refreshSession() {
      return {
        accessToken: SECRET_ACCESS_JWT,
        refreshToken: SECRET_REFRESH_TOKEN,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    if (url.pathname === "/rest/v1/workspaces") {
      return Response.json([
        { workspace_id: WS_ID, name: "Yulan Ventures", archived_at: null },
        { workspace_id: WS_B_ID, name: "Second Workspace", archived_at: null },
      ]);
    }
    if (url.pathname === "/functions/v1/read") {
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      if (body.resource === "conversations") {
        return Response.json({
          conversations: [{ conversation_id: GENERAL_ID, kind: "general", slug: "general", joined: true, unread_count: 0 }],
        });
      }
      if (body.resource === "conversation_history") {
        const afterCreatedAt = typeof body.after_created_at === "string" ? body.after_created_at : null;
        const rows = afterCreatedAt
          ? serverMessages.filter((m) => String(m.created_at) > afterCreatedAt)
          : [...serverMessages];
        const last = rows[rows.length - 1];
        return Response.json({
          messages: rows,
          has_more: false,
          ...(last ? { next_after: { created_at: last.created_at, id: last.id } } : {}),
        });
      }
      return Response.json({});
    }
    if (url.pathname === "/rest/v1/signal_reactions") {
      return Response.json([]);
    }
    return Response.json([]);
  }) as typeof fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
  });

  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const trustedEvent = { senderFrame: mainFrame };
  const ipcListeners = new Map<string, Set<(_event: unknown, data: unknown) => void>>();
  const recordedIpcTraffic: unknown[] = [];

  const dispatchEventToRenderer = (channel: string, data: unknown) => {
    recordedIpcTraffic.push({ direction: "push", channel, data });
    for (const listener of ipcListeners.get(channel) ?? []) {
      listener(null, data);
    }
  };

  const host = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (plain) => Buffer.from(plain, "utf8"),
      decryptString: (buf) => buf.toString("utf8"),
    },
    dataDir: tempDir,
    getMainFrame: () => mainFrame,
    openExternal: () => {},
    allowLoopbackCallback: false,
    goTrue,
    realtimeWebSocketCtor: FakeWebSocket,
    onStateChanged: (snap) => dispatchEventToRenderer(DESKTOP_EVENT_CHANNELS.STATE_CHANGED, snap),
    onRealtimeEvent: (ev) => dispatchEventToRenderer(DESKTOP_EVENT_CHANNELS.REALTIME_EVENT, ev),
  });
  t.after(async () => {
    await host.destroy();
  });
  await host.initialize();

  // Sign in via DesktopHost main-process OAuth.
  let capturedAuthUrl = "";
  const beginHost = host as unknown as { openExternal: (url: string) => void };
  beginHost.openExternal = (url: string) => {
    capturedAuthUrl = url;
  };
  const beginRes = await host.handleIpc(DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH, trustedEvent, {
    provider: "github",
    purpose: "signed-out",
  });
  assert.equal(beginRes.ok, true);
  const authStateParam = new URL(capturedAuthUrl).searchParams.get("state")!;
  await host.handleNativeOAuthCallback(`commonswarm://auth/callback?code=code-desk&state=${authStateParam}`);

  const preload = createDesktopPreloadApi({
    invoke: async (channel, payload) => {
      recordedIpcTraffic.push({ direction: "invoke", channel, payload });
      const res = await host.handleIpc(channel as DesktopIpcChannel, trustedEvent, payload);
      recordedIpcTraffic.push({ direction: "reply", channel, res });
      return res;
    },
    on: (channel, listener) => {
      let set = ipcListeners.get(channel);
      if (!set) {
        set = new Set();
        ipcListeners.set(channel, set);
      }
      set.add(listener);
    },
    removeListener: (channel, listener) => {
      ipcListeners.get(channel)?.delete(listener);
    },
  });

  // Security validation: preload & main reject credential smuggling, unknown fields, foreign origin, and workspace mismatch.
  const currentSnap = host.getAuthStateSnapshot();
  const baseClaim = {
    loginId: currentSnap.activeAccount!.loginId,
    workspaceId: WS_ID,
    viewGeneration: currentSnap.viewGeneration,
  };
  const smuggledPreload = await preload.subscribeWorkspaceSignals({
    context: baseClaim,
    workspaceId: WS_ID,
    accessToken: "evil",
  } as any);
  assert.equal(smuggledPreload.ok, false);
  assert.equal(smuggledPreload.ok ? "" : smuggledPreload.error.code, "forbidden_credential_field");

  const foreignRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.REALTIME_SUBSCRIBE,
    { senderFrame: { url: "https://evil.example/app" } },
    { context: baseClaim, workspaceId: WS_ID },
  );
  assert.equal(foreignRes.ok, false);
  assert.equal(foreignRes.ok ? "" : foreignRes.error.code, "untrusted_frame");

  // Wire full renderer Desktop bridge + WorkspaceController.
  const desktopAccounts = new DesktopAccountManagerAdapter({
    bridge: preload as unknown as DesktopShellBridge,
    apiUrl: API_URL,
  });
  t.after(() => desktopAccounts.destroy());
  await desktopAccounts.restorePersistedAccount();

  const transport = createSyncedDesktopTransport(preload as unknown as DesktopShellBridge, desktopAccounts);
  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({
    accounts: desktopAccounts.asShellAccountManager(),
    connection,
  });
  await controller.loadAccountOverview();
  await controller.selectWorkspace(WS_ID);

  // Main-process WebSocket MUST have opened and joined the member topic!
  assert.equal(FakeWebSocket.instances.length, 1);
  const ws1 = FakeWebSocket.instances[0]!;
  ws1.emitOpen();
  const join1 = JSON.parse(ws1.sent[0]!) as Record<string, any>;
  assert.equal(join1.topic, `realtime:cswarm-member:${WS_ID}:${USER_ID}`);
  assert.equal(join1.payload.access_token, SECRET_ACCESS_JWT);
  ws1.emitMessage({
    topic: join1.topic,
    event: "phx_reply",
    payload: { status: "ok", response: {} },
    ref: join1.ref,
    join_ref: join1.join_ref,
  });
  assert.deepEqual(controller.getState().signals.map((m) => m.id), [MSG_INIT_ID]);

  // Live broadcast from Postgres on main-process WS updates Electron renderer instantaneously!
  serverMessages.push({
    id: MSG_LIVE_ID,
    workspace_id: WS_ID,
    kind: "note",
    body: "live desktop push message",
    created_at: "2026-12-11T11:00:05.000Z",
    from: USER_ID,
    from_kind: "user",
  });
  ws1.emitMessage({
    topic: join1.topic,
    event: "broadcast",
    payload: { event: "signal", payload: { v: 1 } },
  });
  for (let i = 0; i < 30 && !controller.getState().signals.some((m) => m.id === MSG_LIVE_ID); i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.deepEqual(
    controller.getState().signals.map((m) => m.id),
    [MSG_INIT_ID, MSG_LIVE_ID],
    "Desktop renderer must show live channel message immediately without manual refresh",
  );

  // Simulate macOS sleep/wake (`powerMonitor` "resume"): tears down ws1, opens ws2 immediately, and catches up MSG_SLEEP_ID!
  serverMessages.push({
    id: MSG_SLEEP_ID,
    workspace_id: WS_ID,
    kind: "note",
    body: "message posted while mac slept",
    created_at: "2026-12-11T11:05:00.000Z",
    from: USER_ID,
    from_kind: "user",
  });
  host.handleSystemResume();
  assert.equal(ws1.closed, true, "system resume must synchronously close stale main-process WebSocket");

  for (let i = 0; i < 30 && FakeWebSocket.instances.length < 2; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(FakeWebSocket.instances.length, 2, "system resume must immediately re-open Realtime WebSocket");
  const ws2 = FakeWebSocket.instances[1]!;
  ws2.emitOpen();
  const join2 = JSON.parse(ws2.sent[0]!) as Record<string, any>;
  ws2.emitMessage({
    topic: join2.topic,
    event: "phx_reply",
    payload: { status: "ok", response: {} },
    ref: join2.ref,
    join_ref: join2.join_ref,
  });
  for (let i = 0; i < 30 && !controller.getState().signals.some((m) => m.id === MSG_SLEEP_ID); i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.deepEqual(
    controller.getState().signals.map((m) => m.id),
    [MSG_INIT_ID, MSG_LIVE_ID, MSG_SLEEP_ID],
    "system resume must catch up messages missed while asleep",
  );

  // Verify DesktopIpcTransportAdapter also bridges subscribeWorkspaceSignals cleanly and fences on workspace switch.
  const directAdapter = new DesktopIpcTransportAdapter(preload);
  const directSignals: WorkspaceSignalEvent[] = [];
  const pinnedNow = desktopAccounts.pinContext()!;
  const directSub = await directAdapter.subscribeWorkspaceSignals(pinnedNow, WS_ID, {
    onSignal: (ev) => directSignals.push(ev),
    onDisconnect: () => {},
    onAuthExpired: () => {},
  });
  const ws3 = FakeWebSocket.instances[2]!;
  assert.equal(ws2.closed, true, "new subscription must tear down prior main-process socket");
  ws3.emitOpen();
  ws3.emitMessage({
    topic: `realtime:cswarm-member:${WS_ID}:${USER_ID}`,
    event: "broadcast",
    payload: { event: "signal", payload: { v: 1 } },
  });
  assert.equal(directSignals.length, 1);

  // Switching workspace tears down ws3 synchronously and suppresses any late frames on ws3.
  await controller.selectWorkspace(WS_B_ID);
  assert.equal(ws3.closed, true, "workspace switch must close previous workspace Realtime socket synchronously");
  ws3.emitMessage({
    topic: `realtime:cswarm-member:${WS_ID}:${USER_ID}`,
    event: "broadcast",
    payload: { event: "signal", payload: { v: 1 } },
  });
  assert.equal(directSignals.length, 1, "late frames after workspace switch must never leak");
  directSub.unsubscribe();

  // Verify ZERO tokens or refresh secrets ever crossed IPC in either direction!
  const serializedTraffic = JSON.stringify(recordedIpcTraffic);
  assert.ok(!serializedTraffic.includes(SECRET_ACCESS_JWT), "access JWT must never cross Desktop IPC");
  assert.ok(!serializedTraffic.includes("NEVER_CROSS_IPC"), "JWT payload claims must never cross Desktop IPC");
  assert.ok(!serializedTraffic.includes(SECRET_REFRESH_TOKEN), "refresh token must never cross Desktop IPC");

  // Verify system_resume emits wildcard event when no active subscription exists (e.g. renderer was in status="error"),
  // and does not bypass auth_expired in ShellConnectionManager.
  await connection.disconnect();
  await new Promise((r) => setTimeout(r, 15));
  const resumeEvents: DesktopRealtimeEvent[] = [];
  const stopListen = preload.onRealtimeEvent((ev) => resumeEvents.push(ev));
  host.handleSystemResume();
  stopListen();
  assert.equal(resumeEvents.some((ev) => ev.kind === "system_resume" && ev.subscriptionId === "*"), true);
});

test("Realtime client and Desktop IPC enforce closed reason enum and strip opaque secret sentinels from join refusal and close events", async (t) => {
  FakeWebSocket.instances = [];
  const TOKEN_SHAPED_JOIN_SENTINEL = "rt_secret_join_9f8a7b6c5d4e3f2a1b0c";
  const AUTH_JOIN_SENTINEL = "Unauthorized: jwt_secret_sentinel_44aabbcc";
  const TOKEN_SHAPED_CLOSE_SENTINEL = "rt_secret_close_112233445566778899";
  const PROSE_CLOSE_SENTINEL = "Bearer opaque-close-secret-sentinel-7766";

  // 1. Direct SupabaseMemberRealtimeClient assertions across join refusals and WebSocket close reasons.
  const client = new SupabaseMemberRealtimeClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    heartbeatMs: 0,
    joinTimeoutMs: 0,
    webSocketCtor: FakeWebSocket,
  });

  const disconnects: string[] = [];
  const authExpiries: string[] = [];

  await client.subscribeWorkspace({
    accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
    workspaceId: WS_ID,
    userId: USER_ID,
    onSignal: () => {},
    onDisconnect: (reason) => disconnects.push(reason),
    onAuthExpired: (reason) => authExpiries.push(reason),
  });
  const wsJoinRefused = FakeWebSocket.instances[0]!;
  wsJoinRefused.emitOpen();
  wsJoinRefused.emitMessage({
    topic: `realtime:cswarm-member:${WS_ID}:${USER_ID}`,
    event: "phx_reply",
    payload: { status: "error", response: { reason: TOKEN_SHAPED_JOIN_SENTINEL } },
  });
  assert.deepEqual(disconnects, ["join_error"]);
  assert.equal(wsJoinRefused.closeReason, "join_error");

  await client.subscribeWorkspace({
    accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
    workspaceId: WS_ID,
    userId: USER_ID,
    onSignal: () => {},
    onDisconnect: (reason) => disconnects.push(reason),
    onAuthExpired: (reason) => authExpiries.push(reason),
  });
  const wsAuthRefused = FakeWebSocket.instances[1]!;
  wsAuthRefused.emitOpen();
  wsAuthRefused.emitMessage({
    topic: `realtime:cswarm-member:${WS_ID}:${USER_ID}`,
    event: "phx_reply",
    payload: { status: "error", response: { reason: AUTH_JOIN_SENTINEL } },
  });
  assert.deepEqual(authExpiries, ["auth_expired"]);
  assert.equal(wsAuthRefused.closeReason, "auth_expired");

  await client.subscribeWorkspace({
    accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
    workspaceId: WS_ID,
    userId: USER_ID,
    onSignal: () => {},
    onDisconnect: (reason) => disconnects.push(reason),
    onAuthExpired: (reason) => authExpiries.push(reason),
  });
  const wsCloseToken = FakeWebSocket.instances[2]!;
  wsCloseToken.emitOpen();
  wsCloseToken.emitClose(1006, TOKEN_SHAPED_CLOSE_SENTINEL);
  assert.equal(disconnects[disconnects.length - 1], "socket_close_abnormal");
  assert.equal(wsCloseToken.closeReason, "socket_close_abnormal");

  await client.subscribeWorkspace({
    accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
    workspaceId: WS_ID,
    userId: USER_ID,
    onSignal: () => {},
    onDisconnect: (reason) => disconnects.push(reason),
    onAuthExpired: (reason) => authExpiries.push(reason),
  });
  const wsCloseProse = FakeWebSocket.instances[3]!;
  wsCloseProse.emitOpen();
  wsCloseProse.emitClose(1008, PROSE_CLOSE_SENTINEL);
  assert.equal(disconnects[disconnects.length - 1], "socket_close_policy");
  assert.equal(wsCloseProse.closeReason, "socket_close_policy");

  // 2. End-to-end DesktopHost IPC assertions: neither token-shaped nor prose sentinels reach renderer.
  const tempDir = mkdtempSync(join(tmpdir(), "cs-desktop-rt-reason-"));
  t.after(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const trustedEvent = { senderFrame: mainFrame };
  const pushedEvents: DesktopRealtimeEvent[] = [];
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode() {
      return {
        accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
        refreshToken: "ref-reason-1",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async verifyUser() {
      return { id: USER_ID, email: "owner@example.test", displayName: "Owner" };
    },
    async refreshSession() {
      return {
        accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
        refreshToken: "ref-reason-2",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };

  let authUrl = "";
  const host = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (plain) => Buffer.from(plain, "utf8"),
      decryptString: (buf) => buf.toString("utf8"),
    },
    dataDir: tempDir,
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      authUrl = url;
    },
    allowLoopbackCallback: false,
    goTrue,
    realtimeWebSocketCtor: FakeWebSocket,
    onRealtimeEvent: (ev) => pushedEvents.push(ev),
  });
  t.after(async () => {
    await host.destroy();
  });
  await host.initialize();
  await host.handleIpc(DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH, trustedEvent, {
    provider: "github",
    purpose: "signed-out",
  });
  const authState = new URL(authUrl).searchParams.get("state")!;
  await host.handleNativeOAuthCallback(`commonswarm://auth/callback?code=c-reason&state=${authState}`);
  const snap = host.getAuthStateSnapshot();
  const claim = {
    loginId: snap.activeAccount!.loginId,
    workspaceId: WS_ID,
    viewGeneration: snap.viewGeneration,
  };
  const wsSetRes = await host.handleIpc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, trustedEvent, {
    context: { loginId: claim.loginId, workspaceId: null, viewGeneration: claim.viewGeneration },
    workspaceId: WS_ID,
  });
  assert.equal(wsSetRes.ok, true);
  const snapAfterWs = host.getAuthStateSnapshot();
  const wsClaim = {
    loginId: snapAfterWs.activeAccount!.loginId,
    workspaceId: WS_ID,
    viewGeneration: snapAfterWs.viewGeneration,
  };

  // Join refusal with opaque token-shaped sentinel
  const sub1 = await host.handleIpc(DESKTOP_IPC_CHANNELS.REALTIME_SUBSCRIBE, trustedEvent, {
    context: wsClaim,
    workspaceId: WS_ID,
  });
  assert.equal(sub1.ok, true);
  const ipcWs1 = FakeWebSocket.instances[FakeWebSocket.instances.length - 1]!;
  ipcWs1.emitOpen();
  ipcWs1.emitMessage({
    topic: `realtime:cswarm-member:${WS_ID}:${USER_ID}`,
    event: "phx_reply",
    payload: { status: "error", response: { reason: TOKEN_SHAPED_JOIN_SENTINEL } },
  });

  // Auth refusal with opaque sentinel
  const sub2 = await host.handleIpc(DESKTOP_IPC_CHANNELS.REALTIME_SUBSCRIBE, trustedEvent, {
    context: wsClaim,
    workspaceId: WS_ID,
  });
  assert.equal(sub2.ok, true);
  const ipcWs2 = FakeWebSocket.instances[FakeWebSocket.instances.length - 1]!;
  ipcWs2.emitOpen();
  ipcWs2.emitMessage({
    topic: `realtime:cswarm-member:${WS_ID}:${USER_ID}`,
    event: "phx_reply",
    payload: { status: "error", response: { reason: AUTH_JOIN_SENTINEL } },
  });

  // WebSocket close with opaque token-shaped sentinel
  const sub3 = await host.handleIpc(DESKTOP_IPC_CHANNELS.REALTIME_SUBSCRIBE, trustedEvent, {
    context: wsClaim,
    workspaceId: WS_ID,
  });
  assert.equal(sub3.ok, true);
  const ipcWs3 = FakeWebSocket.instances[FakeWebSocket.instances.length - 1]!;
  ipcWs3.emitOpen();
  ipcWs3.emitClose(1006, TOKEN_SHAPED_CLOSE_SENTINEL);

  // WebSocket close with prose sentinel
  const sub4 = await host.handleIpc(DESKTOP_IPC_CHANNELS.REALTIME_SUBSCRIBE, trustedEvent, {
    context: wsClaim,
    workspaceId: WS_ID,
  });
  assert.equal(sub4.ok, true);
  const ipcWs4 = FakeWebSocket.instances[FakeWebSocket.instances.length - 1]!;
  ipcWs4.emitOpen();
  ipcWs4.emitClose(1011, PROSE_CLOSE_SENTINEL);

  const terminalEvents = pushedEvents.filter((ev) => ev.kind === "disconnect" || ev.kind === "auth_expired");
  assert.equal(terminalEvents.length, 4);
  assert.deepEqual(
    terminalEvents.map((ev) => ({ kind: ev.kind, reason: ev.reason })),
    [
      { kind: "disconnect", reason: "join_error" },
      { kind: "auth_expired", reason: "auth_expired" },
      { kind: "disconnect", reason: "socket_close_abnormal" },
      { kind: "disconnect", reason: "socket_close" },
    ],
  );
  for (const ev of terminalEvents) {
    assert.ok(REALTIME_REASON_CODE_SET.has(ev.reason), `reason ${ev.reason} must belong to closed enum`);
  }
  const serialized = JSON.stringify({ disconnects, authExpiries, pushedEvents });
  for (const sentinel of [
    TOKEN_SHAPED_JOIN_SENTINEL,
    AUTH_JOIN_SENTINEL,
    TOKEN_SHAPED_CLOSE_SENTINEL,
    PROSE_CLOSE_SENTINEL,
  ]) {
    assert.ok(!serialized.includes(sentinel), `sentinel ${sentinel} must never leak into realtime callbacks or IPC`);
  }
});

test("Overlapping same-scope realtime subscribes with reversed token completion keep the newer socket alive", async (t) => {
  FakeWebSocket.instances = [];

  // 1. CloudTransportAdapter + SupabaseMemberRealtimeClient reversed token completion regression.
  const realtime = new SupabaseMemberRealtimeClient({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    heartbeatMs: 0,
    joinTimeoutMs: 0,
    webSocketCtor: FakeWebSocket,
  });
  const tokenResolvers: Array<(token: string) => void> = [];
  const adapter = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    realtime,
    getAccessToken: () =>
      new Promise<string>((resolve) => {
        tokenResolvers.push(resolve);
      }),
  });
  const pinned: PinnedAccountContext = {
    loginId: "login-overlap",
    userId: USER_ID,
    workspaceId: WS_ID,
    viewGeneration: 1,
    isCurrent: () => true,
  };

  const signals1: WorkspaceSignalEvent[] = [];
  const signals2: WorkspaceSignalEvent[] = [];
  const disconnects2: string[] = [];
  const abort1 = new AbortController();
  const abort2 = new AbortController();

  const p1 = adapter.subscribeWorkspaceSignals(pinned, WS_ID, {
    signal: abort1.signal,
    onSignal: (ev) => signals1.push(ev),
    onDisconnect: () => {},
    onAuthExpired: () => {},
  });
  assert.equal(tokenResolvers.length, 1);

  const p2 = adapter.subscribeWorkspaceSignals(pinned, WS_ID, {
    signal: abort2.signal,
    onSignal: (ev) => signals2.push(ev),
    onDisconnect: (reason) => disconnects2.push(reason),
    onAuthExpired: () => {},
  });
  assert.equal(tokenResolvers.length, 2);

  // Newer subscribe (#2) resolves token FIRST and establishes socket.
  tokenResolvers[1]!(fakeJwt({ sub: USER_ID, seq: 2, exp: Math.floor(Date.now() / 1000) + 3600 }));
  const handle2 = await p2;
  assert.equal(FakeWebSocket.instances.length, 1);
  const wsNewer = FakeWebSocket.instances[0]!;
  wsNewer.emitOpen();
  const joinNewer = JSON.parse(wsNewer.sent[0]!) as Record<string, any>;
  wsNewer.emitMessage({
    topic: joinNewer.topic,
    event: "phx_reply",
    payload: { status: "ok", response: {} },
    ref: joinNewer.ref,
    join_ref: joinNewer.join_ref,
  });

  // Older subscribe (#1) resolves token SECOND (even without abort1 having fired yet, fenced by subscribeSeq).
  tokenResolvers[0]!(fakeJwt({ sub: USER_ID, seq: 1, exp: Math.floor(Date.now() / 1000) + 3600 }));
  await assert.rejects(
    () => p1,
    (err: unknown) => err instanceof CloudTransportError && err.code === "stale_context",
  );
  assert.equal(FakeWebSocket.instances.length, 1, "superseded older subscribe must never open a second socket");
  assert.equal(wsNewer.closed, false, "superseded older subscribe must never tear down newer socket");
  assert.deepEqual(disconnects2, []);

  // Newer socket continues delivering signals cleanly.
  wsNewer.emitMessage({
    topic: joinNewer.topic,
    event: "broadcast",
    payload: { event: "signal", payload: { v: 1 } },
  });
  assert.equal(signals2.length, 1);
  assert.equal(signals1.length, 0);
  handle2.unsubscribe();

  // Direct SupabaseMemberRealtimeClient guard: already-aborted signal never tears down active socket.
  const activeHandle = await realtime.subscribeWorkspace({
    accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
    workspaceId: WS_ID,
    userId: USER_ID,
    onSignal: () => {},
    onDisconnect: () => {},
    onAuthExpired: () => {},
  });
  const wsActive = FakeWebSocket.instances[FakeWebSocket.instances.length - 1]!;
  const abortedSignal = new AbortController();
  abortedSignal.abort();
  await realtime.subscribeWorkspace({
    accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
    workspaceId: WS_ID,
    userId: USER_ID,
    signal: abortedSignal.signal,
    onSignal: () => {},
    onDisconnect: () => {},
    onAuthExpired: () => {},
  });
  assert.equal(wsActive.closed, false, "already-aborted subscribeWorkspace must not tear down active socket");
  activeHandle.unsubscribe();

  // 2. End-to-end DesktopHost IPC overlapping same-scope REALTIME_SUBSCRIBE with reversed token resolution.
  FakeWebSocket.instances = [];
  const tempDir = mkdtempSync(join(tmpdir(), "cs-desktop-rt-overlap-"));
  t.after(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const trustedEvent = { senderFrame: mainFrame };
  const ipcEvents: DesktopRealtimeEvent[] = [];
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode() {
      return {
        accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
        refreshToken: "ref-ov-1",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async verifyUser() {
      return { id: USER_ID, email: "owner@example.test", displayName: "Owner" };
    },
    async refreshSession() {
      return {
        accessToken: fakeJwt({ sub: USER_ID, exp: Math.floor(Date.now() / 1000) + 3600 }),
        refreshToken: "ref-ov-2",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };

  let authUrl = "";
  const host = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (plain) => Buffer.from(plain, "utf8"),
      decryptString: (buf) => buf.toString("utf8"),
    },
    dataDir: tempDir,
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      authUrl = url;
    },
    allowLoopbackCallback: false,
    goTrue,
    realtimeWebSocketCtor: FakeWebSocket,
    onRealtimeEvent: (ev) => ipcEvents.push(ev),
  });
  t.after(async () => {
    await host.destroy();
  });
  await host.initialize();
  await host.handleIpc(DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH, trustedEvent, {
    provider: "github",
    purpose: "signed-out",
  });
  const authState = new URL(authUrl).searchParams.get("state")!;
  await host.handleNativeOAuthCallback(`commonswarm://auth/callback?code=c-ov&state=${authState}`);
  const initialSnap = host.getAuthStateSnapshot();
  const wsSetRes = await host.handleIpc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, trustedEvent, {
    context: {
      loginId: initialSnap.activeAccount!.loginId,
      workspaceId: null,
      viewGeneration: initialSnap.viewGeneration,
    },
    workspaceId: WS_ID,
  });
  assert.equal(wsSetRes.ok, true);
  const wsSnap = host.getAuthStateSnapshot();
  const wsClaim = {
    loginId: wsSnap.activeAccount!.loginId,
    workspaceId: WS_ID,
    viewGeneration: wsSnap.viewGeneration,
  };

  // Intercept main-process token lookup to resolve subscribe #2 BEFORE subscribe #1 in the same scope.
  const hostTokenResolvers: Array<(token: string) => void> = [];
  const origGetToken = host.accounts.getValidAccessToken.bind(host.accounts);
  host.accounts.getValidAccessToken = (async () =>
    new Promise<string>((resolve) => {
      hostTokenResolvers.push(resolve);
    })) as typeof host.accounts.getValidAccessToken;
  t.after(() => {
    host.accounts.getValidAccessToken = origGetToken;
  });

  const subReq1 = host.handleIpc(DESKTOP_IPC_CHANNELS.REALTIME_SUBSCRIBE, trustedEvent, {
    context: wsClaim,
    workspaceId: WS_ID,
  });
  for (let i = 0; i < 20 && hostTokenResolvers.length < 1; i += 1) {
    await new Promise((r) => setTimeout(r, 5));
  }
  assert.equal(hostTokenResolvers.length, 1);

  const subReq2 = host.handleIpc(DESKTOP_IPC_CHANNELS.REALTIME_SUBSCRIBE, trustedEvent, {
    context: wsClaim,
    workspaceId: WS_ID,
  });
  for (let i = 0; i < 20 && hostTokenResolvers.length < 2; i += 1) {
    await new Promise((r) => setTimeout(r, 5));
  }
  assert.equal(hostTokenResolvers.length, 2);

  // Resolve #2 first -> succeeds and establishes live main-process socket.
  hostTokenResolvers[1]!(fakeJwt({ sub: USER_ID, req: 2, exp: Math.floor(Date.now() / 1000) + 3600 }));
  const res2 = await subReq2;
  assert.equal(res2.ok, true);
  const sub2Id = res2.ok ? (res2.data as { subscriptionId: string }).subscriptionId : "";
  assert.equal(FakeWebSocket.instances.length, 1);
  const wsHost2 = FakeWebSocket.instances[0]!;
  wsHost2.emitOpen();
  const joinHost2 = JSON.parse(wsHost2.sent[0]!) as Record<string, any>;
  wsHost2.emitMessage({
    topic: joinHost2.topic,
    event: "phx_reply",
    payload: { status: "ok", response: {} },
    ref: joinHost2.ref,
    join_ref: joinHost2.join_ref,
  });

  // Resolve delayed #1 second -> rejected as stale_context without closing wsHost2 or replacing active handle!
  hostTokenResolvers[0]!(fakeJwt({ sub: USER_ID, req: 1, exp: Math.floor(Date.now() / 1000) + 3600 }));
  const res1 = await subReq1;
  assert.equal(res1.ok, false);
  assert.equal(res1.ok ? "" : res1.error.code, "stale_context");
  assert.equal(FakeWebSocket.instances.length, 1, "stale subscribe #1 must not open a replacement socket");
  assert.equal(wsHost2.closed, false, "stale subscribe #1 must not tear down active socket #2");

  // Live signal on wsHost2 still reaches Desktop IPC renderer listener!
  wsHost2.emitMessage({
    topic: joinHost2.topic,
    event: "broadcast",
    payload: { event: "signal", payload: { v: 1 } },
  });
  const deliveredSignals = ipcEvents.filter((ev) => ev.kind === "signal" && ev.subscriptionId === sub2Id);
  assert.equal(deliveredSignals.length, 1, "active socket #2 must continue delivering live signals after stale #1 settles");
});
