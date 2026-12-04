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
  SupabaseMemberRealtimeClient,
  buildRealtimeWebSocketUrl,
  memberRealtimeTopic,
  type RealtimeWebSocketLike,
} from "../packages/cloud-transport/src/realtime-client.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
} from "../packages/runtime/src/index.ts";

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

  const sub = await client.subscribeWorkspace({
    accessToken: "jwt-secret-token-123",
    workspaceId: WS_ID,
    userId: USER_ID,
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
  assert.equal(joinFrame.payload.access_token, "jwt-secret-token-123");

  // Confirm join + deliver bare {"v": 1} broadcast signal frame.
  ws.emitMessage({
    topic: joinFrame.topic,
    event: "phx_reply",
    payload: { status: "ok", response: {} },
    ref: joinFrame.ref,
    join_ref: joinFrame.join_ref,
  });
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
