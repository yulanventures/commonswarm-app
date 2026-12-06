import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  LocalDaemonClient,
  LocalDaemonServer,
  detectOsTerminalSandboxBinary,
} from "../../src/daemon/index.ts";
import {
  LocalDaemonAdapter,
  LocalDaemonAdapterError,
} from "../packages/local-daemon/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
} from "../packages/runtime/src/index.ts";
import { ThreadTerminalSessionController } from "../apps/web/src/agent-dm/terminal-drawer-model.ts";
import type { GoTrueAuthPort, ShellSessionTokens } from "../packages/contracts/src/index.ts";
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

const SHELL_ROOT = resolve(import.meta.dirname, "..");

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });
const API_URL = "https://api.commonswarm.com";

function createTestGoTrue(): GoTrueAuthPort {
  return {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("code_challenge_method", "S256");
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode() {
      const tokens: ShellSessionTokens = {
        accessToken: fakeJwt({ sub: "00000000-0000-4000-8000-000000000001", session_id: "b1-sess" }),
        refreshToken: "b1-refresh-secret",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: "00000000-0000-4000-8000-000000000001", email: "alice@example.test", displayName: "Alice" },
      };
      return tokens;
    },
    async verifyUser() {
      return { id: "00000000-0000-4000-8000-000000000001", email: "alice@example.test", displayName: "Alice" };
    },
    async refreshSession(rt) {
      return {
        accessToken: fakeJwt({ sub: "00000000-0000-4000-8000-000000000001", session_id: "b1-sess-2" }),
        refreshToken: `${rt}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: "00000000-0000-4000-8000-000000000001", email: "alice@example.test", displayName: "Alice" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
}

test("Phase B1 LocalDaemonAdapter: slots into Phase A ShellConnectionManager & WorkspaceController with zero UI rewrite, enforces loopback-only + token redaction + F-05 fencing", async (t) => {
  // 1. Negative config checks: non-loopback endpoint & short/missing token fail closed.
  assert.throws(
    () => new LocalDaemonAdapter({ endpointUrl: "https://evil.example/rpc", bearerToken: "a".repeat(40) }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "insecure_endpoint",
  );
  assert.throws(
    () => new LocalDaemonAdapter({ endpointUrl: "http://0.0.0.0:9999/rpc", bearerToken: "a".repeat(40) }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "insecure_endpoint",
  );
  assert.throws(
    () => new LocalDaemonAdapter({ endpointUrl: "http://127.0.0.1:9999/rpc", bearerToken: "short" }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "invalid_token",
  );

  // 2. Live authenticated LocalDaemonServer + cloudDelegate backing Phase A WorkspaceController.
  const rootTmp = await mkdtemp(join(tmpdir(), "commonswarm-shell-b1-"));
  t.after(() => rm(rootTmp, { recursive: true, force: true }));
  const daemonHome = join(rootTmp, "daemon");
  const wsRoot = join(rootTmp, "repo");
  await mkdir(wsRoot, { recursive: true });

  const daemon = new LocalDaemonServer({
    daemonHome,
    transport: "loopback",
    port: 0,
    workspaceRoots: [wsRoot],
    executor: async ({ prompt }) => ({ summary: `executed:${prompt}` }),
    cloudDelegate: {
      async read(_ctx, req) {
        if (req.resource === "conversations") {
          // The server's row shape for #general: its own conversation id and no channel id.
          return { conversations: [{ conversation_id: "10000000-0000-4000-8000-0000000000c1", kind: "general", channel_id: null, slug: "general", archived_at: null, joined: true, members: [], unread_count: 0 }] };
        }
        if (req.resource === "household" && req.payload?.tool === "todo_list") {
          return { todos: [{ todo_id: "t-1", title: "Ship B1", kind: "task", state: "open", version: 2 }] };
        }
        return { items: [] };
      },
      async command(_ctx, req) {
        return { status: "committed", commandId: req.commandId };
      },
    },
  });
  t.after(() => daemon.close());
  const meta = await daemon.start();
  const token = daemon.getTokenForInProcessTest();

  const adapter = new LocalDaemonAdapter({
    endpointUrl: meta.endpoint,
    bearerToken: token,
  });

  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: createTestGoTrue(),
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: ["https://commonswarm.com/auth/callback"],
  });
  t.after(() => accounts.destroy());

  await accounts.commitSignedInSession({
    accessToken: fakeJwt({ sub: "00000000-0000-4000-8000-000000000001", session_id: "s1" }),
    refreshToken: "rt-1",
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: "00000000-0000-4000-8000-000000000001", email: "alice@example.test", displayName: "Alice" },
  });

  const connection = new ShellConnectionManager({ transport: adapter });
  const controller = new WorkspaceController({ accounts, connection });
  t.after(() => controller.destroy());

  // Connect discovers Phase B capabilities dynamically over authenticated RPC!
  const pinnedBeforeWs = accounts.pinContext()!;
  await adapter.connect(pinnedBeforeWs);
  assert.equal(adapter.getCapabilities().supportsCloudWorkspaces, true);
  assert.equal(adapter.getCapabilities().supportsLocalWorktrees, true);
  assert.equal(adapter.getCapabilities().supportsAcpProviders, true);

  // Unmodified Phase A WorkspaceController hydrates channels & todos directly through LocalDaemonAdapter!
  await controller.selectWorkspace("ws-b1");
  const state = controller.getState();
  assert.equal(state.channels.length, 1);
  assert.equal(state.channels[0]!.name, "general");
  assert.equal(state.todos.length, 1);
  assert.equal(state.todos[0]!.title, "Ship B1");

  // Start a local provider run via Phase B LocalDaemonAdapter under pinned context.
  const pinnedWs = accounts.pinContext()!;
  const run = await adapter.startRun(pinnedWs, {
    workspaceId: "ws-b1",
    threadId: "th-b1",
    provider: "claude",
    cwd: wsRoot,
    prompt: "verify local daemon",
  });
  assert.equal(run.provider, "claude");
  assert.equal(run.workspaceId, "ws-b1");

  // F-05 fence: switching workspace invalidates old pinned context before any daemon RPC!
  accounts.setActiveWorkspace("ws-other");
  await assert.rejects(
    () =>
      adapter.startRun(pinnedWs, {
        workspaceId: "ws-b1",
        threadId: "th-b1",
        provider: "claude",
        cwd: wsRoot,
        prompt: "stale run",
      }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "stale_context",
  );

  // Bearer token is scrubbed from any transport error message.
  const leakyAdapter = new LocalDaemonAdapter({
    endpointUrl: meta.endpoint,
    bearerToken: token,
    fetchImpl: async () => {
      throw new Error(`network failure with Authorization: Bearer ${token}`);
    },
  });
  const freshPin = accounts.pinContext()!;
  await assert.rejects(
    () => leakyAdapter.listProviders(freshPin),
    (err: unknown) =>
      err instanceof LocalDaemonAdapterError &&
      !err.message.includes(token) &&
      err.message.includes("[REDACTED]"),
  );

  // Unix-socket rpcCaller bridge works identically through LocalDaemonAdapter!
  if (process.platform !== "win32") {
    const unixHome = join(rootTmp, "unix-d");
    const unixDaemon = new LocalDaemonServer({ daemonHome: unixHome, transport: "unix", workspaceRoots: [wsRoot] });
    t.after(() => unixDaemon.close());
    await unixDaemon.start();
    const unixClient = await LocalDaemonClient.connectFromHome(unixHome);
    const unixAdapter = new LocalDaemonAdapter({
      rpcCaller: {
        call: (method, params, signal) => unixClient.call(method as never, params, signal),
      },
    });
    const providers = await unixAdapter.listProviders(freshPin);
    assert.ok(providers.some((p) => p.id === "t3"));
  }

  // Trademark hygiene remains 100% green across shell/.
  const hygiene = checkShellTrademarkHygiene(SHELL_ROOT);
  assert.equal(hygiene.ok, true, `Hygiene violations: ${JSON.stringify(hygiene.violations)}`);
});

test("LocalDaemonAdapter close-only session capability terminates daemon sessions after workspace/account invalidation and on late open while preserving stale read/write denial", async (t) => {
  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    goTrue: createTestGoTrue(),
    registeredCallbackUrls: ["https://commonswarm.com/auth/callback"],
  });
  t.after(() => accounts.destroy());
  let signInSeq = 0;
  const signInAccount = async (ws: string) => {
    signInSeq += 1;
    const acc = await accounts.commitSignedInSession({
      accessToken: fakeJwt({ sub: "00000000-0000-4000-8000-000000000001", session_id: `term-s-${signInSeq}` }),
      refreshToken: `rt-term-${signInSeq}`,
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
      user: { id: "00000000-0000-4000-8000-000000000001", email: "alice@example.test", displayName: "Alice" },
    });
    accounts.setActiveWorkspace(ws);
    return acc;
  };
  const account = await signInAccount("ws-term-1");

  // 1. Deterministic stateful-daemon RPC harness proving actual daemon.terminal.close delivery.
  const daemonSessions = new Map<string, { workspaceId: string; closed: boolean; writes: string[]; polls: number }>();
  let nextId = 0;
  let onAfterOpen: ((sessionId: string) => void) | null = null;
  let remainingCloseFailures = 0;
  let nextCloseReturnsNotFound = false;
  let nextCloseReturnsGeneric404 = false;
  let nextCloseReturnsMismatchedSession = false;
  let closeAttempts = 0;
  const closedSessionIds: string[] = [];

  const adapter = new LocalDaemonAdapter({
    terminalCloseRetryBaseMs: 15,
    rpcCaller: {
      call: async <T,>(method: string, params?: Record<string, unknown>): Promise<T> => {
        if (method === "daemon.capabilities") {
          return {
            supportsCloudWorkspaces: false,
            supportsLocalWorktrees: false,
            supportsAcpProviders: false,
            supportsInlineDiffs: false,
            supportsTerminal: true,
          } as T;
        }
        if (method === "daemon.terminal.open") {
          nextId += 1;
          const sessionId = `daemon-sess-${nextId}`;
          const workspaceId = String(params?.workspaceId ?? "");
          daemonSessions.set(sessionId, { workspaceId, closed: false, writes: [], polls: 0 });
          const hook = onAfterOpen;
          onAfterOpen = null;
          if (hook) hook(sessionId);
          return {
            session: {
              sessionId,
              workspaceId,
              cwd: String(params?.cwd ?? "/workspace/repo"),
              createdAt: "2026-12-06T00:00:00.000Z",
              closed: false,
              exitCode: null,
            },
          } as T;
        }
        if (method === "daemon.terminal.write") {
          const rec = daemonSessions.get(String(params?.sessionId ?? ""));
          assert.ok(rec, "write targeted unknown session");
          rec.writes.push(String(params?.data ?? ""));
          return { writtenBytes: String(params?.data ?? "").length } as T;
        }
        if (method === "daemon.terminal.poll") {
          const rec = daemonSessions.get(String(params?.sessionId ?? ""));
          assert.ok(rec, "poll targeted unknown session");
          rec.polls += 1;
          return {
            sessionId: String(params?.sessionId ?? ""),
            cursor: 0,
            chunks: [],
            closed: rec.closed,
            exitCode: rec.closed ? 0 : null,
            truncated: false,
          } as T;
        }
        if (method === "daemon.terminal.close") {
          closeAttempts += 1;
          const sessionId = String(params?.sessionId ?? "");
          if (remainingCloseFailures > 0) {
            remainingCloseFailures -= 1;
            throw new LocalDaemonAdapterError("rpc_transient", "Transient daemon disconnect during close.");
          }
          if (nextCloseReturnsNotFound) {
            nextCloseReturnsNotFound = false;
            throw new LocalDaemonAdapterError("terminal_not_found", "Terminal session not found in this workspace.");
          }
          if (nextCloseReturnsGeneric404) {
            nextCloseReturnsGeneric404 = false;
            const err = Object.assign(new LocalDaemonAdapterError("not_found", "Unknown daemon endpoint."), {
              status: 404,
            });
            throw err;
          }
          if (nextCloseReturnsMismatchedSession) {
            nextCloseReturnsMismatchedSession = false;
            return {
              session: {
                sessionId: `${sessionId}-other`,
                workspaceId: String(params?.workspaceId ?? ""),
                cwd: "/workspace/repo",
                createdAt: "2026-12-06T00:00:00.000Z",
                closed: true,
                exitCode: 0,
              },
            } as T;
          }
          const rec = daemonSessions.get(sessionId);
          assert.ok(rec, "close targeted unknown session");
          assert.equal(rec.workspaceId, String(params?.workspaceId ?? ""));
          rec.closed = true;
          closedSessionIds.push(sessionId);
          return {
            session: {
              sessionId,
              workspaceId: rec.workspaceId,
              cwd: "/workspace/repo",
              createdAt: "2026-12-06T00:00:00.000Z",
              closed: true,
              exitCode: 0,
            },
          } as T;
        }
        throw new Error(`Unexpected RPC method: ${method}`);
      },
    },
  });

  await adapter.connect(accounts.pinContext()!);
  assert.equal(adapter.getCapabilities().supportsTerminal, true);

  // 1a. Workspace invalidation: stale write/poll/closeTerminal still fail closed, while
  //     controller.updateScope uses the close-only capability to actually terminate the daemon session.
  const staleWsPin = accounts.pinContext()!;
  const controller = new ThreadTerminalSessionController(adapter, () => accounts.pinContext(), {
    workspaceId: "ws-term-1",
    threadId: "thr-1",
    localHostDeviceId: "dev-local-1",
    threadHostDeviceId: "dev-local-1",
  });
  assert.equal(await controller.openTab("/workspace/repo"), true);
  assert.equal(daemonSessions.get("daemon-sess-1")?.closed, false);

  accounts.setActiveWorkspace("ws-term-2");
  await assert.rejects(
    () => adapter.writeTerminal(staleWsPin, { workspaceId: "ws-term-1", sessionId: "daemon-sess-1", data: "ls\n" }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "stale_context",
  );
  await assert.rejects(
    () => adapter.pollTerminal(staleWsPin, { workspaceId: "ws-term-1", sessionId: "daemon-sess-1", afterCursor: 0 }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "stale_context",
  );
  await assert.rejects(
    () => adapter.closeTerminal(staleWsPin, { workspaceId: "ws-term-1", sessionId: "daemon-sess-1" }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "stale_context",
  );
  assert.deepEqual(daemonSessions.get("daemon-sess-1")?.writes, []);
  assert.equal(daemonSessions.get("daemon-sess-1")?.polls, 0);

  await controller.updateScope({
    workspaceId: "ws-term-2",
    threadId: "thr-2",
    localHostDeviceId: "dev-local-1",
    threadHostDeviceId: "dev-local-1",
  });
  assert.equal(daemonSessions.get("daemon-sess-1")?.closed, true);
  assert.deepEqual(closedSessionIds, ["daemon-sess-1"]);

  // 1b. Account invalidation (sign-out): controller.dispose() still terminates the opened daemon session.
  assert.equal(await controller.openTab("/workspace/repo"), true);
  assert.equal(daemonSessions.get("daemon-sess-2")?.closed, false);
  await accounts.signOut(account.loginId);
  await controller.dispose();
  assert.equal(daemonSessions.get("daemon-sess-2")?.closed, true);
  assert.deepEqual(closedSessionIds, ["daemon-sess-1", "daemon-sess-2"]);

  // 1c. Late open racing with workspace invalidation: adapter immediately sends daemon.terminal.close
  //     before throwing stale_context so zero daemon sessions leak.
  await signInAccount("ws-term-3");
  const racingPin = accounts.pinContext()!;
  onAfterOpen = () => {
    accounts.setActiveWorkspace("ws-term-4");
  };
  await assert.rejects(
    () => adapter.openTerminal(racingPin, { workspaceId: "ws-term-3", cwd: "/workspace/repo" }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "stale_context",
  );
  assert.equal(daemonSessions.get("daemon-sess-3")?.closed, true);
  assert.deepEqual(closedSessionIds, ["daemon-sess-1", "daemon-sess-2", "daemon-sess-3"]);
  assert.equal(adapter.getPendingTerminalCloseCount(), 0);

  // 1d. Failed close on scope change retains ownership in LocalDaemonAdapter and recovers automatically on retry.
  accounts.setActiveWorkspace("ws-term-4");
  const recoveryController = new ThreadTerminalSessionController(adapter, () => accounts.pinContext(), {
    workspaceId: "ws-term-4",
    threadId: "thr-rec-1",
    localHostDeviceId: "dev-local-1",
    threadHostDeviceId: "dev-local-1",
  });
  assert.equal(await recoveryController.openTab("/workspace/repo"), true); // daemon-sess-4
  remainingCloseFailures = 1;
  accounts.setActiveWorkspace("ws-term-5");
  await recoveryController.updateScope({
    workspaceId: "ws-term-5",
    threadId: "thr-rec-2",
    localHostDeviceId: "dev-local-1",
    threadHostDeviceId: "dev-local-1",
  });
  // First close failed transiently: adapter MUST retain cleanup ownership until recovery.
  assert.equal(daemonSessions.get("daemon-sess-4")?.closed, false);
  assert.equal(adapter.getPendingTerminalCloseCount(), 1);
  // Wait for automatic backoff retry to recover and confirm termination on the daemon.
  for (let i = 0; i < 40 && adapter.getPendingTerminalCloseCount() > 0; i += 1) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(adapter.getPendingTerminalCloseCount(), 0);
  assert.equal(daemonSessions.get("daemon-sess-4")?.closed, true);
  await recoveryController.dispose();

  // 1e. Failed close on late open retains ownership in LocalDaemonAdapter and recovers on retry.
  accounts.setActiveWorkspace("ws-term-6");
  const lateFailPin = accounts.pinContext()!;
  remainingCloseFailures = 1;
  onAfterOpen = () => {
    accounts.setActiveWorkspace("ws-term-7");
  };
  await assert.rejects(
    () => adapter.openTerminal(lateFailPin, { workspaceId: "ws-term-6", cwd: "/workspace/repo" }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "stale_context",
  );
  assert.equal(daemonSessions.get("daemon-sess-5")?.closed, false);
  assert.equal(adapter.getPendingTerminalCloseCount(), 1);
  for (let i = 0; i < 40 && adapter.getPendingTerminalCloseCount() > 0; i += 1) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(adapter.getPendingTerminalCloseCount(), 0);
  assert.equal(daemonSessions.get("daemon-sess-5")?.closed, true);

  // 1f. Daemon confirming terminal_not_found clears retained cleanup cleanly without looping.
  accounts.setActiveWorkspace("ws-term-7");
  const absentSession = await adapter.openTerminal(accounts.pinContext()!, {
    workspaceId: "ws-term-7",
    cwd: "/workspace/repo",
  }); // daemon-sess-6
  nextCloseReturnsNotFound = true;
  const attemptsBeforeAbsent = closeAttempts;
  await absentSession.closeSession?.();
  assert.equal(closeAttempts, attemptsBeforeAbsent + 1);
  assert.equal(adapter.getPendingTerminalCloseCount(), 0);

  // 1g. Generic route 404 (code "not_found", status 404) MUST NOT clear retained cleanup; retry recovers.
  const route404Session = await adapter.openTerminal(accounts.pinContext()!, {
    workspaceId: "ws-term-7",
    cwd: "/workspace/repo",
  }); // daemon-sess-7
  nextCloseReturnsGeneric404 = true;
  await assert.rejects(
    () => route404Session.closeSession!(),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "not_found",
  );
  assert.equal(daemonSessions.get("daemon-sess-7")?.closed, false);
  assert.equal(adapter.getPendingTerminalCloseCount(), 1);
  for (let i = 0; i < 40 && adapter.getPendingTerminalCloseCount() > 0; i += 1) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(adapter.getPendingTerminalCloseCount(), 0);
  assert.equal(daemonSessions.get("daemon-sess-7")?.closed, true);

  // 1h. Mismatched closed session response MUST NOT clear retained cleanup; retry recovers on matching confirmation.
  const mismatchedSession = await adapter.openTerminal(accounts.pinContext()!, {
    workspaceId: "ws-term-7",
    cwd: "/workspace/repo",
  }); // daemon-sess-8
  nextCloseReturnsMismatchedSession = true;
  await assert.rejects(
    () => mismatchedSession.closeSession!(),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "terminal_close_incomplete",
  );
  assert.equal(daemonSessions.get("daemon-sess-8")?.closed, false);
  assert.equal(adapter.getPendingTerminalCloseCount(), 1);
  for (let i = 0; i < 40 && adapter.getPendingTerminalCloseCount() > 0; i += 1) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(adapter.getPendingTerminalCloseCount(), 0);
  assert.equal(daemonSessions.get("daemon-sess-8")?.closed, true);

  // 2. Real LocalDaemonServer witness when OS sandbox binary is available.
  if (detectOsTerminalSandboxBinary()) {
    const tmpRoot = await mkdtemp(join(tmpdir(), "cs-daemon-term-close-"));
    t.after(() => rm(tmpRoot, { recursive: true, force: true }));
    const wsRoot = join(tmpRoot, "workspace");
    const daemonHome = join(tmpRoot, "daemon-home");
    await mkdir(wsRoot, { recursive: true });
    const daemon = new LocalDaemonServer({
      daemonHome,
      transport: "loopback",
      port: 0,
      workspaceRoots: [wsRoot],
      allowTerminal: true,
      terminalShellExecutable: "/bin/sh",
    });
    t.after(() => daemon.close());
    await daemon.start();
    const rawClient = await LocalDaemonClient.connectFromHome(daemonHome);
    const liveAdapter = new LocalDaemonAdapter({
      rpcCaller: {
        call: (method, params, signal) => rawClient.call(method as never, params, signal),
      },
    });
    accounts.setActiveWorkspace("ws-live-1");
    await liveAdapter.connect(accounts.pinContext()!);
    const liveController = new ThreadTerminalSessionController(liveAdapter, () => accounts.pinContext(), {
      workspaceId: "ws-live-1",
      threadId: "thr-live-1",
      localHostDeviceId: "dev-local-1",
      threadHostDeviceId: "dev-local-1",
    });
    assert.equal(await liveController.openTab(wsRoot), true);
    const liveSessionId = liveController.getSnapshot().tabs[0]!.session.sessionId;
    accounts.setActiveWorkspace("ws-live-2");
    await liveController.dispose();
    const daemonPoll = await rawClient.call<{ readonly closed: boolean }>("daemon.terminal.poll", {
      workspaceId: "ws-live-1",
      sessionId: liveSessionId,
      afterCursor: 0,
    });
    assert.equal(daemonPoll.closed, true);
  }
});
