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
