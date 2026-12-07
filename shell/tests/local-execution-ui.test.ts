import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { LocalDaemonServer, detectOsTerminalSandboxBinary } from "../../src/daemon/index.ts";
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
import type { EnvironmentCapabilities, GoTrueAuthPort, ShellSessionTokens } from "../packages/contracts/src/index.ts";
import {
  hasAnyLocalExecutionCapability,
  visibleLocalExecutionTabs,
} from "../apps/web/src/components/local-execution-model.ts";
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

const execFileAsync = promisify(execFile);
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
        accessToken: fakeJwt({ sub: "00000000-0000-4000-8000-000000000002", session_id: "b2-sess" }),
        refreshToken: "b2-refresh-secret",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: "00000000-0000-4000-8000-000000000002", email: "bob@example.test", displayName: "Bob" },
      };
      return tokens;
    },
    async verifyUser() {
      return { id: "00000000-0000-4000-8000-000000000002", email: "bob@example.test", displayName: "Bob" };
    },
    async refreshSession(rt) {
      return {
        accessToken: fakeJwt({ sub: "00000000-0000-4000-8000-000000000002", session_id: "b2-sess-2" }),
        refreshToken: `${rt}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: "00000000-0000-4000-8000-000000000002", email: "bob@example.test", displayName: "Bob" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
}

async function initTempGitRepo(repoDir: string): Promise<void> {
  await mkdir(repoDir, { recursive: true });
  await execFileAsync("git", ["init", "-b", "main"], { cwd: repoDir });
  await execFileAsync("git", ["config", "user.email", "test@commonswarm.test"], { cwd: repoDir });
  await execFileAsync("git", ["config", "user.name", "CommonSwarm Test"], { cwd: repoDir });
  await writeFile(join(repoDir, "app.txt"), "alpha\nbeta\n", "utf8");
  await execFileAsync("git", ["add", "app.txt"], { cwd: repoDir });
  await execFileAsync("git", ["commit", "-m", "initial"], { cwd: repoDir });
}

test("Phase B2 capability gating keeps pure cloud Web/Mobile free of local panes and reveals tabs strictly by daemon capabilities", () => {
  const pureCloud: EnvironmentCapabilities = {
    supportsCloudWorkspaces: true,
    supportsRealtimeSignals: true,
    supportsLocalWorktrees: false,
    supportsInlineDiffs: false,
    supportsTerminal: false,
    supportsAcpProviders: false,
  };
  assert.equal(hasAnyLocalExecutionCapability(pureCloud), false);
  assert.deepEqual(visibleLocalExecutionTabs(pureCloud), []);

  const daemonNoTerminal: EnvironmentCapabilities = {
    supportsCloudWorkspaces: true,
    supportsRealtimeSignals: false,
    supportsLocalWorktrees: true,
    supportsInlineDiffs: true,
    supportsTerminal: false,
    supportsAcpProviders: true,
  };
  assert.equal(hasAnyLocalExecutionCapability(daemonNoTerminal), true);
  assert.deepEqual(visibleLocalExecutionTabs(daemonNoTerminal), ["runs", "worktrees", "diffs"]);

  const daemonFull: EnvironmentCapabilities = {
    ...daemonNoTerminal,
    supportsTerminal: true,
  };
  assert.deepEqual(visibleLocalExecutionTabs(daemonFull), ["runs", "worktrees", "diffs", "terminal"]);
});

test("Phase B2 end-to-end local + cloud thread execution over live LocalDaemonServer + LocalDaemonAdapter with F-05 fencing", async (t) => {
  const rootTmp = await mkdtemp(join(tmpdir(), "commonswarm-shell-b2-"));
  t.after(() => rm(rootTmp, { recursive: true, force: true }));

  const daemonHome = join(rootTmp, "daemon");
  const wsRoot = join(rootTmp, "ws");
  const repoDir = join(wsRoot, "repo");
  await initTempGitRepo(repoDir);
  await writeFile(join(repoDir, "app.txt"), "alpha\nbeta-edited\ngamma\n", "utf8");

  const daemon = new LocalDaemonServer({
    daemonHome,
    transport: "loopback",
    port: 0,
    workspaceRoots: [wsRoot],
    allowTerminal: true,
    terminalShellExecutable: "/bin/sh",
    executor: async ({ provider, prompt }) => ({ summary: `${provider}:ok:${prompt}` }),
    cloudDelegate: {
      async read(_ctx, req) {
        if (req.resource === "conversations") {
          // The server's row shape: a channel is a conversation whose id is the channel's id.
          return { conversations: [{ conversation_id: "10000000-0000-4000-8000-0000000000b2", kind: "public_channel", channel_id: "10000000-0000-4000-8000-0000000000b2", slug: "engineering", archived_at: null, joined: true, members: [], unread_count: 0 }] };
        }
        if (req.resource === "household" && req.payload?.tool === "todo_list") {
          return { todos: [{ todo_id: "todo-b2", title: "Ship B2", kind: "task", state: "open", version: 1 }] };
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

  // Pre-connect capabilities fail closed so local panes never appear before authenticated discovery.
  assert.equal(hasAnyLocalExecutionCapability(adapter.getCapabilities()), false);

  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: createTestGoTrue(),
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: ["https://commonswarm.com/auth/callback"],
  });
  t.after(() => accounts.destroy());

  await accounts.commitSignedInSession({
    accessToken: fakeJwt({ sub: "00000000-0000-4000-8000-000000000002", session_id: "s-b2" }),
    refreshToken: "rt-b2",
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: "00000000-0000-4000-8000-000000000002", email: "bob@example.test", displayName: "Bob" },
  });

  const connection = new ShellConnectionManager({ transport: adapter });
  const controller = new WorkspaceController({ accounts, connection });
  t.after(() => controller.destroy());

  // Connect discovers full Phase B2 capabilities dynamically.
  const hostSandbox = detectOsTerminalSandboxBinary();
  await adapter.connect(accounts.pinContext()!);
  assert.deepEqual(
    visibleLocalExecutionTabs(adapter.getCapabilities()),
    hostSandbox ? ["runs", "worktrees", "diffs", "terminal"] : ["runs", "worktrees", "diffs"],
  );

  // 1. Cloud state hydrates cleanly through unmodified Phase A WorkspaceController.
  await controller.selectWorkspace("ws-b2");
  const state = controller.getState();
  assert.equal(state.channels[0]?.name, "engineering");
  assert.equal(state.todos[0]?.title, "Ship B2");

  const pinned = accounts.pinContext()!;

  // 2. Local ACP run execution
  const run = await adapter.startRun(pinned, {
    workspaceId: "ws-b2",
    threadId: "thread-b2",
    provider: "claude",
    cwd: repoDir,
    prompt: "inspect diff",
  });
  assert.equal(run.provider, "claude");

  // 3. Confined Git worktree create -> list -> remove
  const wtPath = join(wsRoot, "wt-b2-pane");
  const wt = await adapter.createWorktree(pinned, {
    workspaceId: "ws-b2",
    repoRoot: repoDir,
    worktreePath: wtPath,
    branch: "feat/b2-pane",
  });
  assert.equal(wt.branch, "feat/b2-pane");
  const wts = await adapter.listWorktrees(pinned, { workspaceId: "ws-b2", repoRoot: repoDir });
  assert.equal(wts.length, 2);
  const removed = await adapter.removeWorktree(pinned, {
    workspaceId: "ws-b2",
    repoRoot: repoDir,
    worktreePath: wtPath,
  });
  assert.equal(removed.removed, true);

  // 4. Structured inline diff
  const diff = await adapter.readDiff(pinned, { workspaceId: "ws-b2", cwd: repoDir, baseRef: "HEAD" });
  assert.equal(diff.files.length, 1);
  assert.equal(diff.totalAdditions, 2);
  assert.equal(diff.totalDeletions, 1);

  // 5. OS-sandboxed terminal open -> write -> poll -> close (or fail-closed when host lacks OS sandbox binary)
  if (hostSandbox) {
    const term = await adapter.openTerminal(pinned, { workspaceId: "ws-b2", cwd: repoDir });
    await adapter.writeTerminal(pinned, {
      workspaceId: "ws-b2",
      sessionId: term.sessionId,
      data: "echo HELLO_B2_PANE\n",
    });
    let out = "";
    let cursor = 0;
    for (let i = 0; i < 40 && !out.includes("HELLO_B2_PANE"); i += 1) {
      const polled = await adapter.pollTerminal(pinned, {
        workspaceId: "ws-b2",
        sessionId: term.sessionId,
        afterCursor: cursor,
      });
      cursor = polled.cursor;
      out += polled.chunks.map((c) => c.text).join("");
      if (!out.includes("HELLO_B2_PANE")) {
        await new Promise((r) => setTimeout(r, 30));
      }
    }
    assert.ok(out.includes("HELLO_B2_PANE"), `Expected terminal output, got: ${out}`);
    const closedTerm = await adapter.closeTerminal(pinned, { workspaceId: "ws-b2", sessionId: term.sessionId });
    assert.equal(closedTerm.closed, true);
  } else {
    await assert.rejects(
      () => adapter.openTerminal(pinned, { workspaceId: "ws-b2", cwd: repoDir }),
      (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "sandbox_unavailable",
    );
  }

  // 6. F-05 fence: switching workspace immediately blocks stale worktree/diff/terminal calls
  accounts.setActiveWorkspace("ws-other");
  await assert.rejects(
    () => adapter.listWorktrees(pinned, { workspaceId: "ws-b2", repoRoot: repoDir }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "stale_context",
  );
  await assert.rejects(
    () => adapter.readDiff(pinned, { workspaceId: "ws-b2", cwd: repoDir }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "stale_context",
  );
  await assert.rejects(
    () => adapter.openTerminal(pinned, { workspaceId: "ws-b2", cwd: repoDir }),
    (err: unknown) => err instanceof LocalDaemonAdapterError && err.code === "stale_context",
  );

  // 7. Trademark hygiene stays 100% green across shell/
  const hygiene = checkShellTrademarkHygiene(SHELL_ROOT);
  assert.equal(hygiene.ok, true, `Hygiene violations: ${JSON.stringify(hygiene.violations)}`);
});
