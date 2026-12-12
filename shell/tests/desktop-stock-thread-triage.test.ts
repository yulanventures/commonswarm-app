import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { once } from "node:events";
import test, { type TestContext } from "node:test";

import type { WebSocket, WebSocketServer } from "../apps/desktop/node_modules/@types/ws/index.d.ts";
import { deriveDesktopReadinessProof } from "../../src/host/engine-adapter/embedded-launcher.ts";
import { stockCommand, stockCommandCanRun } from "../../src/host/broker/stock-commands.ts";
import {
  cleanStockValue,
  scopedStreamItem,
  scopedThread,
  stockDisposition,
  type StockBinding,
} from "../../src/host/broker/stock-scope.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import type { StockSocketEvent } from "../../src/host/broker/stock-engine-bridge.ts";
import {
  StockEngineBridge,
  type StockEngineLease,
} from "../apps/desktop/src/stock-engine-bridge.ts";
import { createStockPreloadApi } from "../apps/desktop/src/preload.ts";
import { DESKTOP_STOCK_CHANNELS, DESKTOP_STOCK_EVENT } from "../apps/desktop/src/constants.ts";
import {
  OrchestrationV2ShellHttpSnapshot,
  OrchestrationV2ShellStreamItem,
  OrchestrationV2ThreadBoundedSnapshot,
  OrchestrationV2ThreadStreamItem,
} from "../packages/upstream-orchestration/src/generated/contracts/orchestrationV2.ts";

const require = createRequire(new URL("../apps/desktop/package.json", import.meta.url));
const { WebSocketServer: Server } = require("ws") as { WebSocketServer: typeof WebSocketServer };
const upstreamRequire = createRequire(new URL("../packages/upstream-orchestration/package.json", import.meta.url));
const { decodeUnknownSync } = await import(upstreamRequire.resolve("effect/Schema"));

const token = "triage-engine-bearer-canary-unique";
const cookie = "triage-engine-cookie-canary-unique";
const proofSecret = "triage-engine-readiness-canary-unique";
const engineEnvironmentId = "0fe0a0b8-fa1b-4df7-93e7-6c10d01ffc4e";
const root = "app://commonswarm";
const threadA = "thread:project:11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222";
const foreignThread = "thread:project:11111111-1111-4111-8111-111111111111:33333333-3333-4333-8333-333333333333";
const projectA = "project-a";
const foreignProject = "project-b";
const date = "2026-12-08T00:00:00Z";
const snoozeTarget = "2026-12-10T18:30:00.000Z";
const pinnedAt = "2026-12-08T01:00:00Z";
const snoozedAt = "2026-12-08T02:00:00Z";
const unsettledAt = "2026-12-08T03:00:00Z";
const autoSettleDisabledAt = "2026-12-08T04:00:00Z";
const settledAt = "2026-12-08T05:00:00Z";

const baseScope: StockBinding = {
  ownerId: "owner",
  workspaceId: "workspace-a",
  seatId: "seat-a",
  projectId: projectA,
  threadId: threadA,
  engineId: "local",
  deviceId: "device-a",
  deviceGeneration: 1,
  bindingId: "binding-a",
  epoch: 1,
  role: "owner",
  canWrite: true,
  runtimeCeiling: "approval-required",
  provider: "codex",
};

const triageThreadRow = {
  createdBy: "user",
  creationSource: "web",
  id: threadA,
  projectId: projectA,
  title: "Authorized triage thread",
  providerInstanceId: "codex",
  modelSelection: { instanceId: "codex", model: "gpt-5.4" },
  runtimeMode: "approval-required",
  interactionMode: "default",
  branch: null,
  worktreePath: null,
  activeProviderThreadId: null,
  latestRunId: null,
  activeRunId: null,
  status: "idle",
  latestUserMessageAt: null,
  hasActionableProposedPlan: false,
  providerInstanceHistory: [],
  itemCount: 0,
  visibleItemCount: 0,
  createdAt: date,
  updatedAt: date,
  archivedAt: null,
  settledOverride: "active",
  settledAt: null,
  unsettledAt,
  snoozedUntil: snoozeTarget,
  snoozedAt,
  pinnedAt,
  pinOrderKey: "0m",
  autoSettleDisabledAt,
  lastVisitedAt: date,
  goal: {
    objective: "Ship thread triage support",
    status: "active",
    tokensUsed: 1200,
    tokenBudget: 50000,
    checks: 2,
    extraSecretField: token,
  },
  deletedAt: null,
  lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: threadA },
  forkedFrom: null,
};

const foreignThreadRow = {
  ...triageThreadRow,
  id: foreignThread,
  title: "Foreign thread secret title",
};

const ADMITTED_TRIAGE_COMMANDS = [
  {
    name: "thread.pin (without orderKey)",
    input: {
      type: "thread.pin",
      commandId: "cmd-pin-1",
      threadId: threadA,
      pinOrderKey: "smuggled",
      extra: "strip-me",
    },
    expected: {
      type: "thread.pin",
      commandId: "cmd-pin-1",
      threadId: threadA,
    },
  },
  {
    name: "thread.pin (with orderKey)",
    input: {
      type: "thread.pin",
      commandId: "cmd-pin-2",
      threadId: threadA,
      orderKey: "0m",
      pinOrderKey: "smuggled",
      unknown: true,
    },
    expected: {
      type: "thread.pin",
      commandId: "cmd-pin-2",
      threadId: threadA,
      orderKey: "0m",
    },
  },
  {
    name: "thread.unpin",
    input: {
      type: "thread.unpin",
      commandId: "cmd-unpin-1",
      threadId: threadA,
      extra: 42,
    },
    expected: {
      type: "thread.unpin",
      commandId: "cmd-unpin-1",
      threadId: threadA,
    },
  },
  {
    name: "thread.settle",
    input: {
      type: "thread.settle",
      commandId: "cmd-settle-1",
      threadId: threadA,
      expectedLatestRunId: "run-foreign",
      settledAt: date,
      extra: "nope",
    },
    expected: {
      type: "thread.settle",
      commandId: "cmd-settle-1",
      threadId: threadA,
    },
  },
  {
    name: "thread.unsettle (no restoreUnsettledAt)",
    input: {
      type: "thread.unsettle",
      commandId: "cmd-unsettle-1",
      threadId: threadA,
      reason: "user",
      extra: "strip",
    },
    expected: {
      type: "thread.unsettle",
      commandId: "cmd-unsettle-1",
      threadId: threadA,
      reason: "user",
    },
  },
  {
    name: "thread.unsettle (null restoreUnsettledAt)",
    input: {
      type: "thread.unsettle",
      commandId: "cmd-unsettle-2",
      threadId: threadA,
      reason: "user",
      restoreUnsettledAt: null,
      extra: "strip",
    },
    expected: {
      type: "thread.unsettle",
      commandId: "cmd-unsettle-2",
      threadId: threadA,
      reason: "user",
      restoreUnsettledAt: null,
    },
  },
  {
    name: "thread.unsettle (ISO restoreUnsettledAt)",
    input: {
      type: "thread.unsettle",
      commandId: "cmd-unsettle-3",
      threadId: threadA,
      reason: "user",
      restoreUnsettledAt: unsettledAt,
      extra: "strip",
    },
    expected: {
      type: "thread.unsettle",
      commandId: "cmd-unsettle-3",
      threadId: threadA,
      reason: "user",
      restoreUnsettledAt: unsettledAt,
    },
  },
  {
    name: "thread.snooze",
    input: {
      type: "thread.snooze",
      commandId: "cmd-snooze-1",
      threadId: threadA,
      snoozedUntil: snoozeTarget,
      extra: "strip",
    },
    expected: {
      type: "thread.snooze",
      commandId: "cmd-snooze-1",
      threadId: threadA,
      snoozedUntil: snoozeTarget,
    },
  },
  {
    name: "thread.unsnooze",
    input: {
      type: "thread.unsnooze",
      commandId: "cmd-unsnooze-1",
      threadId: threadA,
      reason: "user",
      extra: "strip",
    },
    expected: {
      type: "thread.unsnooze",
      commandId: "cmd-unsnooze-1",
      threadId: threadA,
      reason: "user",
    },
  },
  {
    name: "thread.auto-settle.set (false)",
    input: {
      type: "thread.auto-settle.set",
      commandId: "cmd-auto-1",
      threadId: threadA,
      enabled: false,
      extra: "strip",
    },
    expected: {
      type: "thread.auto-settle.set",
      commandId: "cmd-auto-1",
      threadId: threadA,
      enabled: false,
    },
  },
  {
    name: "thread.auto-settle.set (true)",
    input: {
      type: "thread.auto-settle.set",
      commandId: "cmd-auto-2",
      threadId: threadA,
      enabled: true,
      extra: "strip",
    },
    expected: {
      type: "thread.auto-settle.set",
      commandId: "cmd-auto-2",
      threadId: threadA,
      enabled: true,
    },
  },
  {
    name: "thread.mark-unread",
    input: {
      type: "thread.mark-unread",
      commandId: "cmd-unread-1",
      threadId: threadA,
      extra: "strip",
    },
    expected: {
      type: "thread.mark-unread",
      commandId: "cmd-unread-1",
      threadId: threadA,
    },
  },
  {
    name: "thread.archive",
    input: {
      type: "thread.archive",
      commandId: "cmd-archive-1",
      threadId: threadA,
    },
    expected: {
      type: "thread.archive",
      commandId: "cmd-archive-1",
      threadId: threadA,
    },
  },
  {
    name: "thread.unarchive",
    input: {
      type: "thread.unarchive",
      commandId: "cmd-unarchive-1",
      threadId: threadA,
    },
    expected: {
      type: "thread.unarchive",
      commandId: "cmd-unarchive-1",
      threadId: threadA,
    },
  },
] as const;

const ADMITTED_TRIAGE_EVENTS = [
  "thread.archived",
  "thread.unarchived",
  "thread.pinned",
  "thread.unpinned",
  "thread.settled",
  "thread.unsettled",
  "thread.snoozed",
  "thread.unsnoozed",
  "thread.auto-settle-set",
  "thread.marked-unread",
] as const;

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

async function startMockEngine(
  t: TestContext,
  options: {
    capabilities?: Record<string, unknown>;
    onSubscribe?: (
      request: { id: string | number; tag: string; payload: unknown },
      push: (values: unknown[]) => void,
    ) => boolean;
  } = {},
) {
  const engineCapabilities = options.capabilities ?? {
    threadStop: true,
    threadPinning: true,
    threadAutoSettleOptOut: true,
    threadPinReorder: true,
    threadActiveReorder: true,
    threadTitleRegeneration: true,
  };
  const projects = [
    { id: projectA, title: "Allowed project", defaultModelSelection: null, createdAt: date, updatedAt: date },
  ];
  const shellSnapshot = {
    schemaVersion: 2,
    snapshotSequence: 10,
    projects,
    threads: [triageThreadRow, foreignThreadRow],
    archivedThreads: [],
  };
  const boundedProjection = {
    snapshotSequence: 10,
    projection: {
      thread: triageThreadRow,
      runs: [],
      attempts: [],
      nodes: [],
      subagents: [],
      providerSessions: [],
      providerThreads: [],
      providerTurns: [],
      runtimeRequests: [],
      messages: [],
      plans: [],
      turnItems: [],
      checkpointScopes: [],
      checkpoints: [],
      contextHandoffs: [],
      contextTransfers: [],
      visibleTurnItems: [],
      updatedAt: date,
    },
    historyCursor: null,
    hasMoreHistory: false,
    latestLocalTurnOrdinal: null,
  };

  const server = createServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    if (url.pathname.endsWith("/desktop-readiness")) {
      res.end(deriveDesktopReadinessProof(proofSecret, url.searchParams.get("challenge")!));
      return;
    }
    res.setHeader("content-type", "application/json");
    res.setHeader("set-cookie", `engine=${cookie}; HttpOnly`);
    if (url.pathname === "/api/auth/session") {
      res.end(JSON.stringify({ authenticated: true, permissions: ["orchestration:read", "orchestration:operate"] }));
      return;
    }
    if (url.pathname.endsWith("/environment")) {
      res.end(JSON.stringify({
        environmentId: engineEnvironmentId,
        orchestrationProtocolVersion: 2,
        serverVersion: "1.0.0",
        platform: { os: "darwin", arch: "arm64" },
        capabilities: engineCapabilities,
      }));
      return;
    }
    if (url.pathname === "/api/orchestration/shell") {
      res.end(JSON.stringify(shellSnapshot));
      return;
    }
    res.end(JSON.stringify(boundedProjection));
  });

  const ws = new Server({ noServer: true });
  let upstream: WebSocket | undefined;
  const requests: Array<{ id: string | number; tag: string; payload: unknown }> = [];
  const waiting = new Map<string, ReturnType<typeof deferred<void>>>();
  const wireKey = (id: string | number) => `${typeof id}:${id}`;

  server.on("upgrade", (req, socket, head) => {
    ws.handleUpgrade(req, socket, head, (connection) => {
      upstream = connection;
      connection.on("message", (bytes) => {
        const request = JSON.parse(bytes.toString());
        if (request._tag !== "Request") return;
        requests.push(request);
        waiting.get(wireKey(request.id))?.resolve(undefined);
        if (request.tag === "server.getConfig") {
          connection.send(JSON.stringify({
            _tag: "Exit",
            requestId: request.id,
            exit: {
              _tag: "Success",
              value: {
                environment: {
                  environmentId: engineEnvironmentId,
                  label: "Local",
                  serverVersion: "1.0.0",
                  platform: { os: "darwin", arch: "arm64" },
                  orchestrationProtocolVersion: 2,
                  capabilities: engineCapabilities,
                },
                providers: [],
                settings: {},
              },
            },
          }));
        } else if (options.onSubscribe && options.onSubscribe(request, (values) => {
          connection.send(JSON.stringify({ _tag: "Chunk", requestId: request.id, values }));
        })) {
          // Handled by subscription callback.
        }
      });
    });
  });

  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address !== "string");
  t.after(() => {
    upstream?.terminate();
    ws.close();
    server.closeAllConnections();
    server.close();
  });

  const lease: StockEngineLease = {
    port: address.port,
    generation: 1,
    token,
    readinessSecret: proofSecret,
    expiresAt: Date.now() + 600_000,
    engineEnvironmentId,
  };

  return {
    lease,
    requests,
    sendChunk: async (requestId: string | number, values: unknown[]) => {
      const key = wireKey(requestId);
      if (!requests.some((request) => wireKey(request.id) === key)) {
        const ready = deferred();
        waiting.set(key, ready);
        await ready.promise;
        waiting.delete(key);
      }
      upstream?.send(JSON.stringify({ _tag: "Chunk", requestId, values }));
    },
  };
}

function createBridgeHarness(
  t: TestContext,
  lease: StockEngineLease,
  scopeOverrides: Partial<StockBinding> = {},
) {
  const dispatched: Array<{ scope: StockBinding; command: Record<string, unknown> }> = [];
  const scope: StockBinding = { ...baseScope, ...scopeOverrides };
  const frame = { url: root + "/index.html" };
  const window = { mainFrame: frame, send() {} };
  const sender = { sender: window, senderFrame: frame };
  const events: StockSocketEvent[] = [];
  const listeners = new Set<(_event: unknown, data: unknown) => void>();

  const context = (): PinnedAccountContext => ({
    loginId: "login-a",
    workspaceId: "workspace-a",
    viewGeneration: 1,
    userId: "owner",
    isCurrent: () => true,
  });

  const bridge = new StockEngineBridge({
    getWindow: () => window,
    getContext: context,
    getLease: () => lease,
    origins: new Set([root]),
    resolveBinding: async (_ctx, thread) => (thread === scope.threadId ? scope : null),
    dispatchCommand: async (dispatchScope, command) => {
      dispatched.push({ scope: dispatchScope, command });
      return { sequence: dispatched.length };
    },
    send: (_window, event) => {
      events.push(event);
      for (const listener of listeners) listener({}, event);
    },
  });
  t.after(() => bridge.clear());

  const ipc = createStockPreloadApi({
    invoke: async (channel, payload) => {
      const pair = Object.entries(DESKTOP_STOCK_CHANNELS).find(([, name]) => name === channel);
      assert(pair);
      return bridge.invoke(pair[0] as keyof typeof DESKTOP_STOCK_CHANNELS, sender, payload);
    },
    on: (channel, listener) => {
      assert.equal(channel, DESKTOP_STOCK_EVENT);
      listeners.add(listener);
    },
    removeListener: (_channel, listener) => {
      listeners.delete(listener);
    },
  });

  const waitForEvent = async (predicate: (event: StockSocketEvent) => boolean): Promise<StockSocketEvent> => {
    const existing = events.find(predicate);
    if (existing) return existing;
    const ready = deferred<StockSocketEvent>();
    const remove = ipc.onEvent((value) => {
      const ev = value as StockSocketEvent;
      if (predicate(ev)) {
        remove();
        ready.resolve(ev);
      }
    });
    return ready.promise;
  };

  const registerAndOpen = async () => {
    const reg = await ipc.register({ threadId: threadA, seatId: "seat-a" }) as {
      ok: boolean;
      data: { reference: string; environmentId: string };
    };
    assert.equal(reg.ok, true);
    const openRes = await ipc.open({ reference: reg.data.reference, id: "socket", path: "ws", headers: [] }) as {
      ok: boolean;
    };
    assert.equal(openRes.ok, true);
    await waitForEvent((ev) => ev.kind === "open");
    return reg.data;
  };

  let nextId = 1;
  const sendRpc = async (reference: string, tag: string, payload: unknown) => {
    const id = String(nextId++);
    const sendRes = await ipc.send({
      reference,
      id: "socket",
      frame: JSON.stringify({ _tag: "Request", id, tag, payload, headers: [] }),
    }) as { ok: boolean };
    assert.equal(sendRes.ok, true);
    return id;
  };

  const waitReply = async (id: string) => {
    const ev = await waitForEvent((item) => item.kind === "message" && JSON.parse(item.frame!).requestId === id);
    return JSON.parse(ev.frame!) as {
      _tag: string;
      requestId: string;
      exit?: { _tag: string; value?: unknown };
      values?: unknown[];
    };
  };

  const httpJson = async (reference: string, path: string) => {
    const res = await ipc.http({
      reference,
      id: `http-${nextId++}`,
      segments: path.slice(1).split("/"),
      method: "GET",
    }) as { ok: boolean; data: { status: number; body: string } };
    assert.equal(res.ok, true);
    assert.equal(res.data.status, 200);
    return JSON.parse(res.data.body) as Record<string, unknown>;
  };

  return { dispatched, registerAndOpen, sendRpc, waitReply, httpJson };
}

test("stock protocol inventory classifies the admitted triage and archive commands/events while holding destructive commands unavailable", () => {
  const admittedCommands = [
    "thread.pin",
    "thread.unpin",
    "thread.settle",
    "thread.unsettle",
    "thread.snooze",
    "thread.unsnooze",
    "thread.auto-settle.set",
    "thread.mark-unread",
    "thread.archive",
    "thread.unarchive",
  ];
  for (const cmd of admittedCommands) {
    assert.equal(stockDisposition("event", `orchestrationV2.ts:${cmd}`), "scoped_write", `expected ${cmd} to be scoped_write`);
  }
  for (const ev of ADMITTED_TRIAGE_EVENTS) {
    assert.equal(stockDisposition("event", `orchestrationV2.ts:${ev}`), "scoped_stream", `expected ${ev} to be scoped_stream`);
  }

  const heldUnavailable = [
    "thread.deleted",
    "thread.workspace.move",
    "thread.title.regeneration.complete",
    "thread.auto-settle",
  ];
  for (const item of heldUnavailable) {
    assert.equal(stockDisposition("event", `orchestrationV2.ts:${item}`), "unavailable", `expected ${item} to remain unavailable`);
  }
});

test("stockCommand sanitizes all 8 triage commands, rejects malformed/foreign/held inputs, and stockCommandCanRun is false", () => {
  for (const entry of ADMITTED_TRIAGE_COMMANDS) {
    const sanitized = stockCommand(entry.input, threadA, "approval-required", () => false);
    assert.deepEqual(sanitized, entry.expected, `failed for ${entry.name}`);
    assert.equal(stockCommandCanRun(sanitized!), false, `stockCommandCanRun must be false for ${entry.name}`);

    const foreign = stockCommand({ ...entry.input, threadId: foreignThread }, threadA, "approval-required", () => false);
    assert.equal(foreign, null, `foreign threadId must be rejected for ${entry.name}`);
  }

  const invalidCases: Array<[string, Record<string, unknown>]> = [
    ["snooze missing snoozedUntil", { type: "thread.snooze", commandId: "c1", threadId: threadA }],
    ["snooze non-ISO date", { type: "thread.snooze", commandId: "c1", threadId: threadA, snoozedUntil: "tomorrow" }],
    ["snooze date-only", { type: "thread.snooze", commandId: "c1", threadId: threadA, snoozedUntil: "2026-12-10" }],
    ["snooze numeric string", { type: "thread.snooze", commandId: "c1", threadId: threadA, snoozedUntil: "12345" }],
    ["snooze invalid month", { type: "thread.snooze", commandId: "c1", threadId: threadA, snoozedUntil: "2026-13-01T00:00:00Z" }],
    ["snooze missing tz", { type: "thread.snooze", commandId: "c1", threadId: threadA, snoozedUntil: "2026-12-10T10:00:00" }],
    ["snooze oversized", { type: "thread.snooze", commandId: "c1", threadId: threadA, snoozedUntil: "2026-12-10T10:00:00.12345678901234567890Z" }],
    ["snooze non-string", { type: "thread.snooze", commandId: "c1", threadId: threadA, snoozedUntil: 1700000000 }],
    ["auto-settle missing enabled", { type: "thread.auto-settle.set", commandId: "c1", threadId: threadA }],
    ["auto-settle string enabled", { type: "thread.auto-settle.set", commandId: "c1", threadId: threadA, enabled: "true" }],
    ["auto-settle number enabled", { type: "thread.auto-settle.set", commandId: "c1", threadId: threadA, enabled: 1 }],
    ["auto-settle null enabled", { type: "thread.auto-settle.set", commandId: "c1", threadId: threadA, enabled: null }],
    ["pin empty orderKey", { type: "thread.pin", commandId: "c1", threadId: threadA, orderKey: "" }],
    ["pin whitespace orderKey", { type: "thread.pin", commandId: "c1", threadId: threadA, orderKey: "  " }],
    ["pin bad chars orderKey", { type: "thread.pin", commandId: "c1", threadId: threadA, orderKey: "../bad!" }],
    ["pin oversized orderKey", { type: "thread.pin", commandId: "c1", threadId: threadA, orderKey: "a".repeat(129) }],
    ["pin null orderKey", { type: "thread.pin", commandId: "c1", threadId: threadA, orderKey: null }],
    ["unsettle missing reason", { type: "thread.unsettle", commandId: "c1", threadId: threadA }],
    ["unsettle wrong reason", { type: "thread.unsettle", commandId: "c1", threadId: threadA, reason: "auto" }],
    ["unsettle invalid restoreUnsettledAt", { type: "thread.unsettle", commandId: "c1", threadId: threadA, reason: "user", restoreUnsettledAt: "not-iso" }],
    ["unsnooze missing reason", { type: "thread.unsnooze", commandId: "c1", threadId: threadA }],
    ["unsnooze wrong reason", { type: "thread.unsnooze", commandId: "c1", threadId: threadA, reason: "timer" }],
    ["thread.delete on the bound thread", { type: "thread.delete", commandId: "c1", threadId: threadA }],
    ["thread.delete onlyIfUnused on the bound thread", { type: "thread.delete", commandId: "c1", threadId: threadA, onlyIfUnused: true }],
    ["thread.archive extra field", { type: "thread.archive", commandId: "c1", threadId: threadA, extra: "nope" }],
    ["thread.archive undefined extra field", { type: "thread.archive", commandId: "c1", threadId: threadA, extra: undefined }],
    ["thread.archive bad commandId", { type: "thread.archive", commandId: "../bad", threadId: threadA }],
    ["thread.unarchive extra field", { type: "thread.unarchive", commandId: "c1", threadId: threadA, extra: true }],
    ["thread.unarchive bad commandId", { type: "thread.unarchive", commandId: "", threadId: threadA }],
    ["held thread.workspace.move", { type: "thread.workspace.move", commandId: "c1", threadId: threadA, projectId: projectA, worktreePath: null, expectedProjectId: projectA, expectedWorktreePath: null }],
    ["thread.pin.reorder missing orderKey", { type: "thread.pin.reorder", commandId: "c1", threadId: threadA }],
    ["thread.active.reorder bad chars orderKey", { type: "thread.active.reorder", commandId: "c1", threadId: threadA, orderKey: "../m" }],
    ["held thread.auto-settle", { type: "thread.auto-settle", commandId: "c1", threadId: threadA, snapshotAt: date }],
    ["held thread.title.regeneration.complete", { type: "thread.title.regeneration.complete", commandId: "c1", threadId: threadA, requestId: "req-1" }],
    ["held regenerateTitle alone", { type: "thread.metadata.update", commandId: "c1", threadId: threadA, regenerateTitle: true }],
    ["held regenerateTitle with title", { type: "thread.metadata.update", commandId: "c1", threadId: threadA, title: "Valid title", regenerateTitle: true }],
  ];
  for (const [label, payload] of invalidCases) {
    assert.equal(stockCommand(payload, threadA, "approval-required", () => false), null, `expected rejection for ${label}`);
  }
});

test("StockEngineBridge admits all 8 triage commands for writable owner and refuses viewer, read-only, foreign, invalid, and held commands", async (t) => {
  const engine = await startMockEngine(t);

  // 1. Writable owner: all 8 commands admitted with exact sanitized payloads.
  const ownerHarness = createBridgeHarness(t, engine.lease, { role: "owner", canWrite: true });
  const { reference: ownerRef } = await ownerHarness.registerAndOpen();
  for (const entry of ADMITTED_TRIAGE_COMMANDS) {
    const before = ownerHarness.dispatched.length;
    const id = await ownerHarness.sendRpc(ownerRef, "orchestration.dispatchCommand", entry.input);
    const reply = await ownerHarness.waitReply(id);
    assert.equal(reply.exit?._tag, "Success", `expected owner dispatch success for ${entry.name}`);
    assert.equal(ownerHarness.dispatched.length, before + 1);
    assert.deepEqual(ownerHarness.dispatched.at(-1)?.command, entry.expected);
  }

  // Foreign threadId, invalid payloads, and held commands must all fail with zero engine dispatch.
  const ownerRefusedCases: Array<[string, Record<string, unknown>]> = [
    ...ADMITTED_TRIAGE_COMMANDS.map((entry): [string, Record<string, unknown>] => [
      `foreign ${entry.name}`,
      { ...entry.input, threadId: foreignThread },
    ]),
    ["invalid snoozedUntil", { type: "thread.snooze", commandId: "bad-1", threadId: threadA, snoozedUntil: "garbage" }],
    ["oversized snoozedUntil", { type: "thread.snooze", commandId: "bad-2", threadId: threadA, snoozedUntil: "2026-12-10T10:00:00.000000000000000000000000Z" }],
    ["invalid auto-settle.set", { type: "thread.auto-settle.set", commandId: "bad-3", threadId: threadA, enabled: "false" }],
    ["thread.delete on the bound thread", { type: "thread.delete", commandId: "bad-4", threadId: threadA }],
    ["thread.delete onlyIfUnused on the bound thread", { type: "thread.delete", commandId: "bad-4b", threadId: threadA, onlyIfUnused: true }],
    ["thread.archive extra field", { type: "thread.archive", commandId: "bad-5", threadId: threadA, extra: "smuggled" }],
    ["thread.unarchive extra field", { type: "thread.unarchive", commandId: "bad-5b", threadId: threadA, extra: 1 }],
    ["held thread.workspace.move", { type: "thread.workspace.move", commandId: "bad-6", threadId: threadA, projectId: projectA, worktreePath: null, expectedProjectId: projectA, expectedWorktreePath: null }],
    ["held regenerateTitle", { type: "thread.metadata.update", commandId: "bad-7", threadId: threadA, title: "Title", regenerateTitle: true }],
  ];
  const countBeforeRefused = ownerHarness.dispatched.length;
  for (const [label, payload] of ownerRefusedCases) {
    const id = await ownerHarness.sendRpc(ownerRef, "orchestration.dispatchCommand", payload);
    const reply = await ownerHarness.waitReply(id);
    assert.equal(reply.exit?._tag, "Failure", `expected Failure for ${label}`);
  }
  assert.equal(ownerHarness.dispatched.length, countBeforeRefused, "refused commands must never reach dispatchCommand");

  // 2. Viewer (both canWrite: false and defensively canWrite: true): zero dispatches.
  for (const canWrite of [false, true]) {
    const viewerHarness = createBridgeHarness(t, engine.lease, { role: "viewer", canWrite });
    const { reference: viewerRef } = await viewerHarness.registerAndOpen();
    for (const entry of ADMITTED_TRIAGE_COMMANDS) {
      const id = await viewerHarness.sendRpc(viewerRef, "orchestration.dispatchCommand", entry.input);
      const reply = await viewerHarness.waitReply(id);
      assert.equal(reply.exit?._tag, "Failure", `viewer (canWrite=${canWrite}) must be refused for ${entry.name}`);
    }
    assert.equal(viewerHarness.dispatched.length, 0);
  }

  // 3. Non-viewer with canWrite: false: zero dispatches.
  const readOnlyOwner = createBridgeHarness(t, engine.lease, { role: "owner", canWrite: false });
  const { reference: roRef } = await readOnlyOwner.registerAndOpen();
  for (const entry of ADMITTED_TRIAGE_COMMANDS) {
    const id = await readOnlyOwner.sendRpc(roRef, "orchestration.dispatchCommand", entry.input);
    const reply = await readOnlyOwner.waitReply(id);
    assert.equal(reply.exit?._tag, "Failure", `read-only owner must be refused for ${entry.name}`);
  }
  assert.equal(readOnlyOwner.dispatched.length, 0);
});

test("scopedThread, thread.patched, HTTP shell/bounded snapshots, and live triage stream events project triage timestamps and isolate foreign threads", async (t) => {
  const clean = (value: unknown) => cleanStockValue(value, baseScope, (text) => text.includes(token));

  // Direct scopedThread check
  const thread = scopedThread(triageThreadRow, baseScope, clean);
  assert(thread);
  assert.equal(thread.pinnedAt, pinnedAt);
  assert.equal(thread.pinOrderKey, "0m");
  assert.equal(thread.snoozedUntil, snoozeTarget);
  assert.equal(thread.snoozedAt, snoozedAt);
  assert.equal(thread.unsettledAt, unsettledAt);
  assert.equal(thread.autoSettleDisabledAt, autoSettleDisabledAt);
  assert.deepEqual(thread.goal, {
    objective: "Ship thread triage support",
    status: "active",
    tokensUsed: 1200,
    tokenBudget: 50000,
    checks: 2,
  });
  assert.equal(scopedThread(foreignThreadRow, baseScope, clean), null);

  // Direct thread.patched check (own vs foreign)
  const ownPatch = scopedStreamItem(
    "orchestration.subscribeShell",
    {
      kind: "thread.patched",
      sequence: 42,
      location: "active",
      threadId: threadA,
      patch: {
        pinnedAt,
        pinOrderKey: "0m",
        snoozedUntil: snoozeTarget,
        snoozedAt,
        unsettledAt,
        autoSettleDisabledAt,
        settledOverride: "settled",
        settledAt,
        goal: { objective: "Keep going", status: "paused", leaked: token },
        unknownField: "stripped",
      },
    },
    baseScope,
    clean,
    1,
  );
  assert(ownPatch);
  const decodedShellPatch = decodeUnknownSync(OrchestrationV2ShellStreamItem)(ownPatch);
  assert.equal(decodedShellPatch.kind, "thread.patched");
  assert.deepEqual((ownPatch.patch as Record<string, unknown>).pinnedAt, pinnedAt);
  assert.deepEqual((ownPatch.patch as Record<string, unknown>).pinOrderKey, "0m");
  assert.deepEqual((ownPatch.patch as Record<string, unknown>).snoozedUntil, snoozeTarget);
  assert.deepEqual((ownPatch.patch as Record<string, unknown>).snoozedAt, snoozedAt);
  assert.deepEqual((ownPatch.patch as Record<string, unknown>).unsettledAt, unsettledAt);
  assert.deepEqual((ownPatch.patch as Record<string, unknown>).autoSettleDisabledAt, autoSettleDisabledAt);
  assert.deepEqual((ownPatch.patch as Record<string, unknown>).goal, { objective: "Keep going", status: "paused" });
  assert.equal("unknownField" in (ownPatch.patch as Record<string, unknown>), false);

  const foreignPatch = scopedStreamItem(
    "orchestration.subscribeShell",
    {
      kind: "thread.patched",
      sequence: 43,
      location: "active",
      threadId: foreignThread,
      patch: { pinnedAt, snoozedUntil: snoozeTarget },
    },
    baseScope,
    clean,
    2,
  );
  assert.equal(foreignPatch, null, "foreign thread.patched must be dropped");

  // Direct live thread domain event checks for all 8 triage events + foreign/held rejections
  for (const eventType of ADMITTED_TRIAGE_EVENTS) {
    const admitted = scopedStreamItem(
      "orchestration.subscribeThread",
      {
        kind: "event",
        sequence: 50,
        event: {
          id: `evt-${eventType}`,
          threadId: threadA,
          occurredAt: date,
          type: eventType,
          payload: triageThreadRow,
        },
      },
      baseScope,
      clean,
      1,
    );
    assert(admitted, `expected ${eventType} to pass scopedStreamItem`);
    const decoded = decodeUnknownSync(OrchestrationV2ThreadStreamItem)(admitted);
    assert.equal(decoded.kind, "event");
    const payload = (admitted.event as Record<string, unknown>).payload as Record<string, unknown>;
    assert.equal(payload.pinnedAt, pinnedAt);
    assert.equal(payload.pinOrderKey, "0m");
    assert.equal(payload.snoozedUntil, snoozeTarget);
    assert.equal(payload.snoozedAt, snoozedAt);
    assert.equal(payload.unsettledAt, unsettledAt);
    assert.equal(payload.autoSettleDisabledAt, autoSettleDisabledAt);

    // Foreign envelope threadId
    assert.equal(
      scopedStreamItem(
        "orchestration.subscribeThread",
        {
          kind: "event",
          sequence: 51,
          event: { id: "evt-foreign-env", threadId: foreignThread, occurredAt: date, type: eventType, payload: foreignThreadRow },
        },
        baseScope,
        clean,
        2,
      ),
      null,
      `foreign envelope threadId must be dropped for ${eventType}`,
    );

    // Foreign payload threadId
    assert.equal(
      scopedStreamItem(
        "orchestration.subscribeThread",
        {
          kind: "event",
          sequence: 52,
          event: { id: "evt-foreign-payload", threadId: threadA, occurredAt: date, type: eventType, payload: foreignThreadRow },
        },
        baseScope,
        clean,
        3,
      ),
      null,
      `foreign payload threadId must be dropped for ${eventType}`,
    );

    // Foreign payload projectId
    assert.equal(
      scopedStreamItem(
        "orchestration.subscribeThread",
        {
          kind: "event",
          sequence: 53,
          event: {
            id: "evt-foreign-project",
            threadId: threadA,
            occurredAt: date,
            type: eventType,
            payload: { ...triageThreadRow, projectId: foreignProject },
          },
        },
        baseScope,
        clean,
        4,
      ),
      null,
      `foreign payload projectId must be dropped for ${eventType}`,
    );
  }

  // Held events must stay blocked
  for (const heldEvent of ["thread.deleted", "thread.tool-overrides-updated", "thread.guest-share-updated"]) {
    assert.equal(
      scopedStreamItem(
        "orchestration.subscribeThread",
        {
          kind: "event",
          sequence: 60,
          event: { id: `evt-${heldEvent}`, threadId: threadA, occurredAt: date, type: heldEvent, payload: triageThreadRow },
        },
        baseScope,
        clean,
        5,
      ),
      null,
      `held event ${heldEvent} must remain blocked`,
    );
  }

  // End-to-end HTTP shell + bounded projection + WebSocket live triage stream via StockEngineBridge
  const engine = await startMockEngine(t);
  const harness = createBridgeHarness(t, engine.lease, { role: "owner", canWrite: true });
  const { reference } = await harness.registerAndOpen();

  const shellBody = await harness.httpJson(reference, "/api/orchestration/shell");
  const decodedShell = decodeUnknownSync(OrchestrationV2ShellHttpSnapshot)(shellBody);
  assert.equal(decodedShell.threads.length, 1);
  assert.equal(decodedShell.threads[0]!.id, threadA);
  assert.equal((shellBody.threads as Array<Record<string, unknown>>)[0]!.pinnedAt, pinnedAt);
  assert.equal((shellBody.threads as Array<Record<string, unknown>>)[0]!.snoozedUntil, snoozeTarget);
  assert.equal((shellBody.threads as Array<Record<string, unknown>>)[0]!.snoozedAt, snoozedAt);
  assert.equal((shellBody.threads as Array<Record<string, unknown>>)[0]!.unsettledAt, unsettledAt);
  assert.equal((shellBody.threads as Array<Record<string, unknown>>)[0]!.autoSettleDisabledAt, autoSettleDisabledAt);

  const boundedBody = await harness.httpJson(reference, `/api/orchestration/threads/${encodeURIComponent(threadA)}/bounded`);
  const decodedBounded = decodeUnknownSync(OrchestrationV2ThreadBoundedSnapshot)(boundedBody);
  assert.equal(decodedBounded.projection.thread.id, threadA);
  const boundedThread = (boundedBody.projection as Record<string, unknown>).thread as Record<string, unknown>;
  assert.equal(boundedThread.pinnedAt, pinnedAt);
  assert.equal(boundedThread.snoozedUntil, snoozeTarget);
  assert.equal(boundedThread.autoSettleDisabledAt, autoSettleDisabledAt);

  // Live thread subscription delivers own triage event and filters foreign thread event
  const subId = await harness.sendRpc(reference, "orchestration.subscribeThread", { threadId: threadA });
  await engine.sendChunk(subId, [
    {
      kind: "event",
      sequence: 100,
      event: { id: "evt-foreign", threadId: foreignThread, occurredAt: date, type: "thread.pinned", payload: foreignThreadRow },
    },
    {
      kind: "event",
      sequence: 101,
      event: { id: "evt-own", threadId: threadA, occurredAt: date, type: "thread.snoozed", payload: triageThreadRow },
    },
  ]);
  const chunk = await harness.waitReply(subId);
  assert.equal(chunk._tag, "Chunk");
  assert.equal(chunk.values?.length, 1);
  const deliveredEvent = ((chunk.values![0] as Record<string, unknown>).event as Record<string, unknown>);
  assert.equal(deliveredEvent.type, "thread.snoozed");
  assert.equal((deliveredEvent.payload as Record<string, unknown>).snoozedUntil, snoozeTarget);
});

test("capabilities() exposes threadPinning and threadAutoSettleOptOut only when writable and never exposes held capabilities", async (t) => {
  const fullCapsEngine = await startMockEngine(t, {
    capabilities: {
      threadStop: true,
      threadPinning: true,
      threadAutoSettleOptOut: true,
      threadPinReorder: true,
      threadActiveReorder: true,
      threadTitleRegeneration: true,
    },
  });

  // Writable owner (both remote and localOwner) sees threadPinning and threadAutoSettleOptOut, never held caps.
  for (const overrides of [
    { role: "owner" as const, canWrite: true, localOwner: false },
    { role: "owner" as const, canWrite: true, localOwner: true },
    { role: "member" as const, canWrite: true, localOwner: false },
  ]) {
    const h = createBridgeHarness(t, fullCapsEngine.lease, overrides);
    const { reference } = await h.registerAndOpen();
    const env = await h.httpJson(reference, "/.well-known/t3/environment");
    const envCaps = env.capabilities as Record<string, unknown>;
    assert.equal(envCaps.threadPinning, true);
    assert.equal(envCaps.threadAutoSettleOptOut, true);
    assert.equal(envCaps.threadPinReorder, undefined);
    assert.equal(envCaps.threadActiveReorder, undefined);
    assert.equal(envCaps.threadTitleRegeneration, undefined);

    const cfgId = await h.sendRpc(reference, "server.getConfig", {});
    const cfgReply = await h.waitReply(cfgId);
    assert.equal(cfgReply.exit?._tag, "Success");
    const cfgCaps = ((cfgReply.exit?.value as Record<string, unknown>).environment as Record<string, unknown>)
      .capabilities as Record<string, unknown>;
    assert.equal(cfgCaps.threadPinning, true);
    assert.equal(cfgCaps.threadAutoSettleOptOut, true);
    assert.equal(cfgCaps.threadPinReorder, undefined);
    assert.equal(cfgCaps.threadActiveReorder, undefined);
    assert.equal(cfgCaps.threadTitleRegeneration, undefined);
  }

  // Viewer and read-only scopes withhold threadPinning and threadAutoSettleOptOut.
  for (const overrides of [
    { role: "viewer" as const, canWrite: false },
    { role: "viewer" as const, canWrite: true },
    { role: "owner" as const, canWrite: false },
  ]) {
    const h = createBridgeHarness(t, fullCapsEngine.lease, overrides);
    const { reference } = await h.registerAndOpen();
    const env = await h.httpJson(reference, "/.well-known/t3/environment");
    const envCaps = env.capabilities as Record<string, unknown>;
    assert.equal(envCaps.threadPinning, undefined);
    assert.equal(envCaps.threadAutoSettleOptOut, undefined);
    assert.equal(envCaps.threadPinReorder, undefined);
    assert.equal(envCaps.threadActiveReorder, undefined);
    assert.equal(envCaps.threadTitleRegeneration, undefined);
  }

  // Pass-through: if the engine does not advertise threadPinning/threadAutoSettleOptOut, bridge omits them even when writable.
  const minimalCapsEngine = await startMockEngine(t, {
    capabilities: { threadStop: true },
  });
  const minimalHarness = createBridgeHarness(t, minimalCapsEngine.lease, { role: "owner", canWrite: true });
  const { reference: minimalRef } = await minimalHarness.registerAndOpen();
  const minimalEnv = await minimalHarness.httpJson(minimalRef, "/.well-known/t3/environment");
  const minimalCaps = minimalEnv.capabilities as Record<string, unknown>;
  assert.equal(minimalCaps.threadPinning, undefined);
  assert.equal(minimalCaps.threadAutoSettleOptOut, undefined);
});

test("viewer snapshots and live patches drop malformed nested goal and triage fields strictly by scalar contract", async (t) => {
  const diagnosticCanary = "internal-diagnostic-note-must-not-leak";
  const malformedGoal = {
    objective: "Keep strict scalar goal",
    status: "active",
    resumeOnWake: { note: diagnosticCanary },
    tokensUsed: { count: 99, detail: diagnosticCanary },
    tokenBudget: [diagnosticCanary],
    timeUsedSeconds: -5,
    checks: { total: 2, notes: [diagnosticCanary] },
    lastCheck: { summary: diagnosticCanary },
  };
  const malformedTriageFields = {
    pinnedAt: { ts: pinnedAt, note: diagnosticCanary },
    pinOrderKey: { key: "0m", leak: diagnosticCanary },
    snoozedUntil: [snoozeTarget, diagnosticCanary],
    snoozedAt: "not-an-iso-timestamp",
    unsettledAt: { raw: unsettledAt, detail: diagnosticCanary },
    autoSettleDisabledAt: 1700000000000,
  };

  // 1. Direct viewer scopedThread projection drops all malformed nested goal & triage fields
  const viewerScope: StockBinding = { ...baseScope, role: "viewer", canWrite: false, localOwner: false };
  const clean = (value: unknown) => cleanStockValue(value, viewerScope, (text) => text.includes(token));
  const projected = scopedThread(
    { ...triageThreadRow, ...malformedTriageFields, goal: malformedGoal },
    viewerScope,
    clean,
  );
  assert(projected);
  assert.equal(JSON.stringify(projected).includes(diagnosticCanary), false);
  assert.deepEqual(projected.goal, { objective: "Keep strict scalar goal", status: "active" });
  for (const key of ["pinnedAt", "pinOrderKey", "snoozedUntil", "snoozedAt", "unsettledAt", "autoSettleDisabledAt"]) {
    assert.equal(key in projected, false, `expected malformed ${key} to be omitted from viewer snapshot`);
  }

  // Valid null and scalar values still project cleanly
  const validGoalRow = scopedThread(
    {
      ...triageThreadRow,
      pinnedAt: null,
      pinOrderKey: null,
      snoozedUntil: snoozeTarget,
      snoozedAt: null,
      unsettledAt: null,
      autoSettleDisabledAt: null,
      goal: {
        objective: "Valid scalar goal",
        status: "paused",
        resumeOnWake: true,
        tokensUsed: 0,
        tokenBudget: null,
        timeUsedSeconds: 42,
        checks: 3,
        lastCheck: "2026-12-08T05:00:00Z",
      },
    },
    viewerScope,
    clean,
  );
  assert(validGoalRow);
  assert.equal(validGoalRow.pinnedAt, null);
  assert.equal(validGoalRow.pinOrderKey, null);
  assert.equal(validGoalRow.snoozedUntil, snoozeTarget);
  assert.deepEqual(validGoalRow.goal, {
    objective: "Valid scalar goal",
    status: "paused",
    resumeOnWake: true,
    tokensUsed: 0,
    tokenBudget: null,
    timeUsedSeconds: 42,
    checks: 3,
    lastCheck: "2026-12-08T05:00:00Z",
  });

  // 2. Direct live thread.patched drops malformed nested goal & triage fields for viewers
  const livePatch = scopedStreamItem(
    "orchestration.subscribeShell",
    {
      kind: "thread.patched",
      sequence: 77,
      location: "active",
      threadId: threadA,
      patch: {
        ...malformedTriageFields,
        goal: malformedGoal,
      },
    },
    viewerScope,
    clean,
    1,
  );
  assert(livePatch);
  const decodedPatch = decodeUnknownSync(OrchestrationV2ShellStreamItem)(livePatch);
  assert.equal(decodedPatch.kind, "thread.patched");
  assert.equal(JSON.stringify(livePatch).includes(diagnosticCanary), false);
  const safePatch = livePatch.patch as Record<string, unknown>;
  assert.deepEqual(safePatch.goal, { objective: "Keep strict scalar goal", status: "active" });
  for (const key of ["pinnedAt", "pinOrderKey", "snoozedUntil", "snoozedAt", "unsettledAt", "autoSettleDisabledAt"]) {
    assert.equal(key in safePatch, false, `expected malformed ${key} to be omitted from live patch`);
  }

  // 3. End-to-end viewer HTTP shell snapshot and live shell WebSocket patch through StockEngineBridge
  const engine = await startMockEngine(t, {
    onSubscribe: (req, push) => {
      if (req.tag === "orchestration.subscribeShell") {
        push([
          {
            kind: "snapshot",
            snapshot: {
              schemaVersion: 2,
              snapshotSequence: 20,
              projects: [{ id: projectA, title: "Allowed project", defaultModelSelection: null, createdAt: date, updatedAt: date }],
              threads: [{ ...triageThreadRow, ...malformedTriageFields, goal: malformedGoal }],
              archivedThreads: [],
            },
          },
          {
            kind: "thread.patched",
            sequence: 21,
            location: "active",
            threadId: threadA,
            patch: {
              ...malformedTriageFields,
              goal: malformedGoal,
            },
          },
        ]);
        return true;
      }
      return false;
    },
  });
  const viewerHarness = createBridgeHarness(t, engine.lease, { role: "viewer", canWrite: false, localOwner: false });
  const { reference } = await viewerHarness.registerAndOpen();
  const subId = await viewerHarness.sendRpc(reference, "orchestration.subscribeShell", {});
  const chunk = await viewerHarness.waitReply(subId);
  assert.equal(chunk._tag, "Chunk");
  assert.equal(chunk.values?.length, 2);
  assert.equal(JSON.stringify(chunk.values).includes(diagnosticCanary), false);

  const snapshotItem = chunk.values![0] as { kind: string; snapshot: { threads: Array<Record<string, unknown>> } };
  assert.equal(snapshotItem.kind, "snapshot");
  decodeUnknownSync(OrchestrationV2ShellStreamItem)(snapshotItem);
  const snapThread = snapshotItem.snapshot.threads[0]!;
  assert.deepEqual(snapThread.goal, { objective: "Keep strict scalar goal", status: "active" });
  for (const key of ["pinnedAt", "pinOrderKey", "snoozedUntil", "snoozedAt", "unsettledAt", "autoSettleDisabledAt"]) {
    assert.equal(key in snapThread, false, `expected malformed ${key} omitted in end-to-end viewer shell snapshot`);
  }

  const patchItem = chunk.values![1] as { kind: string; patch: Record<string, unknown> };
  assert.equal(patchItem.kind, "thread.patched");
  decodeUnknownSync(OrchestrationV2ShellStreamItem)(patchItem);
  assert.deepEqual(patchItem.patch.goal, { objective: "Keep strict scalar goal", status: "active" });
  for (const key of ["pinnedAt", "pinOrderKey", "snoozedUntil", "snoozedAt", "unsettledAt", "autoSettleDisabledAt"]) {
    assert.equal(key in patchItem.patch, false, `expected malformed ${key} omitted in end-to-end viewer live patch`);
  }
});

const ORGANIZATION_COMMANDS = [
  {
    name: "thread.tag.set",
    input: { type: "thread.tag.set", commandId: "cmd-tag-1", threadId: threadA, tag: "  urgent  ", tagged: true, extra: "x" },
    expected: { type: "thread.tag.set", commandId: "cmd-tag-1", threadId: threadA, tag: "urgent", tagged: true },
  },
  {
    name: "thread.group.set (join, expected ungrouped)",
    input: {
      type: "thread.group.set", commandId: "cmd-group-1", threadId: threadA,
      group: { id: "grp_launch-1", name: " Launch ", color: "smuggled" }, expectedGroup: null, extra: true,
    },
    expected: {
      type: "thread.group.set", commandId: "cmd-group-1", threadId: threadA,
      group: { id: "grp_launch-1", name: "Launch" }, expectedGroup: null,
    },
  },
  {
    name: "thread.group.set (leave)",
    input: { type: "thread.group.set", commandId: "cmd-group-2", threadId: threadA, group: null },
    expected: { type: "thread.group.set", commandId: "cmd-group-2", threadId: threadA, group: null },
  },
  {
    name: "thread.pin.reorder",
    input: { type: "thread.pin.reorder", commandId: "cmd-pin-reorder-1", threadId: threadA, orderKey: "a0V", extra: 1 },
    expected: { type: "thread.pin.reorder", commandId: "cmd-pin-reorder-1", threadId: threadA, orderKey: "a0V" },
  },
  {
    name: "thread.active.reorder",
    input: { type: "thread.active.reorder", commandId: "cmd-active-reorder-1", threadId: threadA, orderKey: "Zz_-1" },
    expected: { type: "thread.active.reorder", commandId: "cmd-active-reorder-1", threadId: threadA, orderKey: "Zz_-1" },
  },
] as const;

test("stock protocol inventory admits thread tags, groups, reorder, side chats, merge back and side chat discard while create, delegation and title regeneration stay unavailable", () => {
  for (const command of [
    "thread.tag.set", "thread.group.set", "thread.pin.reorder", "thread.active.reorder", "thread.fork", "thread.merge_back",
    "thread.delete",
  ]) {
    assert.equal(stockDisposition("event", `orchestrationV2.ts:${command}`), "scoped_write", command);
  }
  for (const event of ["thread.tags-updated", "thread.pin-reordered", "thread.active-reordered"]) {
    assert.equal(stockDisposition("event", `orchestrationV2.ts:${event}`), "scoped_stream", event);
  }
  for (const held of [
    "thread.title.regeneration.complete", "thread.create",
    "delegated_task.request", "delegated_task.remote.request", "delegated_task.remote.start", "delegated_task.remote.stop",
    "delegated_task.remote.complete", "delegated_task.wake-policy", "delegated_task.completion-delivery.acknowledge",
    "delegated_task.completion-delivery.dispose",
  ]) {
    assert.equal(stockDisposition("event", `orchestrationV2.ts:${held}`), "unavailable", held);
  }
  for (const held of ["background_task", "command", "monitor", "subagent"]) {
    assert.equal(stockDisposition("event", `orchestratorMcp.ts:${held}`), "unavailable", held);
  }
  assert.equal(stockDisposition("rpc", "orchestration.launchThread"), "unavailable");
  assert.equal(stockDisposition("rpc", "orchestration.searchThreadStream"), "unavailable");
  assert.equal(stockDisposition("subscription", "orchestration.searchThreadStream"), "unavailable");
});

test("stockCommand sanitizes tag, group and reorder commands and rejects foreign, oversized, malformed and control-character input", () => {
  for (const entry of ORGANIZATION_COMMANDS) {
    const sanitized = stockCommand(entry.input, threadA, "approval-required", () => false);
    assert.deepEqual(sanitized, entry.expected, entry.name);
    assert.equal(stockCommandCanRun(sanitized!), false, entry.name);
    assert.equal(stockCommand({ ...entry.input, threadId: foreignThread }, threadA, "approval-required", () => false), null,
      `foreign thread must be rejected for ${entry.name}`);
  }
  const base = { commandId: "c1", threadId: threadA };
  const rejected: Array<[string, Record<string, unknown>]> = [
    ["tag empty", { ...base, type: "thread.tag.set", tag: "", tagged: true }],
    ["tag whitespace", { ...base, type: "thread.tag.set", tag: "   ", tagged: true }],
    ["tag oversized", { ...base, type: "thread.tag.set", tag: "t".repeat(65), tagged: true }],
    ["tag newline", { ...base, type: "thread.tag.set", tag: "a\nb", tagged: true }],
    ["tag C1 control", { ...base, type: "thread.tag.set", tag: "a\u0085b", tagged: true }],
    ["tag DEL", { ...base, type: "thread.tag.set", tag: "a\u007fb", tagged: false }],
    ["tag non-string", { ...base, type: "thread.tag.set", tag: 7, tagged: true }],
    ["tagged missing", { ...base, type: "thread.tag.set", tag: "ok" }],
    ["tagged string", { ...base, type: "thread.tag.set", tag: "ok", tagged: "true" }],
    ["group missing", { ...base, type: "thread.group.set" }],
    ["group id with space", { ...base, type: "thread.group.set", group: { id: "bad id", name: "Name" } }],
    ["group id traversal", { ...base, type: "thread.group.set", group: { id: "../grp", name: "Name" } }],
    ["group id oversized", { ...base, type: "thread.group.set", group: { id: "g".repeat(65), name: "Name" } }],
    ["group name empty", { ...base, type: "thread.group.set", group: { id: "grp", name: "  " } }],
    ["group name oversized", { ...base, type: "thread.group.set", group: { id: "grp", name: "n".repeat(81) } }],
    ["group name control", { ...base, type: "thread.group.set", group: { id: "grp", name: "bell\u0007" } }],
    ["group not object", { ...base, type: "thread.group.set", group: "grp" }],
    ["expectedGroup malformed", { ...base, type: "thread.group.set", group: null, expectedGroup: { id: "bad id", name: "x" } }],
    ["pin.reorder empty", { ...base, type: "thread.pin.reorder", orderKey: "" }],
    ["pin.reorder space", { ...base, type: "thread.pin.reorder", orderKey: "a b" }],
    ["pin.reorder oversized", { ...base, type: "thread.pin.reorder", orderKey: "a".repeat(129) }],
    ["active.reorder null", { ...base, type: "thread.active.reorder", orderKey: null }],
    ["active.reorder missing", { ...base, type: "thread.active.reorder" }],
    ["held regenerate title", { ...base, type: "thread.title.regeneration.complete", requestId: "r1" }],
    ["held thread.fork", { ...base, type: "thread.fork", sourceThreadId: threadA }],
    ["held thread.create", { ...base, type: "thread.create", projectId: projectA }],
  ];
  for (const [label, payload] of rejected) {
    assert.equal(stockCommand(payload, threadA, "approval-required", () => false), null, label);
  }
});

test("StockEngineBridge dispatches tag, group and reorder commands for a writable owner and refuses viewer, read-only and foreign threads", async (t) => {
  const engine = await startMockEngine(t);
  const owner = createBridgeHarness(t, engine.lease, { role: "owner", canWrite: true });
  const { reference } = await owner.registerAndOpen();
  for (const entry of ORGANIZATION_COMMANDS) {
    const before = owner.dispatched.length;
    const reply = await owner.waitReply(await owner.sendRpc(reference, "orchestration.dispatchCommand", entry.input));
    assert.equal(reply.exit?._tag, "Success", entry.name);
    assert.equal(owner.dispatched.length, before + 1);
    assert.deepEqual(owner.dispatched.at(-1)?.command, entry.expected);
  }
  const ownerCount = owner.dispatched.length;
  for (const entry of ORGANIZATION_COMMANDS) {
    const reply = await owner.waitReply(await owner.sendRpc(reference, "orchestration.dispatchCommand", {
      ...entry.input, threadId: foreignThread,
    }));
    assert.equal(reply.exit?._tag, "Failure", `foreign ${entry.name}`);
  }
  assert.equal(owner.dispatched.length, ownerCount);

  for (const overrides of [
    { role: "viewer" as const, canWrite: false },
    { role: "viewer" as const, canWrite: true },
    { role: "owner" as const, canWrite: false },
  ]) {
    const refused = createBridgeHarness(t, engine.lease, overrides);
    const { reference: refusedRef } = await refused.registerAndOpen();
    for (const entry of ORGANIZATION_COMMANDS) {
      const reply = await refused.waitReply(await refused.sendRpc(refusedRef, "orchestration.dispatchCommand", entry.input));
      assert.equal(reply.exit?._tag, "Failure", `${overrides.role}/${overrides.canWrite} ${entry.name}`);
    }
    assert.equal(refused.dispatched.length, 0);
  }
});

test("scopedThread, thread.patched and organization events project tags, group and activeOrderKey and drop malformed values", () => {
  const clean = (value: unknown) => cleanStockValue(value, baseScope, (text) => text.includes(token));
  const organized = {
    ...triageThreadRow,
    tags: [" urgent ", "urgent", "review", "", "x".repeat(65), "bad\nline", 7, `leak-${token}`],
    group: { id: "grp_launch", name: "Launch", color: "dropped" },
    activeOrderKey: "a1",
    activeOrderAt: pinnedAt,
  };
  const thread = scopedThread(organized, baseScope, clean);
  assert(thread);
  assert.deepEqual(thread.tags, ["urgent", "review"]);
  assert.deepEqual(thread.group, { id: "grp_launch", name: "Launch" });
  assert.equal(thread.activeOrderKey, "a1");
  assert.equal(thread.activeOrderAt, pinnedAt);
  assert.equal(thread.forkedFrom, null);
  const decodedThread = decodeUnknownSync(OrchestrationV2ShellStreamItem)({
    kind: "thread.updated", sequence: 1, location: "active", thread,
  });
  assert.deepEqual([...decodedThread.thread.tags], ["urgent", "review"]);
  assert.equal(decodedThread.thread.group.id, "grp_launch");
  assert.equal(decodedThread.thread.activeOrderKey, "a1");

  const tooMany = scopedThread({ ...triageThreadRow, tags: Array.from({ length: 80 }, (_, i) => `t${i}`) }, baseScope, clean);
  assert.equal((tooMany?.tags as unknown[]).length, 50);

  const nulls = scopedThread({ ...triageThreadRow, tags: [], group: null, activeOrderKey: null }, baseScope, clean);
  assert(nulls);
  assert.deepEqual(nulls.tags, []);
  assert.equal(nulls.group, null);
  assert.equal(nulls.activeOrderKey, null);

  const malformed = scopedThread({
    ...triageThreadRow, tags: "urgent", group: { id: "bad id", name: "Launch" }, activeOrderKey: "../a1",
  }, baseScope, clean);
  assert(malformed);
  for (const key of ["tags", "group", "activeOrderKey"]) {
    assert.equal(key in malformed, false, `malformed ${key} must be omitted`);
  }
  const secretGroup = scopedThread({ ...triageThreadRow, group: { id: "grp", name: `leak ${token}` } }, baseScope, clean);
  assert.equal(secretGroup && "group" in secretGroup, false);
  assert.equal(scopedThread({ ...organized, id: foreignThread }, baseScope, clean), null);

  const patch = scopedStreamItem(
    "orchestration.subscribeShell",
    {
      kind: "thread.patched", sequence: 9, location: "active", threadId: threadA,
      patch: { tags: ["ship", "bad\u0000"], group: null, activeOrderKey: "b2", activeOrderAt: "not-a-date" },
    },
    baseScope, clean, 1,
  );
  assert(patch);
  decodeUnknownSync(OrchestrationV2ShellStreamItem)(patch);
  assert.deepEqual((patch.patch as Record<string, unknown>).tags, ["ship"]);
  assert.equal((patch.patch as Record<string, unknown>).group, null);
  assert.equal((patch.patch as Record<string, unknown>).activeOrderKey, "b2");
  assert.equal("activeOrderAt" in (patch.patch as Record<string, unknown>), false);

  for (const eventType of ["thread.tags-updated", "thread.pin-reordered", "thread.active-reordered"]) {
    const admitted = scopedStreamItem(
      "orchestration.subscribeThread",
      { kind: "event", sequence: 70, event: { id: `evt-${eventType}`, threadId: threadA, occurredAt: date, type: eventType, payload: organized } },
      baseScope, clean, 1,
    );
    assert(admitted, eventType);
    decodeUnknownSync(OrchestrationV2ThreadStreamItem)(admitted);
    const payload = (admitted.event as Record<string, unknown>).payload as Record<string, unknown>;
    assert.deepEqual(payload.tags, ["urgent", "review"]);
    assert.equal(payload.activeOrderKey, "a1");
    assert.equal(
      scopedStreamItem(
        "orchestration.subscribeThread",
        { kind: "event", sequence: 71, event: { id: "evt-foreign", threadId: foreignThread, occurredAt: date, type: eventType, payload: { ...organized, id: foreignThread } } },
        baseScope, clean, 2,
      ),
      null,
      `foreign ${eventType} must be dropped`,
    );
  }
});
