import assert from "node:assert/strict";
import { ServerConfigStreamEvent } from "../packages/upstream-orchestration/src/generated/contracts/server.ts";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { once } from "node:events";
import test, { type TestContext } from "node:test";

import type { WebSocket, WebSocketServer } from "../apps/desktop/node_modules/@types/ws/index.d.ts";
import { deriveDesktopReadinessProof } from "../../src/host/engine-adapter/embedded-launcher.ts";
import { STOCK_THREAD_ID } from "../../src/host/broker/stock-scope.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import type { StockBinding } from "../packages/contracts/src/stock-scope.ts";
import {
  StockEngineBridge, type StockEngineLease, type StockSocketEvent,
} from "../apps/desktop/src/stock-engine-bridge.ts";
import { createStockPreloadApi } from "../apps/desktop/src/preload.ts";
import { DESKTOP_APP_ORIGIN, DESKTOP_IPC_CHANNELS, DESKTOP_STOCK_CHANNELS, DESKTOP_STOCK_EVENT } from "../apps/desktop/src/constants.ts";
import { createDesktopMain, type ElectronAppRuntimeLike } from "../apps/desktop/src/main.ts";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  OrchestrationV2ShellHttpSnapshot, OrchestrationV2ShellStreamItem,
  OrchestrationV2ThreadBoundedSnapshot, OrchestrationV2ThreadStreamItem,
} from "../packages/upstream-orchestration/src/generated/contracts/orchestrationV2.ts";

import {
  readStockEnvironment, readStockMarker, readStockSocketUrl, selectStockSeat, stockFetch, stockSocket,
} from "../apps/web/src/upstream-shims/lib/stock-ipc.ts";

const require = createRequire(new URL("../apps/desktop/package.json", import.meta.url));
const { WebSocketServer: Server } = require("ws") as { WebSocketServer: typeof WebSocketServer };
const upstreamRequire = createRequire(new URL("../packages/upstream-orchestration/package.json", import.meta.url));
const { decodeUnknownSync } = await import(upstreamRequire.resolve("effect/Schema"));
const token = "test-engine-bearer-canary-unique";
const cookie = "test-engine-cookie-canary-unique";
const proofSecret = "test-engine-readiness-canary-unique";
const rendererToken = "test-renderer-token-unique";
const rendererCookie = "test-renderer-cookie-unique";
const threadA = "thread:project:11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222";
const encodedThreadPath = "/api/orchestration/threads/" + encodeURIComponent(threadA);
const attachmentA = "thread-project-11111111-1111-4111-8111-111111111111-22222222-2222-4222-8222-2222-12345678-1234-1234-1234-123456789abc";
const engineEnvironmentId = "0fe0a0b8-fa1b-4df7-93e7-6c10d01ffc4e";
const driftedEnvironmentId = "0fe0a0b8-fa1b-4df7-93e7-6c10d01ffc4f";
const attachmentB = "thread-b-12345678-1234-1234-1234-123456789abc";
const attachmentC = "thread-c-12345678-1234-1234-1234-123456789abc";
const root = "app://commonswarm";
const date = "2026-12-08T00:00:00Z";
const creation = { createdBy: "user", creationSource: "web" };
const threadDefaults = {
  ...creation, providerInstanceId: "local-provider", modelSelection: { instanceId: "local-provider", model: "model" },
  runtimeMode: "approval-required", interactionMode: "default", branch: null, activeProviderThreadId: null,
  latestRunId: null, activeRunId: null, status: "idle", latestUserMessageAt: null, hasActionableProposedPlan: false,
  itemCount: 0, visibleItemCount: 0, createdAt: date, updatedAt: date, archivedAt: null, settledOverride: null, settledAt: null,
  lastVisitedAt: null, deletedAt: null,
};
const threadRows = [
  { ...threadDefaults, id: threadA, projectId: "project-a", title: "Authorized thread" },
  { id: "thread-b", projectId: "project-b", title: "Workspace B private title" },
  { id: "thread-c", projectId: "project-a", title: "Seat C private title" },
  { id: "child-b", projectId: "project-a", title: "Child thread private title",
    lineage: { parentThreadId: threadA, rootThreadId: threadA, relationshipToParent: "subagent" } },
];
const message = (threadId: string, text: string, id?: string) => ({
  ...creation, id: threadId + "-message", threadId, text, runId: null, nodeId: null,
  role: "assistant", streaming: false, createdAt: date, updatedAt: date,
  attachments: id ? [{ id, type: "image", name: "asset.png", mimeType: "image/png", sizeBytes: 8 }] : [],
});
const messages = [
  message(threadA, "Scoped search text", attachmentA),
  message("thread-b", "Workspace B private body", attachmentB),
  message("thread-c", "Seat C private body", attachmentC),
  message("child-b", "Child thread private body"),
  message(threadA, token),
  message(threadA, cookie),
];
const projects = [
  { id: "project-a", title: "Allowed project", sharedSecret: token, defaultModelSelection: null, createdAt: date, updatedAt: date },
  { id: "project-b", title: "Workspace B private project" },
];
const snapshot = { schemaVersion: 2, snapshotSequence: 187, threads: threadRows, archivedThreads: [threadRows[1]], projects };
const projection = {
  thread: threadRows[0], updatedAt: date,
  messages,
  visibleTurnItems: messages.map((row, position) => ({
    position, sourceThreadId: row.threadId, visibility: "local", sourceItemId: row.id,
    item: { ...row, type: "assistant_message", messageId: row.id, ordinal: position,
      status: "completed", title: null, startedAt: null, completedAt: date },
  })),
};

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

async function engine(t: TestContext, options: {
  generation?: number;
  invalidProof?: boolean;
  closeProof?: boolean;
  permissions?: readonly string[];
  onRpc?: (request: { id: string | number; tag: string; payload: unknown }) => unknown | undefined;
} = {}) {
  const calls: Array<{ path: string; headers: Record<string, unknown>; body?: unknown }> = [];
  const pending = deferred();
  const aborted = deferred();
  const streamCancelled = deferred();
  const socketClosed = deferred();
  let hold = false;
  let reportedEnvironmentId = engineEnvironmentId;
  let resourceMode: "normal" | "stream" | "redirect" | "credential" = "normal";
  const server = createServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    const headers = { ...req.headers };
    calls.push({ path: url.pathname, headers });
    if (url.pathname.endsWith("/desktop-readiness")) {
      if (options.closeProof) res.setHeader("connection", "close");
      res.end(options.invalidProof ? "invalid proof" : deriveDesktopReadinessProof(proofSecret, url.searchParams.get("challenge")!));
      return;
    }
    const data = () => {
      if (url.pathname === "/api/auth/session") return { authenticated: true,
        permissions: options.permissions ?? ["orchestration:read", "orchestration:operate"], sessionId: token };
      if (url.pathname.endsWith("/environment")) return { environmentId: reportedEnvironmentId, orchestrationProtocolVersion: 2,
        serverVersion: "1.0.0", platform: { os: "darwin", arch: "arm64" }, credentials: token };
      if (url.pathname === "/api/orchestration/shell") return snapshot;
      if (url.pathname.endsWith("/history")) return { items: projection.visibleTurnItems, nextCursor: "next-page", hasMoreHistory: true };
      return { snapshotSequence: 23, projection, hasMoreHistory: true, historyCursor: "private-cursor", accessToken: token };
    };
    res.setHeader("set-cookie", `engine=${cookie}; HttpOnly`);
    res.setHeader("authorization", `Bearer ${token}`);
    if (req.method === "POST" && url.pathname === "/api/attachments/upload/engine-signed-grant") {
      const chunks: Buffer[] = [];
      req.on("data", chunk => chunks.push(Buffer.from(chunk)));
      req.on("end", () => {
        calls.findLast(call => call.path === url.pathname)!.body = Buffer.concat(chunks).toString("utf8");
        res.writeHead(204).end();
      });
      return;
    }
    if (url.pathname.startsWith("/api/assets/")) {
      if (resourceMode === "redirect") {
        res.writeHead(302, { location: "http://127.0.0.1:1/redirected" }).end();
        return;
      }
      res.setHeader("content-type", "image/png");
      res.setHeader("content-disposition", 'inline; filename="../foreign.html"');
      if (resourceMode === "credential") {
        res.write(cookie.slice(0, 8));
        setImmediate(() => res.end(cookie.slice(8)));
        return;
      }
      if (resourceMode === "stream") {
        res.on("close", () => streamCancelled.resolve());
        res.write("abcdef");
        return;
      }
      const range = req.headers.range;
      if (range === "bytes=2-4") {
        res.writeHead(206, { "content-range": "bytes 2-4/8", "content-length": "3" }).end("cde");
      } else if (range) {
        res.writeHead(416, { "content-range": "bytes */8" }).end();
      } else {
        res.setHeader("content-length", "8");
        res.end(req.method === "HEAD" ? undefined : "abcdefgh");
      }
      return;
    }
    if (hold && url.pathname.endsWith("/bounded")) {
      res.on("close", () => aborted.resolve());
      pending.resolve();
      return;
    }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(data()));
  });
  const ws = new Server({ noServer: true });
  let upstream: WebSocket | undefined;
  const requests: Array<{ id: string | number; tag: string; payload: unknown; headers: unknown }> = [];
  const acks: Array<{ _tag: string; requestId: string | number }> = [];
  const waiting = new Map<string, ReturnType<typeof deferred>>();
  const wireKey = (id: string | number) => `${typeof id}:${id}`;
  server.on("upgrade", (req, socket, head) => {
    calls.push({ path: req.url!, headers: { ...req.headers } });
    ws.handleUpgrade(req, socket, head, (connection) => {
      upstream = connection;
      connection.once("close", () => socketClosed.resolve());
      connection.on("message", (bytes) => {
        const request = JSON.parse(bytes.toString());
        if (request._tag === "Ack" || request._tag === "Interrupt") {
          acks.push(request);
          return;
        }
        if (request._tag !== "Request") return;
        requests.push(request);
        waiting.get(wireKey(request.id))?.resolve();
        if (request.tag === "assets.createUrl") {
          connection.send(JSON.stringify({ _tag: "Exit", requestId: request.id, exit: { _tag: "Success",
            value: { relativeUrl: "/api/assets/engine-signed-grant/asset.png", expiresAt: Date.now() + 120_000, secret: token } } }));
        } else if (request.tag === "attachments.createUploadUrl") {
          connection.send(JSON.stringify({ _tag: "Exit", requestId: request.id, exit: { _tag: "Success",
            value: { attachmentId: "pending-86d508db-b30f-4aef-a591-0fde059eff36-txt", relativeUrl: "/api/attachments/upload/engine-signed-grant",
              expiresAt: Date.now() + 120_000 } } }));
        } else if (request.tag === "orchestration.getThreadProjection") {
          connection.send(JSON.stringify({ _tag: "Exit", requestId: request.id, exit: { _tag: "Success", value: projection } }));
        } else if (options.onRpc) {
          const reply = options.onRpc(request);
          if (reply !== undefined) {
            connection.send(JSON.stringify({ _tag: "Exit", requestId: request.id, exit: { _tag: "Success", value: reply } }));
          }
        }
      });
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert(address && typeof address !== "string");
  t.after(() => { upstream?.terminate(); ws.close(); server.closeAllConnections(); server.close(); });
  const lease: StockEngineLease = {
    port: address.port, generation: options.generation ?? 1, token,
    readinessSecret: proofSecret, expiresAt: Date.now() + 600_000, engineEnvironmentId,
  };
  return {
    lease, calls, requests, acks, pending, aborted, socketClosed, streamCancelled,
    hold: () => { hold = true; },
    driftEnvironment: () => { reportedEnvironmentId = driftedEnvironmentId; },
    resourceMode: (mode: typeof resourceMode) => { resourceMode = mode; },
    send: async (requestId: string | number, values: unknown[]) => {
      const key = wireKey(requestId);
      if (!requests.some((request) => wireKey(request.id) === key)) {
        const ready = deferred();
        waiting.set(key, ready);
        await ready.promise;
        waiting.delete(key);
      }
      upstream?.send(JSON.stringify({ _tag: "Chunk", requestId, values }));
    },
    sendRaw: (frame: unknown) => {
      upstream?.send(JSON.stringify(frame));
    },
  };
}

type BridgeOptions = ConstructorParameters<typeof StockEngineBridge>[0];

function harness(t: TestContext, boot: StockEngineLease, dispatchCommand?: BridgeOptions["dispatchCommand"],
  settings?: Pick<BridgeOptions, "authorizeSettings" | "writeProviderOverride" | "writeSchedule">,
  scopeOverrides?: Partial<StockBinding>,
) {
  let lease = boot;
  let loginId = "login-a";
  let generation = 1;
  let workspaceId = "workspace-a";
  let scope: StockBinding | null = {
    ownerId: "owner", workspaceId, seatId: "seat-a", projectId: "project-a", threadId: threadA,
    engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "binding-a", epoch: 1,
    ...(dispatchCommand || settings ? { role: "owner", canWrite: true, runtimeCeiling: "approval-required", provider: "codex" } : { role: "viewer" }),
    ...(settings ? { keyId: "local-key" } : {}),
    ...scopeOverrides,
  };
  const context = (): PinnedAccountContext => {
    const pinned = { loginId, workspaceId, viewGeneration: generation };
    return { ...pinned, userId: "owner", isCurrent: () =>
      pinned.loginId === loginId && pinned.workspaceId === workspaceId && pinned.viewGeneration === generation };
  };
  const frame = { url: root + "/index.html" };
  const window = { mainFrame: frame, send() {} };
  const sender = { sender: window, senderFrame: frame };
  const events: StockSocketEvent[] = [];
  const listeners = new Set<(_event: unknown, data: unknown) => void>();
  const replies: unknown[] = [];
  let revoked: (() => void) | undefined;
  let now = Date.now();
  const bridge = new StockEngineBridge({
    getWindow: () => window, getContext: context, getLease: () => lease, origins: new Set([root]),
    ...(dispatchCommand ? { dispatchCommand } : {}),
    ...settings,
    resolveBinding: async (_pinned, thread) => scope?.threadId === thread ? scope : null,
    watchBinding: async (_scope, signal, revoke) => {
      revoked = revoke;
      signal.addEventListener("abort", () => { if (revoked === revoke) revoked = undefined; }, { once: true });
    },
    send: (_window, event) => {
      events.push(event);
      for (const listener of listeners) listener({}, event);
    },
    now: () => now,
  });
  t.after(() => bridge.clear());
  const ipc = createStockPreloadApi({
    invoke: async (channel, payload) => {
      const pair = Object.entries(DESKTOP_STOCK_CHANNELS).find(([, name]) => name === channel);
      assert(pair);
      const reply = await bridge.invoke(pair[0] as keyof typeof DESKTOP_STOCK_CHANNELS, sender, payload);
      replies.push(reply);
      return reply;
    },
    on: (channel, listener) => { assert.equal(channel, DESKTOP_STOCK_EVENT); listeners.add(listener); },
    removeListener: (_channel, listener) => { listeners.delete(listener); },
  });
  const register = async () => {
    const result = await ipc.register({ threadId: threadA, seatId: "seat-a" }) as {
      ok: boolean; data: { reference: string; environmentId: string };
    };
    assert.equal(result.ok, true);
    return result.data;
  };
  const http = (reference: string, path: string, extra: Record<string, unknown> = {}) =>
    ipc.http({ reference, id: "request", segments: path.slice(1).split("/"), method: "GET", ...extra }) as Promise<{
      ok: boolean; data: { status: number; headers: [string, string][]; body: string };
    }>;
  const event = async (predicate: (event: StockSocketEvent) => boolean, start = 0): Promise<StockSocketEvent> => {
    const queued = events.slice(start).find(predicate);
    if (queued) return queued;
    const ready = deferred<StockSocketEvent>();
    const remove = ipc.onEvent((value) => {
      const event = value as StockSocketEvent;
      if (predicate(event)) { remove(); ready.resolve(event); }
    });
    return ready.promise;
  };
  const open = async (reference: string) => {
    assert.equal((await ipc.open({ reference, id: "socket", path: "ws", headers: [
      ["Authorization", rendererToken], ["cookie", rendererCookie], ["Set-Cookie", rendererCookie],
    ] }) as { ok: boolean }).ok, true);
    await event((event) => event.kind === "open");
  };
  const send = (reference: string, id: number, tag: string, payload: unknown) =>
    ipc.send({ reference, id: "socket", frame: JSON.stringify({ _tag: "Request", id: String(id), tag, payload,
      headers: [["Authorization", rendererToken], ["Cookie", rendererCookie], ["Set-Cookie", rendererCookie]] }) });
  const rpcReply = async (id: number) => {
    const result = await event((event) => event.kind === "message" && JSON.parse(event.frame!).requestId === String(id));
    return JSON.parse(result.frame!);
  };
  return { bridge, sender, frame, window, ipc, events, replies, register, http, event, open, send, rpcReply,
    revoke: () => { scope = null; revoked?.(); },
    restart: (replacement: StockEngineLease) => { lease = replacement; bridge.handleChange(); },
    advance: (ms: number) => { now += ms; },
    switchAccount: () => { loginId = "login-other"; generation++; bridge.handleChange(); },
    switchWorkspace: () => { workspaceId = "workspace-b"; generation++; bridge.handleChange(); },
    bumpGeneration: () => { generation++; bridge.handleChange(); },
  };
}

test("unauthorized Desktop registrations cannot acquire an expired engine lease", async () => {
  const frame = { url: root + "/index.html" };
  const window = { mainFrame: frame, send() {} };
  const context = { userId: "owner", loginId: "login", workspaceId: "workspace", viewGeneration: 1, isCurrent: () => true };
  let acquisitions = 0;
  const bridge = new StockEngineBridge({
    getWindow: () => window, getContext: () => context, getLease: () => null, origins: new Set([root]),
    acquireLease: async () => { acquisitions++; return null; }, send() {},
    resolveBinding: async () => ({
      ownerId: context.userId, workspaceId: context.workspaceId, seatId: "different-seat", threadId: threadA,
      projectId: "project-a", engineId: "engine", deviceId: "device", deviceGeneration: 1,
      bindingId: "binding", epoch: 1, role: "owner",
    }),
  });
  const result = await bridge.invoke("register", { sender: window, senderFrame: frame }, { seatId: "seat-a", threadId: threadA });
  assert.equal(result.ok, false);
  assert.equal(acquisitions, 0);
});

const noForeign = (data: unknown) => assert.doesNotMatch(JSON.stringify(data), /Workspace B|Seat C|Child thread|thread-b|thread-c|child-b|project-b|187/);
const noSecrets = (data: unknown) => assert.doesNotMatch(JSON.stringify(data),
  new RegExp([token, cookie, proofSecret, rendererToken, rendererCookie, "127\\.0\\.0\\.1", "engine-signed-grant"].join("|")));

test("the IPC boundary filters shell, projection, search and bulk streams across workspaces, seats and children", { timeout: 12_000 }, async (t) => {
  const host = await engine(t);
  const ui = harness(t, host.lease);
  const { reference } = await ui.register();
  const session = await ui.http(reference, "/api/auth/session");
  assert.equal(session.ok, true);
  assert.deepEqual(JSON.parse(session.data.body).permissions, ["orchestration:read"]);
  const shell = await ui.http(reference, "/api/orchestration/shell");
  assert.equal(shell.ok, true);
  const decodedShell = decodeUnknownSync(OrchestrationV2ShellHttpSnapshot)(JSON.parse(shell.data.body));
  assert.deepEqual(decodedShell.threads.map((row: {id: string}) => row.id), [threadA]);
  noForeign(shell);
  const detail = await ui.http(reference, encodedThreadPath + "/bounded", {
    headers: [["Authorization", rendererToken], ["Cookie", rendererCookie], ["Set-Cookie", rendererCookie]],
  });
  assert.equal(detail.ok, true);
  assert.equal(decodeUnknownSync(OrchestrationV2ThreadBoundedSnapshot)(JSON.parse(detail.data.body)).projection.thread.id, threadA);
  assert.match(detail.data.body, /Scoped search text/);
  noForeign(detail);
  assert.deepEqual(detail.data.headers, [["content-type", "application/json"]]);
  for (const thread of ["thread-b", "thread-c", "child-b"]) {
    assert.equal((await ui.http(reference, `/api/orchestration/threads/${thread}/bounded`)).ok, false);
  }
  await ui.open(reference);
  const denied = [
    ["orchestration.searchThreads", { query: "private" }],
    ["orchestration.searchThread", { threadId: "thread-b", query: "private" }],
    ["orchestration.getThreadProjection", { threadId: "thread-c" }],
    ["orchestration.subscribeThread", { threadId: "child-b" }],
    ["orchestration.dispatchCommand", { threadId: threadA, type: "message.dispatch" }],
    ["terminal.open", { threadId: threadA }],
    ["server.updateSettings", {}],
    ["projects.searchContents", {}],
    ["server.getHostResources", {}],
    ["mcp.manage", {}],
    ["unclassified.method", {}],
    ["assets.createUrl", { resource: { _tag: "attachment", attachmentId: attachmentB } }],
    ["assets.createUrl", { resource: { _tag: "attachment", attachmentId: attachmentC } }],
  ] as const;
  for (const [index, [method, input]] of denied.entries()) {
    await ui.send(reference, index + 1, method, input);
    assert.equal((await ui.rpcReply(index + 1)).exit._tag, "Failure", method);
  }
  assert.equal(host.requests.length, 0);
  await ui.send(reference, 20, "orchestration.searchThread", { threadId: threadA, query: "private" });
  assert.equal((await ui.rpcReply(20)).exit.value.totalMatches, 0);
  await ui.send(reference, 21, "orchestration.searchThread", { threadId: threadA, query: "scoped search" });
  assert.equal((await ui.rpcReply(21)).exit.value.totalMatches, 1);
  assert(host.calls.some((call) => call.path === encodedThreadPath + "/bounded"));

  await ui.send(reference, 22, "orchestration.subscribeShell", { afterSequence: 187 });
  await host.send("22", [
    { kind: "snapshot", snapshot },
    { kind: "thread.updated", thread: threadRows[1] },
    { kind: "thread.updated", thread: threadRows[0] },
    { kind: "thread.updated", thread: threadRows[3] },
    { kind: "unknown", snapshot },
  ]);
  const bulk = await ui.rpcReply(22);
  assert.equal(bulk.values.length, 2);
  assert.equal(decodeUnknownSync(OrchestrationV2ShellStreamItem)(bulk.values[1]).thread.id, threadA);
  assert.equal(decodeUnknownSync(OrchestrationV2ShellStreamItem)(bulk.values[0]).snapshot.threads.length, 1);
  noForeign(bulk);
  await ui.send(reference, 23, "orchestration.subscribeThread", { threadId: threadA, afterSequence: 187 });
  const domain = (threadId: string, payload: unknown, type = "message.updated") => ({
    kind: "event", sequence: 187, event: { id: "event-id", threadId, type, payload, occurredAt: date },
  });
  await host.send("23", [
    { kind: "snapshot", projection },
    domain("thread-b", messages[1]), domain(threadA, messages[2]), domain("child-b", messages[3]),
    domain(threadA, messages[0], "unknown.event"), domain(threadA, messages[0]),
  ]);
  const stream = await ui.rpcReply(23);
  assert.deepEqual(stream.values.map((entry: {kind: string}) => entry.kind), ["snapshot", "event"]);
  for (const item of stream.values) decodeUnknownSync(OrchestrationV2ThreadStreamItem)(item);
  noForeign(stream);
  assert.deepEqual(host.requests.map((request) => [request.tag, request.payload, request.headers]), [
    ["orchestration.subscribeShell", {}, []], ["orchestration.subscribeThread", { threadId: threadA }, []],
  ]);
  assert(host.calls.every((call) => call.path.endsWith("/desktop-readiness") ?
    !call.headers.authorization : call.headers.authorization === `Bearer ${token}`));
  assert(host.calls.every((call) => !call.headers.cookie && !call.headers["set-cookie"]));
  noSecrets([ui.replies, ui.events]);
});

test("broker revocation aborts an in-flight HTTP body, closes the bulk stream and invalidates history cursors", { timeout: 12_000 }, async (t) => {
  const host = await engine(t);
  const ui = harness(t, host.lease);
  const { reference } = await ui.register();
  const detail = await ui.http(reference, encodedThreadPath + "/bounded");
  const cursor = JSON.parse(detail.data.body).historyCursor;
  assert.notEqual(cursor, "private-cursor");
  assert.equal((await ui.http(reference, encodedThreadPath + "/history", { query: [["cursor", cursor]] })).ok, true);
  await ui.open(reference);
  await ui.send(reference, 1, "orchestration.subscribeShell", {});
  await host.send("1", [{ kind: "snapshot", snapshot }]);
  assert.equal((await ui.rpcReply(1))._tag, "Chunk");
  host.hold();
  const pending = ui.http(reference, encodedThreadPath + "/bounded");
  await host.pending.promise;
  const before = ui.events.length;
  ui.revoke();
  await host.send("1", [{ kind: "thread.updated", thread: threadRows[0] }]);
  assert.equal((await pending).ok, false);
  await host.aborted.promise;
  await host.socketClosed.promise;
  assert.deepEqual(ui.events.slice(before).map((event) => event.kind), ["close", "reset"]);
  assert.equal((await ui.http(reference, encodedThreadPath + "/history", { query: [["cursor", cursor]] })).ok, false);
  assert.equal((await ui.ipc.register({ threadId: threadA, seatId: "seat-a" }) as {ok: boolean}).ok, false);
  noSecrets([ui.replies, ui.events]);
});

test("concurrent requests reuse boot authority and recover at a new verified loopback port and generation", { timeout: 12_000 }, async (t) => {
  const first = await engine(t);
  const second = await engine(t, { generation: 2 });
  const ui = harness(t, first.lease);
  const old = await ui.register();
  await ui.open(old.reference);
  ui.restart(second.lease);
  await first.socketClosed.promise;
  assert.equal((await ui.http(old.reference, "/api/orchestration/shell")).ok, false);
  const fresh = await ui.register();
  assert.notEqual(fresh.reference, old.reference);
  assert.equal(fresh.environmentId, old.environmentId);
  const reads = await Promise.all([
    ui.http(fresh.reference, "/api/orchestration/shell", { id: "first" }),
    ui.http(fresh.reference, "/api/orchestration/shell", { id: "second" }),
  ]);
  assert(reads.every((result) => result.ok));
  assert.equal(second.calls.filter((call) => call.path === "/api/orchestration/shell").length, 2);
  assert([...first.calls, ...second.calls].every((call) => call.path !== "/oauth/token"));
  noSecrets([ui.replies, ui.events]);
});

test("replaced or disconnected readiness listeners receive zero credentials", { timeout: 12_000 }, async (t) => {
  for (const mode of [{ invalidProof: true }, { closeProof: true }]) {
    const host = await engine(t, mode);
    const ui = harness(t, host.lease);
    const { reference } = await ui.register();
    assert.equal((await ui.http(reference, "/api/orchestration/shell")).ok, false);
    assert.equal((await ui.ipc.open({ reference, id: "socket", path: "ws" }) as { ok: boolean }).ok, false);
    assert.equal(host.calls.length, 2);
    assert(host.calls.every((call) => !call.headers.authorization && call.path.endsWith("/desktop-readiness")));
    noSecrets(ui.replies);
  }
});

test("same-origin attachment grants preserve ranges and are canceled, expired, and fenced by frame", { timeout: 12_000 }, async (t) => {
  const host = await engine(t);
  const ui = harness(t, host.lease);
  const { reference } = await ui.register();
  await ui.http(reference, encodedThreadPath + "/bounded");
  await ui.open(reference);
  await ui.send(reference, 1, "assets.createUrl", { resource: { _tag: "attachment", attachmentId: attachmentA } });
  const grant = (await ui.rpcReply(1)).exit.value;
  const url = root + grant.relativeUrl;
  assert.match(url, /^app:\/\/commonswarm\/api\/assets\/scoped\/[0-9a-f-]+$/);
  assert.equal(ui.bridge.allowsResourceRequest(url, ui.window, ui.frame), true);
  assert.equal(ui.bridge.allowsResourceRequest(url, { mainFrame: ui.frame }, ui.frame), false);
  assert.equal(ui.bridge.allowsResourceRequest(url, ui.window, { url: ui.frame.url }), false);
  assert.equal(ui.bridge.allowsResourceRequest(url + "/../another", ui.window, ui.frame), false);
  assert.equal(ui.bridge.allowsResourceRequest(url.replace("/scoped/", "/scoped/%2f"), ui.window, ui.frame), false);

  const head = await ui.bridge.readResource(new Request(url, { method: "HEAD" }));
  assert.equal(head.status, 200);
  assert.equal(head.headers.get("content-length"), "8");
  assert.equal(await head.text(), "");
  const full = await ui.bridge.readResource(new Request(url));
  assert.equal(await full.text(), "abcdefgh");
  assert.equal(full.headers.get("x-content-type-options"), "nosniff");
  assert.equal(full.headers.get("content-disposition"), "inline");
  assert.equal(full.headers.get("set-cookie"), null);
  assert.equal(full.headers.get("authorization"), null);
  const partial = await ui.bridge.readResource(new Request(url, { headers: { range: "bytes=2-4" } }));
  assert.equal(partial.status, 206);
  assert.equal(partial.headers.get("content-range"), "bytes 2-4/8");
  assert.equal(await partial.text(), "cde");
  const bad = await ui.bridge.readResource(new Request(url, { headers: { range: "bytes=99-100" } }));
  assert.equal(bad.status, 416);
  assert.equal(bad.headers.get("content-range"), "bytes */8");
  await bad.body?.cancel();
  assert.equal((await ui.bridge.readResource(new Request(url, { method: "POST" }))).status, 404);
  host.resourceMode("redirect");
  assert.equal((await ui.bridge.readResource(new Request(url))).status, 404);
  host.resourceMode("credential");
  const leak = await ui.bridge.readResource(new Request(url));
  await assert.rejects(leak.text(), /Scoped resource unavailable/);
  host.resourceMode("stream");
  const stream = await ui.bridge.readResource(new Request(url));
  const reader = stream.body!.getReader();
  assert.equal(Buffer.from((await reader.read()).value!).toString(), "abcdef");
  await reader.cancel();
  await host.streamCancelled.promise;
  ui.advance(61_000);
  assert.equal((await ui.bridge.readResource(new Request(url))).status, 404);
  ui.switchWorkspace();
  assert.equal(ui.bridge.allowsResourceRequest(url, ui.window, ui.frame), false);
  noSecrets([ui.replies, ui.events, [...full.headers], [...partial.headers]]);
});

test("registration references reject wrong senders, navigation origins, and stale account, workspace or view generations", { timeout: 12_000 }, async (t) => {
  const host = await engine(t);
  const ui = harness(t, host.lease);
  const { reference } = await ui.register();
  const request = { reference, id: "request", method: "GET", segments: ["api", "orchestration", "shell"] };
  for (const sender of [
    { sender: { mainFrame: ui.frame }, senderFrame: ui.frame },
    { sender: ui.window, senderFrame: { url: ui.frame.url } },
  ]) {
    assert.equal((await ui.bridge.invoke("http", sender, request)).ok, false);
    assert.equal((await ui.bridge.invoke("register", sender, { threadId: threadA, seatId: "seat-a" })).ok, false);
  }
  ui.frame.url = "https://untrusted.invalid/index.html";
  assert.equal((await ui.bridge.invoke("http", ui.sender, request)).ok, false);
  ui.frame.url = root + "/index.html";
  for (const change of [ui.bumpGeneration, ui.switchAccount, ui.switchWorkspace]) {
    const current = await ui.register();
    change();
    assert.equal((await ui.bridge.invoke("http", ui.sender, { ...request, reference: current.reference })).ok, false);
  }
  assert.equal(host.calls.length, 0);
});

test("structured stock endpoints reject proxy headers, paths, unknown methods, and oversized queries before network", { timeout: 12_000 }, async (t) => {
  const host = await engine(t);
  const ui = harness(t, host.lease);
  const { reference } = await ui.register();
  for (const invalidId of [".thread", "thread:.", "thread:..:next", "thread:a/b", "thread:a\\b", "thread:a?b",
    "thread:a#b", "thread:a%3Ab", "thread:a b", "thread:a\n", "thread:\0", "thread::a", "thread:", "a".repeat(129)]) {
    assert.equal(STOCK_THREAD_ID.test(invalidId), false, JSON.stringify(invalidId));
  }
  assert.equal(STOCK_THREAD_ID.test(threadA), true);
  assert.equal(STOCK_THREAD_ID.test("a".repeat(128)), true);
  for (const input of [
    { headers: [["X-Forwarded-Host", "alternate.invalid"]] },
    { headers: [["Upgrade", "websocket"]] },
    { segments: ["api", "..", "orchestration", "shell"] },
    { segments: ["api", "orchestration", "%2Fthreads", threadA] },
    { segments: ["api", "orchestration", "threads", threadA + "%2Fbounded", "history"] },
    { segments: ["api", "orchestration", "threads", encodeURIComponent(encodeURIComponent(threadA)), "bounded"] },
    { segments: ["https://other.invalid", "api"] },
    { method: "CONNECT" },
    { query: [["cursor", "a".repeat(1025)]] },
    { body: "{}" },
  ]) {
    assert.equal((await ui.http(reference, "/api/orchestration/shell", input)).ok, false);
  }
  assert.equal(host.calls.length, 0);
});

test("scoped writes reach the broker with a clamped mode and lose their reply on revocation", async (t) => {
  const host = await engine(t);
  const entered = deferred<AbortSignal>();
  const release = deferred();
  const commands: Record<string, unknown>[] = [];
  const ui = harness(t, host.lease, async (_scope, command, signal) => {
    commands.push(command);
    if (command.type === "message.dispatch") {
      entered.resolve(signal);
      await release.promise;
    }
    return { sequence: 1 };
  });
  const { reference } = await ui.register();
  await ui.open(reference);
  await ui.send(reference, 1, "orchestration.dispatchCommand", {
    type: "thread.runtime-mode.set", commandId: "mode", threadId: "thread-b", runtimeMode: "full-access",
  });
  assert.equal((await ui.rpcReply(1)).exit._tag, "Failure");
  await ui.send(reference, 2, "orchestration.dispatchCommand", {
    type: "thread.runtime-mode.set", commandId: "mode", threadId: threadA, runtimeMode: "full-access",
  });
  assert.equal((await ui.rpcReply(2)).exit._tag, "Success");
  assert.deepEqual(commands, [{
    type: "thread.runtime-mode.set", commandId: "mode", threadId: threadA, runtimeMode: "approval-required",
  }]);
  const pending = ui.send(reference, 3, "orchestration.dispatchCommand", {
    type: "message.dispatch", commandId: "send", threadId: threadA, messageId: "message-a",
    text: "hello", attachments: [], dispatchMode: { type: "start_immediately" },
  });
  const signal = await entered.promise;
  ui.revoke();
  assert.equal(signal.aborted, true);
  release.resolve();
  await pending;
  assert.equal(ui.events.some(event => event.frame && JSON.parse(event.frame).requestId === "3"), false);
  assert.equal(host.requests.length, 0);
});

test("stock config and attachment uploads expose only scoped data and same-origin grants", async (t) => {
  const host = await engine(t);
  const ui = harness(t, host.lease, async () => ({ sequence: 1 }));
  const { reference, environmentId } = await ui.register();
  const discovery = await ui.http(reference, "/.well-known/t3/environment");
  assert.equal(JSON.parse(discovery.data.body).environmentId, environmentId);
  await ui.open(reference);
  await ui.send(reference, 1, "subscribeServerConfig", {});
  const configSnapshot = (id: string) => ({ type: "snapshot", config: {
    environment: { environmentId: id, platform: { os: "darwin", arch: "arm64" }, serverVersion: "1" },
    providers: [
      { driver: "claudeAgent", instanceId: "other-provider" },
      { driver: "codex", instanceId: "allowed", enabled: true, installed: true, version: null, status: "ready",
        checkedAt: date, auth: { status: "authenticated", email: cookie }, models: [] },
    ],
  } });
  await host.send("1", [configSnapshot(engineEnvironmentId)]);
  const { values } = await ui.rpcReply(1);
  assert.equal(values.length, 1);
  const config = decodeUnknownSync(ServerConfigStreamEvent)(values[0]);
  assert.equal(config.type, "snapshot");
  if (config.type !== "snapshot") throw new Error("Expected a config snapshot.");
  assert.equal(config.config.environment.environmentId, environmentId);
  assert.deepEqual(config.config.providers.map(provider => provider.instanceId), ["allowed"]);
  noSecrets(config);
  await ui.send(reference, 2, "attachments.createUploadUrl", { type: "file", name: "note.txt", mimeType: "text/plain", sizeBytes: 4 });
  const grant = (await ui.rpcReply(2)).exit.value;
  noSecrets(grant);
  const url = root + grant.relativeUrl;
  const send = (body: string, contentType = "text/plain") =>
    ui.bridge.uploadResource(new Request(url, { method: "POST", headers: { "content-type": contentType }, body }));
  assert.equal(ui.bridge.allowsResourceRequest(url, ui.window, ui.frame), true);
  assert.equal((await send("large")).status, 404);
  assert.equal((await send("note", "text/html")).status, 404);
  assert.equal((await send("note")).status, 204);
  assert.equal(host.calls.find(call => call.path === "/api/attachments/upload/engine-signed-grant")?.body, "note");
  assert.equal((await send("note")).status, 404);
  ui.revoke();
  assert.equal(ui.bridge.allowsResourceRequest(url, ui.window, ui.frame), false);
});

for (const transport of ["HTTP", "WebSocket"] as const) {
  test(`engine identity drift on ${transport} revokes the lease, sockets, requests and grants`, { timeout: 5_000 }, async (t) => {
    const host = await engine(t);
    const ui = harness(t, host.lease, async () => { assert.fail("dispatched a command after engine drift"); });
    const { reference } = await ui.register();
    const peer = harness(t, host.lease);
    const peerRegistration = await peer.register();
    await ui.http(reference, encodedThreadPath + "/bounded");
    await ui.open(reference);
    const upload = { type: "file", name: "note.txt", mimeType: "text/plain", sizeBytes: 4 };
    await ui.send(reference, 1, "attachments.createUploadUrl", upload);
    const uploadUrl = root + (await ui.rpcReply(1)).exit.value.relativeUrl;
    await ui.send(reference, 2, "assets.createUrl", { resource: { _tag: "attachment", attachmentId: attachmentA } });
    const resourceUrl = root + (await ui.rpcReply(2)).exit.value.relativeUrl;
    assert(ui.bridge.allowsResourceRequest(uploadUrl, ui.window, ui.frame));
    assert(ui.bridge.allowsResourceRequest(resourceUrl, ui.window, ui.frame));
    host.resourceMode("stream");
    const download = await ui.bridge.readResource(new Request(resourceUrl));
    assert.equal(download.status, 200);

    host.hold();
    const pending = ui.http(reference, encodedThreadPath + "/bounded", { id: "in-flight" });
    await host.pending.promise;
    const before = ui.events.length;
    if (transport === "HTTP") {
      host.driftEnvironment();
      assert.equal((await ui.http(reference, "/.well-known/t3/environment")).ok, false);
    } else {
      await ui.send(reference, 3, "subscribeServerConfig", {});
      const config = (environmentId: string) => ({
        type: "snapshot", config: { environment: { environmentId, platform: { os: "darwin", arch: "arm64" } } },
      });
      await host.send("3", [config(driftedEnvironmentId), config(engineEnvironmentId)]);
    }

    const event = await ui.event((event) => event.kind === "reset", before);
    assert.equal(event.id, reference);
    assert.equal((await pending).ok, false);
    await host.aborted.promise;
    await host.socketClosed.promise;
    await host.streamCancelled.promise;
    await assert.rejects(download.body!.getReader().read(), /Scoped resource unavailable/);
    const calls = host.calls.length;
    const requests = host.requests.length;
    assert.equal((await ui.ipc.open({ reference, id: "fresh-socket", path: "ws" }) as { ok: boolean }).ok, false);
    assert.equal((await ui.send(reference, 4, "orchestration.getThreadProjection", { threadId: threadA }) as { ok: boolean }).ok, false);
    assert.equal((await ui.send(reference, 5, "orchestration.dispatchCommand", {
      type: "thread.runtime-mode.set", threadId: threadA, commandId: "set", runtimeMode: "approval-required",
    }) as { ok: boolean }).ok, false);
    assert.equal((await ui.send(reference, 6, "attachments.createUploadUrl", upload) as { ok: boolean }).ok, false);
    assert.equal((await ui.bridge.uploadResource(new Request(uploadUrl, {
      method: "POST", headers: { "content-type": "text/plain" }, body: "note",
    }))).status, 404);
    assert.equal((await ui.bridge.readResource(new Request(resourceUrl))).status, 404);
    assert.equal((await ui.http(reference, "/api/orchestration/shell")).ok, false);
    assert.equal((await ui.ipc.register({ seatId: "seat-a", threadId: threadA }) as { ok: boolean }).ok, false);
    assert.equal((await peer.http(peerRegistration.reference, "/api/orchestration/shell")).ok, false);
    assert.equal((await peer.ipc.register({ seatId: "seat-a", threadId: threadA }) as { ok: boolean }).ok, false);
    assert.equal(host.calls.length, calls);
    assert.equal(host.requests.length, requests);
    assert.deepEqual(ui.events.slice(before).map((event) => event.kind), ["close", "reset"]);

    const fresh = await engine(t, { generation: 2 });
    ui.restart(fresh.lease);
    const recovered = await ui.register();
    assert.notEqual(recovered.reference, reference);
    assert.equal((await ui.http(recovered.reference, "/.well-known/t3/environment")).ok, true);
  });
}

test("a local binding cannot register against a lease without a pinned environment", async (t) => {
  const host = await engine(t);
  const { engineEnvironmentId: _engineEnvironmentId, ...unpinnedLease } = host.lease;
  const ui = harness(t, unpinnedLease);
  const registration = await ui.ipc.register({ seatId: "seat-a", threadId: threadA }) as { ok: boolean };
  assert.equal(registration.ok, false);
});

test("the stock renderer adapter uses preload for HTTP and RPC and keeps registration in memory", { timeout: 12_000 }, async (t) => {
  const host = await engine(t);
  const ui = harness(t, host.lease);
  const renderer = { location: { protocol: "app:", host: "commonswarm" }, commonswarmStock: ui.ipc };
  Object.defineProperty(globalThis, "window", { value: renderer, configurable: true });
  t.after(() => { Reflect.deleteProperty(globalThis, "window"); });
  t.mock.method(globalThis, "fetch", () => { throw new Error("ambient fetch was called"); });
  t.mock.method(globalThis, "WebSocket", () => { throw new Error("ambient socket was constructed"); });

  assert.equal((await (await stockFetch(root + "/api/auth/session")).json()).authenticated, false);
  assert.equal(await selectStockSeat("seat-a", threadA), true);
  assert.match(readStockMarker() ?? "", /^commonswarm-host-managed:/);
  const session = await stockFetch(root + "/api/auth/session", { headers: {
    Authorization: `Bearer ${readStockMarker()}`, Cookie: rendererCookie,
  } });
  assert.equal((await session.json()).authenticated, true);
  const headers = { Authorization: `Bearer ${readStockMarker()} ` };
  for (const path of [encodedThreadPath, "/api/orchestration/threads/" + threadA]) {
    const response = await stockFetch(root + path + "/bounded", { headers });
    assert.equal((await response.json()).projection.thread.id, threadA);
  }
  await assert.rejects(stockFetch(`http://127.0.0.1:${host.lease.port}/api/auth/session`), /unavailable/);
  assert.throws(() => stockSocket(`ws://127.0.0.1:${host.lease.port}/ws`), /unavailable/);

  const socket = stockSocket(readStockSocketUrl(readStockEnvironment()!), { headers: { Authorization: rendererToken } });
  const opened = deferred();
  socket.addEventListener("open", () => opened.resolve(), { once: true });
  await opened.promise;
  const returned = deferred<unknown>();
  socket.addEventListener("message", (event) => returned.resolve(event.data), { once: true });
  socket.send(JSON.stringify({ _tag: "Request", id: "1", tag: "orchestration.getThreadProjection", payload: { threadId: threadA } }));
  const wire = JSON.parse(String(await returned.promise));
  assert.equal(wire.exit.value.thread.id, threadA);
  noForeign(wire);
  noSecrets([wire, ui.replies, ui.events]);
  ui.revoke();
  assert.equal(readStockMarker(), null);
  assert.equal(socket.readyState, 3);
});


test("stock settings expose only authorized project overrides and bound non-webhook schedules", { timeout: 12_000 }, async t => {
  const host = await engine(t);
  const writes: Array<[string, boolean | null]> = [];
  const ui = harness(t, host.lease, undefined, {
    authorizeSettings: async () => ({ allowedProviders: ["codex", "claudeAgent"] }),
    writeProviderOverride: async (_context, _scope, provider, enabled) => { writes.push([provider, enabled]); },
  });
  const credentialCanary = "synthetic-settings-credential";
  const { reference } = await ui.register();
  const session = await ui.http(reference, "/api/auth/session");
  assert.ok(JSON.parse(session.data.body).permissions.includes("settings:write"));
  await ui.open(reference);
  await ui.send(reference, 1, "subscribeServerConfig", {});
  await host.send("1", [{ type: "snapshot", config: {
    environment: { environmentId: engineEnvironmentId, platform: { os: "darwin", arch: "arm64" }, serverVersion: "1" },
    providers: [],
    settings: {
      providerInstances: { codex: { environment: [{ key: "API_KEY", value: credentialCanary }] } },
      mcpServers: { private: { transport: { type: "http", headers: { Authorization: credentialCanary } } } },
      projectSettingsOverrides: {
        "project-a": { providerInstances: { codex: { enabled: true, credential: credentialCanary }, claudeAgent: { enabled: false } } },
        "project-b": { providerInstances: { codex: { enabled: true } } },
      },
    },
  } }]);
  const snapshot = (await ui.rpcReply(1)).values[0];
  assert.deepEqual(snapshot.config.settings.projectSettingsOverrides, {
    "project-a": { providerInstances: { codex: { enabled: true }, claudeAgent: { enabled: false } } },
  });
  assert.doesNotMatch(JSON.stringify(snapshot), new RegExp(credentialCanary));

  const rejected = [
    { mcpServers: { foreign: null } },
    { projectSettingsOverrides: { "project-b": null } },
    { projectSettingsOverrides: { "project-a": null } },
    { projectSettingsOverrides: { "project-a": { providerInstances: {
      codex: { enabled: false, token: credentialCanary }, claudeAgent: { enabled: false },
    } } } },
  ];
  for (const [index, patch] of rejected.entries()) {
    const id = 2 + index;
    await ui.send(reference, id, "server.updateSettings", { patch });
    assert.equal((await ui.rpcReply(id)).exit._tag, "Failure");
  }
  assert.deepEqual(writes, []);
  await ui.send(reference, 6, "server.updateSettings", {
    patch: { projectSettingsOverrides: { "project-a": {
      providerInstances: { codex: { enabled: false }, claudeAgent: { enabled: false } },
    } } },
  });
  const update = (await ui.rpcReply(6)).exit;
  assert.equal(update._tag, "Success");
  assert.deepEqual(writes, [["codex", false]]);
  assert.deepEqual(update.value.projectSettingsOverrides["project-a"].providerInstances.claudeAgent, { enabled: false });
  assert.ok(!host.requests.some(request => request.tag === "server.updateSettings"));

  await ui.send(reference, 7, "scheduledTasks.subscribe", {});
  const task = {
    id: "task-a", projectId: "project-a", threadId: threadA, title: "Daily review", prompt: "Summarize changes",
    enabled: false, workspaceStrategy: { type: "root" }, modelSelection: { instanceId: "codex", model: "model" },
    schedule: { type: "interval", everyMs: 60000 }, lastRunError: credentialCanary,
  };
  await host.send("7", [{ tasks: [task, { ...task, id: "foreign-task", threadId: "thread-c" },
    { ...task, id: "webhook-task", schedule: { type: "webhook", secret: credentialCanary } }], timeZone: "UTC" }]);
  const schedules = (await ui.rpcReply(7)).values[0];
  assert.deepEqual(schedules.tasks.map((row: { id: string }) => row.id), ["task-a"]);
  assert.doesNotMatch(JSON.stringify(schedules), new RegExp(credentialCanary));
  const verifyConnector = ui.bridge.connectorAuthorization().verify;
  ui.revoke();
  await assert.rejects(verifyConnector({
    loginId: "login-a", workspaceId: "workspace-a", viewGeneration: 1, userId: "owner", isCurrent: () => true,
  }, true));
});

test("Desktop main resolves stockBridge.connectorAuthorization per IPC call for admitted renderers and enforces it on /legacy/x", async (t) => {
  const userDataDir = mkdtempSync(join(tmpdir(), "cs-desktop-legacy-fence-"));
  t.after(() => rmSync(userDataDir, { recursive: true, force: true }));
  const runningEngine = await engine(t);
  const handlers = new Map<string, (event: unknown, payload?: unknown) => Promise<unknown>>();
  let currentFrame = { url: `${DESKTOP_APP_ORIGIN}/legacy/x` };
  const fakeWebContents = {
    get mainFrame() { return currentFrame; },
    send: () => {},
    on: () => {},
    setWindowOpenHandler: () => {},
  };
  const fakeAnonJwt = [
    Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
    Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm-test" })).toString("base64url"),
    "sig",
  ].join(".");
  const fakeRuntime: ElectronAppRuntimeLike = {
    app: {
      setAsDefaultProtocolClient: () => true,
      requestSingleInstanceLock: () => true,
      getPath: () => userDataDir,
      quit: () => {},
      on: () => {},
    },
    ipcMain: {
      handle: (channel, listener) => { handlers.set(channel, listener as (event: unknown, payload?: unknown) => Promise<unknown>); },
    },
    shell: { openExternal: async () => {} },
    dialog: {},
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (plain) => Buffer.from(`enc:${plain}`, "utf8"),
      decryptString: (buf) => buf.toString("utf8").replace(/^enc:/, ""),
    },
    session: {
      webRequest: { onHeadersReceived: () => {} },
      clearStorageData: async () => {},
      clearCache: async () => {},
      on: () => {},
    },
    createBrowserWindow: () => ({
      webContents: fakeWebContents,
      loadURL: async () => {},
      focus: () => {},
    }),
  };

  const fakeEmbeddedHost = {
    start: async () => {},
    stop: async () => {},
    addStatusListener: () => () => {},
    getStockEngineLease: () => runningEngine.lease,
    acquireStockEngineLease: async () => runningEngine.lease,
    getStatus: () => ({ state: "running" }),
    destroy: async () => {},
  } as unknown as Parameters<typeof createDesktopMain>[0]["embeddedHost"];

  const mainApp = createDesktopMain({
    electron: fakeRuntime,
    config: { apiUrl: "https://api.commonswarm.com", anonKey: fakeAnonJwt },
    preloadPath: "/tmp/preload.cjs",
    disableAutoUpdate: true,
    embeddedHost: fakeEmbeddedHost,
  });
  const started = await mainApp.start();
  t.after(() => started.host.destroy());

  let seenConnectorAuth: { signal: AbortSignal; verify: (ctx: PinnedAccountContext, write: boolean) => Promise<void> } | undefined;
  const origHandleIpc = started.host.handleIpc.bind(started.host);
  started.host.handleIpc = (channel, event, payload, stockConnectors) => {
    seenConnectorAuth = stockConnectors as typeof seenConnectorAuth;
    return origHandleIpc(channel, event, payload, stockConnectors);
  };

  const workspaceId = "11111111-1111-4111-8111-111111111111";
  const userId = "22222222-2222-4222-8222-222222222222";
  const pinned: PinnedAccountContext = {
    loginId: "login-admitted", workspaceId, viewGeneration: 1, userId, isCurrent: () => true,
  };

  // Negative check: app://commonswarm/legacy/x receives stockBridge.connectorAuthorization() (no URL carve-out)
  // and fails closed before registration.
  const listHandler = handlers.get(DESKTOP_IPC_CHANNELS.MCP_LIST_CONNECTORS);
  assert.ok(listHandler, "MCP_LIST_CONNECTORS handler must be registered");
  await listHandler({ sender: fakeWebContents, senderFrame: currentFrame }, { workspaceId });
  assert.ok(seenConnectorAuth, "app://commonswarm/legacy/x must still receive stockBridge.connectorAuthorization()");
  assert.equal(seenConnectorAuth.signal.aborted, true);
  await assert.rejects(() => seenConnectorAuth!.verify(pinned, false));

  // Positive control: after registering an admitted stock renderer, main.ts resolves a fresh
  // connectorAuthorization() per IPC call with a live (non-aborted) signal allowing read and write.
  currentFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  started.host.accounts.pinContext = () => pinned;
  started.host.resolveStockBinding = async () => ({
    ownerId: userId, workspaceId, seatId: "seat-a", projectId: "project-a", threadId: threadA,
    engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "binding-a", epoch: 1,
    role: "owner", canWrite: true, runtimeCeiling: "approval-required", provider: "codex", keyId: "local-key",
  });
  started.host.authorizeStockSettings = async () => ({
    workspaceRoot: userDataDir, providers: { codex: true },
  });
  started.host.watchStockBinding = async () => {};

  const registerHandler = handlers.get(DESKTOP_STOCK_CHANNELS.register);
  assert.ok(registerHandler, "stock register handler must be registered");
  const registered = await registerHandler(
    { sender: fakeWebContents, senderFrame: currentFrame },
    { seatId: "seat-a", threadId: threadA },
  ) as { ok: boolean };
  assert.equal(registered.ok, true, "stock renderer registration must succeed");

  seenConnectorAuth = undefined;
  await listHandler({ sender: fakeWebContents, senderFrame: currentFrame }, { workspaceId });
  assert.ok(seenConnectorAuth, "admitted stock renderer must receive stockBridge.connectorAuthorization()");
  assert.equal(seenConnectorAuth.signal.aborted, false, "admitted renderer must receive a live non-aborted signal");
  await seenConnectorAuth.verify(pinned, false);
  await seenConnectorAuth.verify(pinned, true);
});

test("stock RPC preserves numeric wire IDs (including 0), fences type confusion, and pipelines wsAckWindow chunks", { timeout: 12_000 }, async (t) => {
  const host = await engine(t);
  const ui = harness(t, host.lease);
  const { reference } = await ui.register();
  await ui.open(reference);

  // Invalid numeric IDs fail closed before forwarding.
  for (const badId of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    const bad = await ui.ipc.send({
      reference, id: "socket",
      frame: JSON.stringify({ _tag: "Request", id: badId, tag: "orchestration.subscribeThread", payload: { threadId: threadA }, headers: [] }),
    }) as { ok: boolean };
    assert.equal(bad.ok, false);
  }
  assert.equal(host.requests.length, 0);

  // Effect RPC sends numeric id: 0 for the first request; wire type must be preserved.
  const sub = await ui.ipc.send({
    reference, id: "socket",
    frame: JSON.stringify({ _tag: "Request", id: 0, tag: "orchestration.subscribeThread", payload: { threadId: threadA }, headers: [] }),
  }) as { ok: boolean };
  assert.equal(sub.ok, true);
  await host.send(0, [{ kind: "synchronized" }]);
  assert.strictEqual(host.requests[0]?.id, 0);

  // Pipeline 3 additional chunks before any Ack arrives (matching Effect RPC wsAckWindow: 4).
  for (let i = 0; i < 3; i++) {
    await host.send(0, [{ kind: "synchronized" }]);
  }
  // Wait for all 4 numeric Chunk frames to reach the renderer.
  let seenNumericChunks = 0;
  while (seenNumericChunks < 4) {
    const start = ui.events.length;
    seenNumericChunks = ui.events.filter((e) => e.kind === "message" && JSON.parse(e.frame!).requestId === 0).length;
    if (seenNumericChunks < 4) await ui.event((e) => e.kind === "message", start);
  }
  const chunkFrames = ui.events
    .filter((e) => e.kind === "message")
    .map((e) => JSON.parse(e.frame!));
  assert.equal(chunkFrames.length, 4);
  for (const frame of chunkFrames) {
    assert.strictEqual(frame.requestId, 0);
    assert.equal(frame._tag, "Chunk");
  }

  // Type-confused string "0" Chunk from upstream and string "0" Ack from renderer must NOT cross-match numeric 0.
  const beforeConfused = ui.events.length;
  host.sendRaw({ _tag: "Chunk", requestId: "0", values: [{ kind: "synchronized" }] });
  const confusedAck = await ui.ipc.send({
    reference, id: "socket",
    frame: JSON.stringify({ _tag: "Ack", requestId: "0" }),
  }) as { ok: boolean };
  assert.equal(confusedAck.ok, true);

  // Drain all 4 pending numeric Acks plus 1 unsolicited extra Ack; engine must receive exactly 4 numeric Acks.
  for (let i = 0; i < 5; i++) {
    const ackRes = await ui.ipc.send({
      reference, id: "socket",
      frame: JSON.stringify({ _tag: "Ack", requestId: 0 }),
    }) as { ok: boolean };
    assert.equal(ackRes.ok, true);
  }
  // Follow with a numeric request id: 1 to flush the socket queue cleanly.
  const proj = await ui.ipc.send({
    reference, id: "socket",
    frame: JSON.stringify({ _tag: "Request", id: 1, tag: "orchestration.getThreadProjection", payload: { threadId: threadA }, headers: [] }),
  }) as { ok: boolean };
  assert.equal(proj.ok, true);
  const exitEvent = await ui.event((e) => e.kind === "message" && JSON.parse(e.frame!).requestId === 1, beforeConfused);
  const exitFrame = JSON.parse(exitEvent.frame!);
  assert.strictEqual(exitFrame.requestId, 1);
  assert.equal(exitFrame.exit._tag, "Success");
  assert.equal(host.acks.length, 4);
  for (const ack of host.acks) {
    assert.strictEqual(ack._tag, "Ack");
    assert.strictEqual(ack.requestId, 0);
  }
  assert.equal(
    ui.events.slice(beforeConfused).some((e) => e.kind === "message" && JSON.parse(e.frame!).requestId === "0"),
    false,
  );

  // Overflowing the bounded unacknowledged chunk window (17 unacked chunks > 16) closes the socket fail-closed.
  const beforeOverflow = ui.events.length;
  for (let i = 0; i < 17; i++) {
    host.sendRaw({ _tag: "Chunk", requestId: 0, values: [{ kind: "synchronized" }] });
  }
  const closed = await ui.event((e) => e.kind === "close", beforeOverflow);
  assert.equal(closed.kind, "close");
});

test("owner-fenced native thread capabilities: model effort, provider switch, rich items, workspace tools, and terminal stay strictly contained", { timeout: 12_000 }, async (t) => {
  const workspaceDir = mkdtempSync(join(tmpdir(), "cs-stock-native-ws-"));
  t.after(() => rmSync(workspaceDir, { recursive: true, force: true }));
  const commands: Record<string, unknown>[] = [];
  const host = await engine(t, {
    permissions: [
      "orchestration:read", "orchestration:operate", "filesystem:read",
      "source-control:write", "terminal:read", "terminal:operate",
    ],
    onRpc: (request) => {
      if (request.tag === "projects.listEntries") return { entries: [{ path: "README.md", kind: "file" }], truncated: false };
      if (request.tag === "projects.readFile") return { relativePath: "README.md", contents: "hello", byteLength: 5, truncated: false };
      if (request.tag === "review.getDiffPreview") return { cwd: "/foreign/ignored", generatedAt: date, sources: [] };
      if (request.tag === "vcs.listRefs") return { refs: [{ name: "main", current: true, isDefault: true, worktreePath: workspaceDir }], isRepo: true, hasPrimaryRemote: false, nextCursor: null, totalCount: 1 };
      if (request.tag === "terminal.open") {
        return {
          threadId: threadA, terminalId: "term-1", cwd: workspaceDir, worktreePath: null,
          status: "running", pid: 1234, history: "$ ", exitCode: null, exitSignal: null, label: "zsh", updatedAt: date,
        };
      }
      if (request.tag === "terminal.write") return {};
      if (request.tag === "orchestration.getFullThreadDiff") return { threadId: threadA, fromTurnCount: 0, toTurnCount: 1, diff: "diff --git a/README.md b/README.md" };
      if (request.tag === "orchestration.forceStopThread") return { outcome: "shared", sharedWithThreadIds: ["thread-b", "thread-c"] };
      return undefined;
    },
  });

  const ui = harness(
    t,
    host.lease,
    async (_scope, command) => {
      commands.push(command);
      return { sequence: commands.length };
    },
    {
      authorizeSettings: async () => ({ workspaceRoot: workspaceDir, allowedProviders: ["codex", "claudeAgent", "antigravity"] }),
      writeProviderOverride: async () => {},
    },
    {
      workspaceRoot: workspaceDir,
      allowedProviders: ["codex", "claudeAgent", "antigravity"],
      allowTerminal: true,
      allowAcceptAlways: false,
    },
  );

  const { reference } = await ui.register();
  const session = await ui.http(reference, "/api/auth/session");
  assert.equal(session.ok, true);
  const perms = JSON.parse(session.data.body).permissions as string[];
  for (const required of ["orchestration:read", "orchestration:operate", "filesystem:read", "source-control:write", "terminal:read", "terminal:operate", "settings:write"]) {
    assert.ok(perms.includes(required), `missing permission ${required}`);
  }

  await ui.open(reference);

  // 1. Model capabilities (optionDescriptors for effort/reasoning) are preserved while secrets are stripped.
  await ui.send(reference, 1, "subscribeServerConfig", {});
  await host.send("1", [{
    type: "snapshot",
    config: {
      environment: { environmentId: engineEnvironmentId, platform: { os: "darwin", arch: "arm64" }, serverVersion: "1" },
      providers: [
        {
          driver: "codex", instanceId: "codex", displayName: "Codex", enabled: true, installed: true,
          version: "1.0.0", status: "ready", checkedAt: date, auth: { status: "authenticated", email: cookie },
          models: [{
            slug: "gpt-6-astra", name: "GPT-6 Astra", isCustom: false, isDefault: true,
            capabilities: {
              optionDescriptors: [{
                id: "reasoningEffort", label: "Effort", type: "select", role: "reasoning",
                options: [{ id: "medium", label: "Medium" }, { id: "high", label: "High" }],
              }],
            },
          }],
        },
        {
          driver: "claudeAgent", instanceId: "claudeAgent", displayName: "Claude", enabled: true, installed: true,
          version: "2.0.0", status: "ready", checkedAt: date, auth: { status: "authenticated" },
          models: [{ slug: "claude-opus-5-5", name: "Claude Opus", isCustom: false, isDefault: true, capabilities: null }],
        },
        {
          driver: "forbiddenCli", instanceId: "forbiddenCli", displayName: "Forbidden", enabled: true, installed: true,
          version: "0.1.0", status: "ready", checkedAt: date, auth: { status: "authenticated" }, models: [],
        },
      ],
    },
  }]);
  const cfgEvent = (await ui.rpcReply(1)).values[0];
  assert.deepEqual(cfgEvent.config.providers.map((p: { instanceId: string }) => p.instanceId), ["codex", "claudeAgent"]);
  assert.equal(cfgEvent.config.providers[0].models[0].capabilities.optionDescriptors[0].id, "reasoningEffort");
  assert.equal(cfgEvent.config.cwd, workspaceDir);
  noSecrets(cfgEvent);

  // 2. Effort update, provider switch, and safe @mention context succeed; disallowed provider, acceptAlways, and path escape fail closed.
  await ui.send(reference, 2, "orchestration.dispatchCommand", {
    type: "thread.model-selection.set", commandId: "cmd-effort", threadId: threadA,
    modelSelection: { instanceId: "codex", model: "gpt-6-astra", options: [{ id: "reasoningEffort", value: "high" }] },
  });
  assert.equal((await ui.rpcReply(2)).exit._tag, "Success");

  await ui.send(reference, 3, "orchestration.dispatchCommand", {
    type: "message.dispatch", commandId: "cmd-switch", threadId: threadA, messageId: "msg-switch",
    text: "continue with claude", attachments: [], dispatchMode: { type: "start_immediately" },
    modelSelection: { instanceId: "claudeAgent", model: "claude-opus-5-5", options: [{ id: "reasoningEffort", value: "high" }] },
    context: { version: 1, records: [{ version: 1, contextId: "ctx-1", label: "README.md", kind: "mention", path: "README.md" }] },
  });
  assert.equal((await ui.rpcReply(3)).exit._tag, "Success");

  await ui.send(reference, 4, "orchestration.dispatchCommand", {
    type: "provider.switch", commandId: "cmd-bad-provider", threadId: threadA,
    modelSelection: { instanceId: "forbiddenCli", model: "evil" },
  });
  assert.equal((await ui.rpcReply(4)).exit._tag, "Failure");

  await ui.send(reference, 5, "orchestration.dispatchCommand", {
    type: "runtime-request.respond", commandId: "cmd-accept-always", threadId: threadA,
    requestId: "req-1", decision: "acceptAlways",
  });
  assert.equal((await ui.rpcReply(5)).exit._tag, "Failure");

  await ui.send(reference, 6, "orchestration.dispatchCommand", {
    type: "message.dispatch", commandId: "cmd-bad-mention", threadId: threadA, messageId: "msg-bad",
    text: "read outside", attachments: [], dispatchMode: { type: "start_immediately" },
    context: { version: 1, records: [{ version: 1, contextId: "ctx-2", label: "passwd", kind: "mention", path: "../../etc/passwd" }] },
  });
  assert.equal((await ui.rpcReply(6)).exit._tag, "Failure");
  assert.equal(commands.length, 2);

  // 3. Rich native turn items (handoff, command_execution, reasoning) stream through while foreign thread items drop.
  // Also verify completion-marker and text-delta flags forward cleanly while afterSequence stays stripped.
  await ui.send(reference, 7, "orchestration.subscribeThread", {
    threadId: threadA,
    afterSequence: 999,
    requestCompletionMarker: true,
    acceptTextDeltas: true,
  });
  await host.send("7", [
    {
      kind: "event", sequence: 187,
      event: {
        id: "ev-handoff", threadId: threadA, type: "turn-item.updated", occurredAt: date,
        payload: {
          id: "item-handoff", threadId: threadA, runId: "run-2", nodeId: null, type: "handoff", ordinal: 2,
          status: "completed", title: "Switched to Claude", startedAt: date, completedAt: date, updatedAt: date,
          contextHandoffId: "ho-1", fromProviderThreadIds: ["pt-1"], toProviderThreadId: "pt-2",
          fromProviderInstanceIds: ["codex"], toProviderInstanceId: "claudeAgent", strategy: "full_thread_summary",
        },
      },
    },
    {
      kind: "event", sequence: 188,
      event: {
        id: "ev-foreign", threadId: "thread-b", type: "turn-item.updated", occurredAt: date,
        payload: {
          id: "item-foreign", threadId: "thread-b", runId: null, nodeId: null, type: "reasoning", ordinal: 1,
          status: "completed", title: null, startedAt: date, completedAt: date, updatedAt: date, text: "Workspace B secret", streaming: false,
        },
      },
    },
    {
      kind: "event", sequence: 189,
      event: {
        id: "ev-session", threadId: threadA, type: "provider-session.updated", occurredAt: date,
        payload: {
          id: "ps-1", driver: "codex", providerInstanceId: "codex", status: "running",
          cwd: "/private/other-host-dir", model: "gpt-6.2-astra", capabilities: {},
          startupPhaseThreadId: "thread-b", createdAt: date, updatedAt: date, lastError: null,
        },
      },
    },
  ]);
  const streamed = await ui.rpcReply(7);
  const subThreadReq = host.requests.find((r) => r.tag === "orchestration.subscribeThread");
  assert.deepEqual(subThreadReq?.payload, {
    threadId: threadA,
    requestCompletionMarker: true,
    acceptTextDeltas: true,
  });
  assert.equal(streamed.values.length, 2);
  assert.equal(streamed.values[0].event.payload.type, "handoff");
  assert.equal(streamed.values[1].event.payload.cwd, workspaceDir);
  assert.equal(streamed.values[1].event.payload.startupPhaseThreadId, undefined);
  noForeign(streamed);

  // 4. Scoped workspace tools, diffs, force-stop, and terminal work ONLY inside workspaceDir & threadA.
  await ui.send(reference, 8, "projects.readFile", { cwd: workspaceDir, relativePath: "README.md" });
  assert.equal((await ui.rpcReply(8)).exit._tag, "Success");

  await ui.send(reference, 9, "projects.readFile", { cwd: workspaceDir, relativePath: "../escape.txt" });
  assert.equal((await ui.rpcReply(9)).exit._tag, "Failure");

  await ui.send(reference, 10, "projects.listEntries", { cwd: "/etc" });
  assert.equal((await ui.rpcReply(10)).exit._tag, "Failure");

  await ui.send(reference, 11, "review.getDiffPreview", { cwd: workspaceDir });
  const previewReply = await ui.rpcReply(11);
  assert.equal(previewReply.exit._tag, "Success");
  assert.equal(previewReply.exit.value.cwd, workspaceDir);

  await ui.send(reference, 12, "vcs.listRefs", { cwd: workspaceDir });
  assert.equal((await ui.rpcReply(12)).exit._tag, "Success");

  await ui.send(reference, 13, "orchestration.getFullThreadDiff", { threadId: threadA, toTurnCount: 1 });
  assert.equal((await ui.rpcReply(13)).exit._tag, "Success");

  await ui.send(reference, 14, "orchestration.forceStopThread", { threadId: threadA });
  const stopReply = await ui.rpcReply(14);
  assert.equal(stopReply.exit._tag, "Success");
  assert.deepEqual(stopReply.exit.value.sharedWithThreadIds, []);
  noForeign(stopReply);

  await ui.send(reference, 15, "terminal.open", {
    threadId: threadA, terminalId: "term-1", cwd: workspaceDir,
    env: { LD_PRELOAD: "/evil.so", COMMONSWARM_PROJECT_ROOT: workspaceDir },
  });
  assert.equal((await ui.rpcReply(15)).exit._tag, "Success");
  const openReq = host.requests.find((r) => r.tag === "terminal.open");
  assert.deepEqual((openReq?.payload as { env: Record<string, string> }).env, { COMMONSWARM_PROJECT_ROOT: workspaceDir });

  await ui.send(reference, 16, "terminal.open", { threadId: "thread-b", terminalId: "term-1", cwd: workspaceDir });
  assert.equal((await ui.rpcReply(16)).exit._tag, "Failure");

  // Void RPC exits emit explicit { value: null } for Effect Schema.Void decoding.
  await ui.send(reference, 17, "terminal.write", { threadId: threadA, terminalId: "term-1", data: "pwd\r" });
  const writeReply = await ui.rpcReply(17);
  assert.equal(writeReply.exit._tag, "Success");
  assert.equal(Object.hasOwn(writeReply.exit, "value"), true);
  assert.equal(writeReply.exit.value, null);

  // Shell enrichment snapshots (resolvedRepositoryIdentityRoots) must drop rather than wiping active projects/threads.
  await ui.send(reference, 18, "orchestration.subscribeShell", {
    afterSequence: 55,
    requestCompletionMarker: true,
  });
  await host.send("18", [
    {
      kind: "snapshot",
      resolvedRepositoryIdentityRoots: [workspaceDir, "/private/foreign-root"],
      snapshot: { schemaVersion: 2, snapshotSequence: 56, projects: [], threads: [], archivedThreads: [] },
    },
    { kind: "synchronized", throughSequence: 56 },
  ]);
  const shellSync = await ui.rpcReply(18);
  const subShellReq = host.requests.find((r) => r.tag === "orchestration.subscribeShell");
  assert.deepEqual(subShellReq?.payload, { requestCompletionMarker: true });
  assert.deepEqual(shellSync.values, [{ kind: "synchronized" }]);

  // 5. Remote binding with allowTerminal: false cannot open terminal even with canWrite: true.
  const noTermUi = harness(t, host.lease, async () => ({ sequence: 1 }), undefined, {
    workspaceRoot: workspaceDir,
    allowedProviders: ["codex"],
    allowTerminal: false,
  });
  const noTermReg = await noTermUi.register();
  const noTermSession = await noTermUi.http(noTermReg.reference, "/api/auth/session");
  const noTermPerms = JSON.parse(noTermSession.data.body).permissions as string[];
  assert.ok(!noTermPerms.includes("terminal:read"));
  assert.ok(!noTermPerms.includes("terminal:operate"));
  await noTermUi.open(noTermReg.reference);
  await noTermUi.send(noTermReg.reference, 1, "terminal.open", { threadId: threadA, terminalId: "term-1", cwd: workspaceDir });
  assert.equal((await noTermUi.rpcReply(1)).exit._tag, "Failure");
});

test("provider enrollment admits an account trusted key through the broker resolver, with no disk approval", async (t) => {
  const { mkdirSync, readFileSync } = await import("node:fs");
  const { assertDesktopProviderEnrollment } = await import("../../src/host/broker/desktop-provider-access.ts");
  const { resolveHostStatePaths, writeHostEnrollmentFile, writeHostIdentityFile } = await import("../../src/host/cli/state.ts");
  const { HostBrokerError } = await import("../../src/host/broker/broker.ts");
  const { OWNER_ID, removeTempDirs, setupAccountTrustFixture } = await import("../../tests/support/account-trust-host.ts");

  const stateDir = mkdtempSync(join(tmpdir(), "cs-provider-account-key-"));
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));
  t.after(() => removeTempDirs());
  const embeddedWorkspace = join(stateDir, "Workspace");
  mkdirSync(embeddedWorkspace, { mode: 0o700 });
  // The embedded Desktop host: profile `embedded`, so account trust is its default pairing mode.
  const fixture = await setupAccountTrustFixture({
    stateDir,
    hostProfile: "embedded",
    brokerOptions: { embeddedWorkspace },
  });
  t.after(() => fixture.broker.close());
  const { broker, accountKey, identity } = fixture;
  assert.equal(broker.getEffectivePairingMode(), "account_auto");
  assert.equal(broker.getPolicy().pairing_mode, undefined, "the mode comes from the embedded profile, not from a saved choice");

  const paths = resolveHostStatePaths(stateDir);
  writeHostIdentityFile(paths, identity);
  writeHostEnrollmentFile(paths, {
    version: 1,
    device_id: identity.deviceId,
    device_generation: identity.deviceGeneration,
    owner_user_id: OWNER_ID,
    label: "This Mac",
    label_source: "auto",
    cloud_url: "https://api.commonswarm.com",
    relay_url: "wss://relay.commonswarm.com",
    engine_version: "0.9.0",
    enrolled_at: "2026-12-01T00:00:00.000Z",
    updated_at: "2026-12-01T00:00:00.000Z",
  });
  const owner = {
    ownerUserId: OWNER_ID,
    deviceId: identity.deviceId,
    deviceGeneration: identity.deviceGeneration,
    keyId: accountKey.keyId,
  };
  const admission = (keyId: string) => broker.resolveControlKeyAuthority(keyId).ok;
  // The engine answers the project list at once, so register runs through to its last check.
  (fixture.engineTransport as unknown as { subscribe: unknown }).subscribe = async (
    _method: string, _payload: unknown, callbacks: { onItem?: (item: unknown) => void },
  ) => {
    queueMicrotask(() => callbacks.onItem?.({
      snapshot: { projects: [{ id: "proj-local", workspaceRoot: embeddedWorkspace }], threads: [] },
    }));
    return async () => {};
  };
  const register = () => broker.subscribeLocalProjectProviders(
    { ...owner, projectId: "proj-local" },
    () => {},
    () => {},
  );
  /** The reason register refused, or null when it got past every ownership and pairing check. */
  const refusedAsOwner = async (run: () => unknown): Promise<string | null> => {
    try {
      const handle = await run();
      if (typeof handle === "function") await handle();
      return null;
    } catch (error) {
      const reason = error instanceof HostBrokerError ? error.code : (error as Error).message;
      return /local_owner_required|no longer paired|enrollment changed/.test(reason) ? reason : null;
    }
  };

  // Before the cloud vouches for the key it is refused on both paths.
  assert.throws(() => assertDesktopProviderEnrollment(stateDir, owner, admission), /no longer paired/);
  assert.equal(await refusedAsOwner(register), "local_owner_required");

  await fixture.admitAccountKey();
  assert.equal(
    readFileSync(paths.trustedControlKeysPath, "utf8").includes(accountKey.keyId),
    false,
    "the account key was never approved on this host's disk",
  );

  // The broker's resolver admits it; the helper returns the host paths and register goes through.
  assert.equal(assertDesktopProviderEnrollment(stateDir, owner, admission).enrollmentPath, paths.enrollmentPath);
  assert.equal(await refusedAsOwner(register), null, "register is not refused for the account trusted key");
  // A caller with no resolver may only vouch for keys approved on this host: still refused.
  assert.throws(() => assertDesktopProviderEnrollment(stateDir, owner), /no longer paired/);
  // The enrollment is still checked: another owner, device or generation is refused.
  for (const wrong of [
    { ...owner, ownerUserId: "99999999-9999-4999-8999-999999999999" },
    { ...owner, deviceId: "00000000-0000-4000-8000-00000000dead" },
    { ...owner, deviceGeneration: owner.deviceGeneration + 1 },
  ]) {
    assert.throws(() => assertDesktopProviderEnrollment(stateDir, wrong, admission), /enrollment changed/);
  }

  // Manual pairing takes the admission away again, at once.
  broker.setLocalPairingMode("manual_sas");
  assert.throws(() => assertDesktopProviderEnrollment(stateDir, owner, admission), /no longer paired/);
  assert.equal(await refusedAsOwner(register), "local_owner_required");
});

test("stock bridge preserves full-access runtimeCeiling and intersects provider supportedRuntimeModes", async (t) => {
  const host = await engine(t, {
    onRpc: (request) => {
      if (request.tag === "server.getConfig") {
        return {
          environment: {
            environmentId: engineEnvironmentId,
            serverVersion: "1.0.0",
            platform: { os: "darwin", arch: "arm64" },
            capabilities: { threadStop: true },
          },
          providers: [
            {
              driver: "antigravity",
              instanceId: "antigravity",
              displayName: "Antigravity",
              enabled: true,
              installed: true,
              version: "1.0.0",
              status: "ready",
              checkedAt: "2026-12-10T00:00:00.000Z",
              auth: { status: "authenticated" },
              models: [],
            },
            {
              driver: "codex",
              instanceId: "codex",
              displayName: "Codex",
              enabled: true,
              installed: true,
              version: "1.0.0",
              status: "ready",
              checkedAt: "2026-12-10T00:00:00.000Z",
              auth: { status: "authenticated" },
              models: [],
              supportedRuntimeModes: ["approval-required", "auto"],
            },
          ],
          settings: {},
          keybindings: [],
          issues: [],
        };
      }
      return undefined;
    },
  });
  const commands: Record<string, unknown>[] = [];
  const fullUi = harness(
    t,
    host.lease,
    async (_scope, command) => {
      commands.push(command);
      return { sequence: commands.length };
    },
    undefined,
    {
      runtimeCeiling: "full-access",
      provider: "antigravity",
      allowedProviders: ["antigravity", "codex"],
    },
  );
  const { reference } = await fullUi.register();
  await fullUi.open(reference);

  await fullUi.send(reference, 1, "server.getConfig", {});
  const configReply = await fullUi.rpcReply(1);
  assert.equal(configReply.exit._tag, "Success");
  const configValue = configReply.exit.value as {
    providers: Array<{ instanceId: string; supportedRuntimeModes: string[] }>;
    settings: { defaultRuntimeMode: string };
  };
  assert.equal(configValue.settings.defaultRuntimeMode, "full-access");
  const ag = configValue.providers.find((p) => p.instanceId === "antigravity");
  const codex = configValue.providers.find((p) => p.instanceId === "codex");
  assert.deepEqual(ag?.supportedRuntimeModes, ["approval-required", "auto-accept-edits", "auto", "full-access"]);
  assert.deepEqual(codex?.supportedRuntimeModes, ["approval-required", "auto"]);

  await fullUi.send(reference, 2, "orchestration.dispatchCommand", {
    type: "thread.runtime-mode.set",
    commandId: "mode-full",
    threadId: threadA,
    runtimeMode: "full-access",
  });
  assert.equal((await fullUi.rpcReply(2)).exit._tag, "Success");
  assert.deepEqual(commands, [{
    type: "thread.runtime-mode.set",
    commandId: "mode-full",
    threadId: threadA,
    runtimeMode: "full-access",
  }]);

  // Under an auto ceiling, full-access is omitted from supportedRuntimeModes and clamped to auto.
  const autoCommands: Record<string, unknown>[] = [];
  const autoUi = harness(
    t,
    host.lease,
    async (_scope, command) => {
      autoCommands.push(command);
      return { sequence: autoCommands.length };
    },
    undefined,
    {
      runtimeCeiling: "auto",
      provider: "antigravity",
      allowedProviders: ["antigravity"],
    },
  );
  const autoReg = await autoUi.register();
  await autoUi.open(autoReg.reference);
  await autoUi.send(autoReg.reference, 1, "server.getConfig", {});
  const autoConfigReply = await autoUi.rpcReply(1);
  assert.equal(autoConfigReply.exit._tag, "Success");
  const autoProviders = (autoConfigReply.exit.value as {
    providers: Array<{ instanceId: string; supportedRuntimeModes: string[] }>;
  }).providers;
  assert.deepEqual(autoProviders[0]?.supportedRuntimeModes, ["approval-required", "auto-accept-edits", "auto"]);

  await autoUi.send(autoReg.reference, 2, "orchestration.dispatchCommand", {
    type: "thread.runtime-mode.set",
    commandId: "mode-clamped",
    threadId: threadA,
    runtimeMode: "full-access",
  });
  assert.equal((await autoUi.rpcReply(2)).exit._tag, "Success");
  assert.deepEqual(autoCommands, [{
    type: "thread.runtime-mode.set",
    commandId: "mode-clamped",
    threadId: threadA,
    runtimeMode: "auto",
  }]);
});
