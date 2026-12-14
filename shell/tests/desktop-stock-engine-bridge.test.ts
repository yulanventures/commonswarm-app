import assert from "node:assert/strict";
import { clampManagedRuntimeMode } from "../packages/upstream-orchestration/src/generated/contracts/managedPolicy.ts";
import { ServerConfigStreamEvent } from "../packages/upstream-orchestration/src/generated/contracts/server.ts";
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { stockPreviewNavigationUrl } from "../../src/host/broker/stock-preview-rpc.ts";
import { stockPreviewHttpRequest, stockPreviewUploadForm, STOCK_PREVIEW_MAX_UPLOAD_BYTES } from "../../src/host/broker/stock-preview.ts";
import { evaluateDesktopBeforeRequest } from "../apps/desktop/src/electron-entry.ts";
import { createRequire } from "node:module";
import { once } from "node:events";
import test, { type TestContext } from "node:test";

import type { WebSocket, WebSocketServer } from "../apps/desktop/node_modules/@types/ws/index.d.ts";
import { deriveDesktopReadinessProof } from "../../src/host/engine-adapter/embedded-launcher.ts";
import { sanitizeLocalProviderSummary } from "../../src/host/engine-adapter/local-provider-auth.ts";
import { scopedRpcInput, scopedThreadHandoffState, STOCK_THREAD_ID } from "../../src/host/broker/stock-scope.ts";
import { stockCommand, stockProjectProviderOverrides, stockScheduleWrite, stockThreadContextId } from "../../src/host/broker/stock-commands.ts";
import {
  REMOTE_STOCK_MAX_QUEUED_EVENTS,
  REMOTE_STOCK_MAX_QUEUED_EVENT_BYTES,
  RemoteStockSession,
} from "../../src/host/broker/remote-stock-session.ts";
import {
  DEVICE_HUB_SETTINGS_RECHECK_MS, STOCK_DENIAL_REASONS, type StockOwnerRpcPort, type StockProviderSetupPort,
} from "../../src/host/broker/stock-engine-bridge.ts";
import {
  STOCK_OWNER_RPC_WRITES, stockOwnerRpcInput, stockOwnerRpcResult,
} from "../../src/host/broker/stock-provider-setup.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import type { StockBinding } from "../packages/contracts/src/stock-scope.ts";
import {
  StockEngineBridge, type StockEngineLease, type StockSocketEvent,
} from "../apps/desktop/src/stock-engine-bridge.ts";
import { createStockPreloadApi } from "../apps/desktop/src/preload.ts";
import { DESKTOP_APP_ORIGIN, DESKTOP_IPC_CHANNELS, DESKTOP_STOCK_CHANNELS, DESKTOP_STOCK_EVENT } from "../apps/desktop/src/constants.ts";
import { createDesktopMain, type ElectronAppRuntimeLike } from "../apps/desktop/src/main.ts";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  OrchestrationV2GetNativeChildWorkResult, OrchestrationV2GetWorkflowScriptResult,
  OrchestrationV2ShellHttpSnapshot, OrchestrationV2ShellStreamItem,
  OrchestrationV2ThreadBoundedSnapshot, OrchestrationV2ThreadStreamItem,
} from "../packages/upstream-orchestration/src/generated/contracts/orchestrationV2.ts";
import {
  PullRequestActivity, PullRequestDetail, PullRequestLinkedThreadsResult,
  PullRequestListResult, PullRequestRefreshSignal, PullRequestRoutingResult,
} from "../packages/upstream-orchestration/src/generated/contracts/pullRequest.ts";
import {
  IssueListResult, IssueTrackerConnection,
} from "../packages/upstream-orchestration/src/generated/contracts/issue.ts";

import {
  REMOTE_SOCKET_MAX_INBOUND_QUEUED,
  REMOTE_SOCKET_MAX_INFLIGHT_SENDS,
  REMOTE_SOCKET_MAX_OUTBOUND_QUEUED,
  REMOTE_SOCKET_MAX_QUEUED_BYTES,
  readStockEnvironment, readStockMarker, readStockSocketUrl, selectStockSeat, stockFetch, stockSocket,
} from "../apps/web/src/upstream-shims/lib/stock-ipc.ts";
import {
  openRemoteStock,
  releaseRemoteStock,
  remoteStockEnvironments,
  updateRemoteStock,
} from "../apps/web/src/upstream-shims/lib/stock-remote.ts";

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
  preview?: {
    socket: (socket: WebSocket, url: URL) => void;
    http: (url: URL, req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) => void;
  };
  generation?: number;
  invalidProof?: boolean;
  closeProof?: boolean;
  permissions?: readonly string[];
  onHttp?: (path: string) => unknown | undefined;
  onRpc?: (request: { id: string | number; tag: string; payload: unknown }) => unknown | undefined;
  onSubscribe?: (
    request: { id: string | number; tag: string; payload: unknown },
    push: (values: unknown[]) => void,
  ) => boolean;
} = {}) {
  const calls: Array<{ path: string; headers: Record<string, unknown>; body?: unknown }> = [];
  const pending = deferred();
  const aborted = deferred();
  const streamCancelled = deferred();
  const socketClosed = deferred();
  let hold = false;
  let reportedEnvironmentId = engineEnvironmentId;
  let resourceMode: "normal" | "stream" | "redirect" | "credential" = "normal";
  let resourceContentType = "image/png";
  const server = createServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    const headers = { ...req.headers };
    calls.push({ path: url.pathname, headers });
    if (url.pathname.endsWith("/desktop-readiness")) {
      if (options.closeProof) res.setHeader("connection", "close");
      res.end(options.invalidProof ? "invalid proof" : deriveDesktopReadinessProof(proofSecret, url.searchParams.get("challenge")!));
      return;
    }
    if (options.preview && (url.pathname.startsWith("/api/preview-stream/") || url.pathname === "/api/auth/websocket-ticket/media")) {
      return options.preview.http(url, req, res);
    }
    const data = () => {
      if (options.onHttp) {
        const custom = options.onHttp(url.pathname);
        if (custom !== undefined) return custom;
      }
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
      res.setHeader("content-type", resourceContentType);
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
    const out = data();
    if (out instanceof Promise) {
      void out.then((resolved) => {
        if (!res.writableEnded) res.end(JSON.stringify(resolved));
      });
    } else {
      res.end(JSON.stringify(out));
    }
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
      if (options.preview && req.url?.startsWith("/api/preview-stream/ws?")) {
        return options.preview.socket(connection, new URL(req.url, "http://127.0.0.1"));
      }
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
        } else if (options.onSubscribe && options.onSubscribe(request, (values) => {
          connection.send(JSON.stringify({ _tag: "Chunk", requestId: request.id, values }));
        })) {
          // Subscription handled by test callback.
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
    resourceContentType: (mime: string) => { resourceContentType = mime; },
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
  settings?: Pick<BridgeOptions,
    "authorizeSettings" | "authorizeScheduleRead" | "onDenied" | "ownerRpc" | "providerSetup" | "writeProviderOverride" |
    "writeSchedule" | "listSideChats" | "previewFence" | "previewDynamicFloor" | "openPreviewExternal">,
  scopeOverrides?: Partial<StockBinding>,
  holdReceipts = false,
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
      if (holdReceipts && pair[0] === "stockStream" && (payload as { action?: string }).action === "received") {
        return { ok: true };
      }
      const reply = await bridge.invoke(pair[0] as keyof typeof DESKTOP_STOCK_CHANNELS, sender, payload);
      replies.push(reply);
      return reply;
    },
    on: (channel, listener) => { assert.equal(channel, DESKTOP_STOCK_EVENT); listeners.add(listener); },
    removeListener: (_channel, listener) => { listeners.delete(listener); },
  });
  const register = async () => {
    const result = await ipc.register({ threadId: threadA, seatId: "seat-a" }) as {
      ok: boolean; data: { reference: string; environmentId: string; previewKey?: string };
    };
    assert.equal(result.ok, true);
    return result.data;
  };
  const http = (reference: string, path: string, extra: Record<string, unknown> = {}) =>
    ipc.http({ reference, id: "request", segments: path.slice(1).split("/"), method: "GET", ...extra }) as Promise<{
      ok: boolean; data: { status: number; headers: [string, string][]; body: string };
    }>;
  const httpJson = async (reference: string, path: string, extra: Record<string, unknown> = {}) => {
    const res = await http(reference, path, extra);
    assert.equal(res.ok, true, `expected HTTP ${path} to succeed`);
    return JSON.parse(res.data.body) as Record<string, unknown>;
  };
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
  const rpcChunk = async (id: number, occurrence = 0) => {
    let seen = 0;
    const matches = (ev: StockSocketEvent) => {
      if (ev.kind !== "message" || !ev.frame) return false;
      const parsed = JSON.parse(ev.frame);
      return parsed._tag === "Chunk" && parsed.requestId === String(id);
    };
    const existing = events.filter(matches);
    if (existing.length > occurrence) return JSON.parse(existing[occurrence]!.frame!);
    seen = existing.length;
    const ready = deferred<Record<string, unknown>>();
    const remove = ipc.onEvent((value) => {
      const ev = value as StockSocketEvent;
      if (!matches(ev)) return;
      if (seen === occurrence) {
        remove();
        ready.resolve(JSON.parse(ev.frame!));
      }
      seen++;
    });
    return ready.promise;
  };
  return { bridge, sender, frame, window, ipc, events, replies, register, http, httpJson, event, open, send, rpcReply, rpcChunk,
    revoke: () => { scope = null; revoked?.(); },
    // The binding stops resolving, with no watch signal: only the next authority check can notice.
    drop: () => { scope = null; },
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
    ["orchestration.searchThreadStream", { query: "private" }],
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

const codexRequestId = "runtime-request:provider:codex:provider-turn:provider-turn%3Aprovider%3Acodex%3Anative-turn%3A01a26fd5-426d-7ea2-a4d2-931f23886a49:native-request:mcp-elicitation%3At3-code:fcab8d9f-fb91-4049-b23c-c0f7478a4743";
const engineIdScope: StockBinding = {
  ownerId: "owner", workspaceId: "workspace-a", seatId: "seat-a", projectId: "project-a", threadId: threadA,
  engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "binding-a", epoch: 1,
  role: "owner", localOwner: true, canWrite: true, keyId: "local-key", runtimeCeiling: "approval-required", provider: "codex",
};

test("stock commands preserve encoded engine identities through bridge dispatch", async (t) => {
  const host = await engine(t);
  const dispatched: Record<string, unknown>[] = [];
  const ui = harness(t, host.lease, async (_scope, command) => {
    dispatched.push(command);
    return { sequence: dispatched.length };
  });
  const { reference } = await ui.register();
  await ui.open(reference);
  const runId = "run:thread%3Aproject%3A".padEnd(115, "a");
  const scopeId = "scope:thread%3Aproject%3A".padEnd(128, "b");
  const checkpointId = ("checkpoint:" + encodeURIComponent(scopeId)).padEnd(166, "c");
  const inputs = [
    { type: "runtime-request.respond", requestId: codexRequestId, decision: "accept" },
    { type: "runtime-request.respond", requestId: codexRequestId, decision: "decline" },
    { type: "thread.user-input.dismiss", requestId: codexRequestId },
    { type: "checkpoint.rollback", scopeId, checkpointId },
    { type: "run.interrupt", runId },
  ];
  for (const [index, input] of inputs.entries()) {
    const command = { ...input, commandId: "cmd-" + index, threadId: threadA };
    const expected = input.type === "run.interrupt" ? { ...command, holdQueue: true } : command;
    assert.deepEqual(stockCommand(command, threadA, "approval-required", () => false), expected);
    await ui.send(reference, index + 1, "orchestration.dispatchCommand", command);
    assert.equal((await ui.rpcReply(index + 1)).exit._tag, "Success");
    assert.deepEqual(dispatched[index], expected);
  }
});

test("stock scope preserves composite turn items, MCP app targets and handoffs", () => {
  const turnItemId = ("turn-item:" + encodeURIComponent(codexRequestId)).padEnd(258, "x");
  assert.equal(turnItemId.length, 258);
  const start = { threadId: threadA, environmentId: "env-b", projectId: "project-b", turnItemId };
  assert.deepEqual(scopedRpcInput("threadHandoff.start", start, engineIdScope, () => false), start);
  const app = { threadId: threadA, itemId: turnItemId, name: "lookup" };
  assert.deepEqual(scopedRpcInput("mcpApps.toolInfo", app, engineIdScope, () => false), app);
  const state = { state: "pending", handoffId: "handoff:thread%3Aproject", environmentId: "env-b", label: "Device" };
  assert.deepEqual(scopedThreadHandoffState(state, value => value), state);
});

test("engine IDs reject malformed or unsafe input and leave short identifiers strict", () => {
  const base = { commandId: "cmd", threadId: threadA };
  const dismiss = { ...base, type: "thread.user-input.dismiss", requestId: "request" };
  const sanitize = (command: unknown) => stockCommand(command, threadA, "approval-required", () => true);
  assert.ok(sanitize({ ...dismiss, requestId: "a".repeat(512) }));
  for (const requestId of ["", null, 1, "%3Astart", "a%ZZ", "a%", "a%3", "a%2e", "a%2E", "a%2f", "a%5c",
    "a%00", "a..b", "a/b", "a\\b", "a\x00", "a\n", "a b", "a".repeat(513)]) {
    assert.equal(sanitize({ ...dismiss, requestId }), null, JSON.stringify(requestId));
  }
  for (const id of ["a%3Ab", "a".repeat(129)]) {
    assert.equal(sanitize({ ...dismiss, commandId: id }), null);
    const overrides = { "project-a": { providerInstances: { [id]: { enabled: true } } } };
    assert.deepEqual(stockProjectProviderOverrides(overrides, "project-a", [id]), {});
    const start = { threadId: threadA, environmentId: "env-b", projectId: id };
    assert.equal(scopedRpcInput("threadHandoff.start", start, engineIdScope, () => false), null);
    assert.equal(sanitize({
      ...base, type: "message.dispatch", messageId: "message", text: "hello", dispatchMode: { type: "start_immediately" },
      attachments: [{ id, type: "image", name: "asset.png", mimeType: "image/png", sizeBytes: 8 }],
    }), null);
  }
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

  // A refused stock request is noted in the debug log as an allowlisted action and a reason code, nothing else.
  const denialCanary = "synthetic-denial-secret";
  const caller = { sender: fakeWebContents, senderFrame: currentFrame };
  const reference = (registered as unknown as { data: { reference: string } }).data.reference;
  const openHandler = handlers.get(DESKTOP_STOCK_CHANNELS.open)!;
  const sendHandler = handlers.get(DESKTOP_STOCK_CHANNELS.send)!;
  assert.equal((await openHandler(caller, { reference, id: "socket", path: "ws" }) as { ok: boolean }).ok, true);
  const refused = async (id: number, tag: string, payload: unknown) => {
    const frame = JSON.stringify({ _tag: "Request", id: String(id), tag, payload });
    // The send is refused until the engine socket reports open, so it is retried until it is taken.
    while (!(await sendHandler(caller, { reference, id: "socket", frame }) as { ok: boolean }).ok) {
      await new Promise((done) => setTimeout(done, 10));
    }
  };
  await refused(1, "scheduledTasks.runNow", { id: "task-" + denialCanary });
  await refused(2, "scheduledTasks.runNow", { id: "task-" + denialCanary });
  await refused(3, "private.method?token=" + denialCanary, { secret: denialCanary, path: "/private/host/path" });
  const noted = started.host.debugLog.snapshot().filter((entry) => entry.action.startsWith("stock:"));
  assert.deepEqual(noted.map((entry) => [entry.level, entry.category, entry.action, entry.code, entry.summary]), [
    ["warn", "host", "stock:scheduledtasks.runnow", "stock_invalid_input", "The scoped engine request input was refused."],
    ["warn", "host", "stock:other", "stock_invalid_input", "The scoped engine request input was refused."],
  ], "a repeat within five seconds is noted once, and an unlisted method is noted as other");
  started.host.recordStockDenial("/private/host/path?token=" + denialCanary, denialCanary);
  const unlisted = started.host.debugLog.snapshot().at(-1)!;
  assert.deepEqual([unlisted.action, unlisted.code], ["stock:other", "unknown_error"]);
  assert.doesNotMatch(JSON.stringify(started.host.debugLog.snapshot()) + started.host.formatDebugLogText(),
    new RegExp(denialCanary + "|/private/host/path|token=|" + threadA));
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

test("local-owner stock bridge admits scoped subagent family, contained worktree paths, and subagent.stop while keeping remote/viewer fail-closed", async (t) => {
  const workspaceDir = mkdtempSync(join(tmpdir(), "cs-stock-family-ws-"));
  const outsideDir = mkdtempSync(join(tmpdir(), "cs-stock-family-out-"));
  const childWt = join(workspaceDir, ".worktrees", "child-1");
  const escapeLink = join(workspaceDir, ".worktrees", "escape-link");
  mkdirSync(childWt, { recursive: true });
  symlinkSync(outsideDir, escapeLink);
  const canonicalChildWt = realpathSync(childWt);
  t.after(() => {
    rmSync(workspaceDir, { recursive: true, force: true });
    rmSync(outsideDir, { recursive: true, force: true });
  });

  const child1 = "thread:project:11111111-1111-4111-8111-111111111111:33333333-3333-4333-8333-333333333333";
  const childGrand = "thread:project:11111111-1111-4111-8111-111111111111:44444444-4444-4444-8444-444444444444";
  const child2 = "thread:project:11111111-1111-4111-8111-111111111111:55555555-5555-4555-8555-555555555555";
  const childForeignProj = "thread:project:99999999-9999-4999-8999-999999999999:66666666-6666-4666-8666-666666666666";
  const childForeignEnv = "thread:project:11111111-1111-4111-8111-111111111111:88888888-8888-4888-8888-888888888881";
  const childMissingEnv = "thread:project:11111111-1111-4111-8111-111111111111:88888888-8888-4888-8888-888888888882";
  const childContradictParent = "thread:project:11111111-1111-4111-8111-111111111111:88888888-8888-4888-8888-888888888883";
  const childParentMismatch = "thread:project:11111111-1111-4111-8111-111111111111:88888888-8888-4888-8888-888888888884";
  const childContradictFork = "thread:project:11111111-1111-4111-8111-111111111111:88888888-8888-4888-8888-888888888885";
  const childContradictRoot = "thread:project:11111111-1111-4111-8111-111111111111:88888888-8888-4888-8888-888888888886";

  const familyThreads = [
    {
      ...threadDefaults,
      id: threadA,
      projectId: "project-a",
      title: "Authorized root",
      worktreePath: workspaceDir,
      runningSubagentCount: 2,
      pendingBackgroundTasks: [
        {
          kind: "subagent",
          taskId: "sub-1",
          sourceThreadId: threadA,
          childThreadId: child1,
          providerInstanceId: "codex",
          description: "Investigate test suite",
          awaited: true,
        },
        {
          kind: "command",
          taskId: "cmd-foreign",
          sourceThreadId: "thread-c",
          description: "Foreign seat background task",
        },
      ],
    },
    {
      ...threadDefaults,
      id: child1,
      projectId: "project-a",
      title: "Delegated child 1",
      worktreePath: childWt,
      lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: child1 },
      delegatedFrom: { environmentId: engineEnvironmentId, threadId: threadA, title: "Authorized root" },
    },
    {
      ...threadDefaults,
      id: childGrand,
      projectId: "project-a",
      title: "Grandchild subagent",
      worktreePath: join(escapeLink, "nested-uncreated"),
      lineage: { parentThreadId: child1, relationshipToParent: "subagent", rootThreadId: child1 },
      delegatedFrom: { environmentId: engineEnvironmentId, threadId: child1, title: "Delegated child 1" },
    },
    {
      ...threadDefaults,
      id: childForeignProj,
      projectId: "project-b",
      title: "Foreign project spoofed delegate",
      worktreePath: outsideDir,
      delegatedFrom: { environmentId: engineEnvironmentId, threadId: threadA, title: "Authorized root" },
    },
    {
      ...threadDefaults,
      id: childForeignEnv,
      projectId: "project-a",
      title: "Foreign engine delegated child",
      worktreePath: childWt,
      lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: childForeignEnv },
      delegatedFrom: { environmentId: driftedEnvironmentId, threadId: threadA, title: "Foreign engine root" },
    },
    {
      ...threadDefaults,
      id: childMissingEnv,
      projectId: "project-a",
      title: "Missing env delegated child",
      worktreePath: childWt,
      delegatedFrom: { threadId: threadA, title: "No environmentId" },
    },
    {
      ...threadDefaults,
      id: childContradictParent,
      projectId: "project-a",
      title: "Contradictory lineage parent",
      worktreePath: childWt,
      lineage: { parentThreadId: "thread-c", relationshipToParent: "subagent", rootThreadId: "thread-c" },
      delegatedFrom: { environmentId: engineEnvironmentId, threadId: threadA, title: "Authorized root" },
    },
    {
      ...threadDefaults,
      id: childParentMismatch,
      projectId: "project-a",
      title: "Lineage parent differs from delegatedFrom parent",
      worktreePath: childWt,
      lineage: { parentThreadId: child1, relationshipToParent: "subagent", rootThreadId: child1 },
      delegatedFrom: { environmentId: engineEnvironmentId, threadId: threadA, title: "Authorized root" },
    },
    {
      ...threadDefaults,
      id: childContradictFork,
      projectId: "project-a",
      title: "Fork relationship with delegatedFrom",
      worktreePath: childWt,
      lineage: { parentThreadId: threadA, relationshipToParent: "fork", rootThreadId: threadA },
      delegatedFrom: { environmentId: engineEnvironmentId, threadId: threadA, title: "Authorized root" },
    },
    {
      ...threadDefaults,
      id: childContradictRoot,
      projectId: "project-a",
      title: "Foreign rootThreadId with delegatedFrom",
      worktreePath: childWt,
      lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: "thread-c" },
      delegatedFrom: { environmentId: engineEnvironmentId, threadId: threadA, title: "Authorized root" },
    },
    {
      ...threadDefaults,
      id: "thread-c",
      projectId: "project-a",
      title: "Unrelated sibling seat",
      worktreePath: workspaceDir,
    },
  ];

  let pushShell: ((values: unknown[]) => void) | undefined;
  const host = await engine(t, {
    onHttp: (path) => {
      if (path === "/.well-known/t3/environment") {
        return {
          environmentId: engineEnvironmentId,
          serverVersion: "1.0.0",
          platform: { os: "darwin", arch: "arm64" },
          orchestrationProtocolVersion: 2,
          capabilities: { threadStop: true, shellThreadFamilies: true },
        };
      }
      if (path === "/api/orchestration/shell") {
        return {
          schemaVersion: 2,
          snapshotSequence: 5,
          projects: [
            { id: "project-a", title: "Project A", workspaceRoot: workspaceDir, defaultModelSelection: null, createdAt: date, updatedAt: date, scripts: [] },
            { id: "project-b", title: "Project B", workspaceRoot: outsideDir, defaultModelSelection: null, createdAt: date, updatedAt: date, scripts: [] },
          ],
          threads: familyThreads,
          archivedThreads: [],
        };
      }
      if (path === encodedThreadPath + "/bounded") {
        return {
          snapshotSequence: 5,
          historyCursor: null,
          hasMoreHistory: false,
          projection: {
            thread: familyThreads[0],
            runs: [{ id: "run-1", threadId: threadA, ordinal: 1, status: "running", providerInstanceId: "codex", requestedAt: date, createdAt: date, updatedAt: date }],
            attempts: [],
            nodes: [],
            subagents: [
              { id: "sub-1", threadId: threadA, runId: "run-1", childThreadId: child1, worktreePath: childWt, origin: "app_owned", status: "running" },
              { id: "sub-escape", threadId: threadA, runId: "run-1", childThreadId: childGrand, worktreePath: escapeLink, origin: "app_owned", status: "running" },
              { id: "sub-foreign", threadId: "thread-c", runId: "run-9", childThreadId: child2, worktreePath: outsideDir, origin: "app_owned", status: "running" },
            ],
            providerSessions: [],
            providerThreads: [],
            providerTurns: [],
            runtimeRequests: [],
            messages: [],
            plans: [],
            turnItems: [
              {
                id: "item-sub-1",
                threadId: threadA,
                runId: "run-1",
                nodeId: null,
                type: "subagent",
                ordinal: 1,
                status: "running",
                title: "Delegate worker",
                startedAt: date,
                completedAt: null,
                updatedAt: date,
                subagentId: "sub-1",
                origin: "app_owned",
                driver: "codex",
                providerInstanceId: "codex",
                childThreadId: child1,
                worktreePath: childWt,
              },
            ],
            checkpointScopes: [],
            checkpoints: [],
            contextHandoffs: [],
            contextTransfers: [],
            visibleTurnItems: [],
            updatedAt: date,
          },
        };
      }
      return undefined;
    },
    onRpc: (request) => {
      if (request.tag === "server.getConfig") {
        return {
          environment: {
            environmentId: engineEnvironmentId,
            serverVersion: "1.0.0",
            platform: { os: "darwin", arch: "arm64" },
            capabilities: { threadStop: true, shellThreadFamilies: true },
          },
          shellThreadFamilies: true,
          providers: [],
          settings: {},
          keybindings: [],
          issues: [],
        };
      }
      if (request.tag === "orchestration.getThreadFamily") {
        return { snapshotSequence: 5, threads: familyThreads };
      }
      if (request.tag === "pullRequests.linkedThreads") {
        return {
          threads: [
            { id: threadA, projectId: "project-a", title: "Authorized root", archivedAt: null },
            { id: child1, projectId: "project-a", title: "Delegated child 1", archivedAt: null },
            { id: childGrand, projectId: "project-a", title: "Grandchild subagent", archivedAt: null },
            { id: "thread-c", projectId: "project-a", title: "Unrelated sibling seat", archivedAt: null },
          ],
        };
      }
      return undefined;
    },
    onSubscribe: (request, push) => {
      if (request.tag === "orchestration.subscribeShell") {
        pushShell = push;
        push([
          {
            kind: "thread.updated",
            location: "active",
            thread: {
              ...threadDefaults,
              id: child2,
              projectId: "project-a",
              title: "Live spawned child",
              worktreePath: childWt,
              lineage: { parentThreadId: threadA, relationshipToParent: "subagent", rootThreadId: threadA },
              delegatedFrom: { environmentId: engineEnvironmentId, threadId: threadA, title: "Authorized root" },
            },
          },
          {
            kind: "thread.updated",
            location: "active",
            thread: { ...threadDefaults, id: "thread-c", projectId: "project-a", title: "Sibling leaked update" },
          },
          {
            kind: "thread.updated",
            location: "active",
            thread: {
              ...threadDefaults,
              id: childForeignEnv,
              projectId: "project-a",
              title: "Streamed foreign engine delegate",
              delegatedFrom: { environmentId: driftedEnvironmentId, threadId: threadA, title: "Foreign engine root" },
            },
          },
          {
            kind: "thread.patched",
            location: "active",
            threadId: child2,
            patch: { status: "idle", runningSubagentCount: 0, worktreePath: escapeLink },
          },
          {
            kind: "thread.patched",
            location: "active",
            threadId: "thread-c",
            patch: { status: "running" },
          },
          {
            kind: "thread.removed",
            location: "active",
            threadId: child2,
          },
        ]);
        return true;
      }
      if (request.tag === "subscribeWorktreeSetup") {
        push([
          { threadId: threadA, status: "running", worktreePath: childWt },
          { threadId: threadA, status: "running", worktreePath: escapeLink },
        ]);
        return true;
      }
      return false;
    },
  });

  // 1. Local owner sees scoped subagent family, rewritten environmentId, canonical contained worktreePath, and can stop subagent.
  const ownerCommands: Record<string, unknown>[] = [];
  const ownerUi = harness(
    t,
    host.lease,
    async (_scope, command) => {
      ownerCommands.push(command);
      return { sequence: ownerCommands.length };
    },
    undefined,
    {
      localOwner: true,
      workspaceRoot: workspaceDir,
      provider: "codex",
      allowedProviders: ["codex"],
    },
  );
  const ownerReg = await ownerUi.register();
  await ownerUi.open(ownerReg.reference);

  const envRes = await ownerUi.httpJson(ownerReg.reference, "/.well-known/t3/environment");
  assert.equal((envRes.capabilities as { shellThreadFamilies?: boolean }).shellThreadFamilies, true);

  await ownerUi.send(ownerReg.reference, 1, "server.getConfig", {});
  const cfgReply = await ownerUi.rpcReply(1);
  assert.equal(cfgReply.exit._tag, "Success");
  assert.equal((cfgReply.exit.value as { shellThreadFamilies?: boolean }).shellThreadFamilies, true);

  const shell = await ownerUi.httpJson(ownerReg.reference, "/api/orchestration/shell") as {
    threads: Array<Record<string, unknown>>;
  };
  assert.deepEqual(shell.threads.map((row) => row.id), [threadA, child1, childGrand]);
  const shellChild1 = shell.threads.find((row) => row.id === child1)!;
  const shellGrand = shell.threads.find((row) => row.id === childGrand)!;
  assert.deepEqual(shellChild1.delegatedFrom, {
    environmentId: ownerReg.environmentId,
    threadId: threadA,
    title: "Authorized root",
  });
  assert.equal(shellChild1.worktreePath, canonicalChildWt);
  assert.equal(shellGrand.worktreePath, null);
  assert.deepEqual(shellGrand.delegatedFrom, {
    environmentId: ownerReg.environmentId,
    threadId: child1,
    title: "Delegated child 1",
  });
  assert.equal(JSON.stringify(shell).includes(engineEnvironmentId), false);
  assert.equal(JSON.stringify(shell).includes("thread-c"), false);
  assert.equal(JSON.stringify(shell).includes(childForeignProj), false);
  for (const rejectedId of [
    childForeignEnv,
    childMissingEnv,
    childContradictParent,
    childParentMismatch,
    childContradictFork,
    childContradictRoot,
  ]) {
    assert.equal(JSON.stringify(shell).includes(rejectedId), false, `expected ${rejectedId} to be excluded`);
  }

  const bounded = await ownerUi.httpJson(ownerReg.reference, encodedThreadPath + "/bounded") as {
    projection: {
      thread: { runningSubagentCount?: number; pendingBackgroundTasks?: Array<Record<string, unknown>> };
      subagents: Array<Record<string, unknown>>;
      turnItems: Array<Record<string, unknown>>;
    };
  };
  assert.equal(bounded.projection.thread.runningSubagentCount, 2);
  assert.equal(bounded.projection.thread.pendingBackgroundTasks?.length, 1);
  assert.equal(bounded.projection.thread.pendingBackgroundTasks?.[0]?.childThreadId, child1);
  assert.equal(bounded.projection.subagents.length, 2);
  assert.equal(bounded.projection.subagents[0]?.childThreadId, child1);
  assert.equal(bounded.projection.subagents[0]?.worktreePath, canonicalChildWt);
  assert.equal(bounded.projection.subagents[1]?.worktreePath, undefined);
  assert.equal(bounded.projection.turnItems[0]?.childThreadId, child1);
  assert.equal(bounded.projection.turnItems[0]?.worktreePath, canonicalChildWt);

  await ownerUi.send(ownerReg.reference, 2, "orchestration.getThreadFamily", { threadId: threadA, compactShell: true, compactIds: true });
  const familyReply = await ownerUi.rpcReply(2);
  assert.equal(familyReply.exit._tag, "Success");
  const familyList = (familyReply.exit.value as { threads: Array<Record<string, unknown>> }).threads;
  assert.deepEqual(familyList.map((row) => row.id), [threadA, child1, childGrand]);

  await ownerUi.send(ownerReg.reference, 3, "orchestration.subscribeShell", {});
  const shellChunk = await ownerUi.rpcChunk(3);
  const shellItems = shellChunk.values as Array<Record<string, unknown>>;
  assert.deepEqual(shellItems.map((ev) => ev.kind), ["thread.updated", "thread.patched", "thread.removed"]);
  assert.equal((shellItems[0]?.thread as { id: string; worktreePath: string }).id, child2);
  assert.equal((shellItems[0]?.thread as { worktreePath: string }).worktreePath, canonicalChildWt);
  assert.equal((shellItems[1]?.patch as { worktreePath: unknown }).worktreePath, null);
  assert.equal(shellItems[2]?.threadId, child2);

  await ownerUi.send(ownerReg.reference, 4, "subscribeWorktreeSetup", { threadId: threadA });
  const wtChunk = await ownerUi.rpcChunk(4);
  const wtItems = wtChunk.values as Array<{ worktreePath: string | null }>;
  assert.equal(wtItems[0]?.worktreePath, canonicalChildWt);
  assert.equal(wtItems[1]?.worktreePath, null);

  await ownerUi.send(ownerReg.reference, 5, "orchestration.dispatchCommand", {
    type: "subagent.stop",
    commandId: "cmd-stop-sub-1",
    threadId: threadA,
    runId: "run-1",
    subagentId: "sub-1",
  });
  assert.equal((await ownerUi.rpcReply(5)).exit._tag, "Success");
  assert.deepEqual(ownerCommands, [{
    type: "subagent.stop",
    commandId: "cmd-stop-sub-1",
    threadId: threadA,
    runId: "run-1",
    subagentId: "sub-1",
  }]);

  // 1b. Live family-membership invalidation:
  // First rebuild [threadA, child1, childGrand] and confirm linkedThreads sees all three.
  await ownerUi.send(ownerReg.reference, 6, "orchestration.getThreadFamily", { threadId: threadA });
  assert.equal((await ownerUi.rpcReply(6)).exit._tag, "Success");
  await ownerUi.send(ownerReg.reference, 7, "pullRequests.linkedThreads", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const linkedBeforeReparent = await ownerUi.rpcReply(7);
  assert.equal(linkedBeforeReparent.exit._tag, "Success");
  assert.deepEqual(
    (linkedBeforeReparent.exit.value as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA, child1, childGrand],
  );

  // Contradictory reparenting of admitted child1 immediately invalidates child1 AND grandchild before any later patch or RPC.
  pushShell?.([
    {
      kind: "thread.updated",
      location: "active",
      thread: {
        ...threadDefaults,
        id: child1,
        projectId: "project-a",
        title: "Reparented foreign engine spoof",
        lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: child1 },
        delegatedFrom: { environmentId: driftedEnvironmentId, threadId: threadA, title: "Foreign engine root" },
      },
    },
    {
      kind: "thread.patched",
      location: "active",
      threadId: child1,
      patch: { title: "Leaked child1 patch after reparent" },
    },
    {
      kind: "thread.patched",
      location: "active",
      threadId: childGrand,
      patch: { title: "Leaked grandchild patch after reparent" },
    },
    {
      kind: "thread.patched",
      location: "active",
      threadId: threadA,
      patch: { title: "Root sentinel after reparent" },
    },
  ]);
  const postReparentChunk = await ownerUi.rpcChunk(3, 1);
  const postReparentItems = postReparentChunk.values as Array<{ kind: string; threadId?: string; patch?: { title?: string } }>;
  assert.equal(postReparentItems.length, 1);
  assert.equal(postReparentItems[0]?.kind, "thread.patched");
  assert.equal(postReparentItems[0]?.threadId, threadA);
  assert.equal(postReparentItems[0]?.patch?.title, "Root sentinel after reparent");

  // With no intervening snapshot, linkedThreads on the same registration discloses neither child1 nor childGrand.
  await ownerUi.send(ownerReg.reference, 8, "pullRequests.linkedThreads", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const linkedAfterReparent = await ownerUi.rpcReply(8);
  assert.equal(linkedAfterReparent.exit._tag, "Success");
  assert.deepEqual(
    (linkedAfterReparent.exit.value as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA],
  );

  // Rebuild via getThreadFamily, then remove child1 via thread.removed: child1 AND grandchild must both be invalidated.
  await ownerUi.send(ownerReg.reference, 9, "orchestration.getThreadFamily", { threadId: threadA });
  assert.equal((await ownerUi.rpcReply(9)).exit._tag, "Success");
  await ownerUi.send(ownerReg.reference, 10, "pullRequests.linkedThreads", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const linkedBeforeRemoval = await ownerUi.rpcReply(10);
  assert.deepEqual(
    (linkedBeforeRemoval.exit.value as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA, child1, childGrand],
  );

  pushShell?.([
    {
      kind: "thread.removed",
      location: "active",
      threadId: child1,
    },
    {
      kind: "thread.patched",
      location: "active",
      threadId: child1,
      patch: { title: "Leaked child1 patch after removal" },
    },
    {
      kind: "thread.patched",
      location: "active",
      threadId: childGrand,
      patch: { title: "Leaked grandchild patch after child1 removal" },
    },
    {
      kind: "thread.patched",
      location: "active",
      threadId: threadA,
      patch: { title: "Root sentinel after removal" },
    },
  ]);
  const postRemovalChunk = await ownerUi.rpcChunk(3, 2);
  const postRemovalItems = postRemovalChunk.values as Array<{ kind: string; threadId?: string; patch?: { title?: string } }>;
  assert.deepEqual(
    postRemovalItems.map((ev) => [ev.kind, ev.threadId]),
    [["thread.removed", child1], ["thread.patched", threadA]],
  );
  assert.equal(postRemovalItems[1]?.patch?.title, "Root sentinel after removal");

  await ownerUi.send(ownerReg.reference, 11, "pullRequests.linkedThreads", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const linkedAfterRemoval = await ownerUi.rpcReply(11);
  assert.equal(linkedAfterRemoval.exit._tag, "Success");
  assert.deepEqual(
    (linkedAfterRemoval.exit.value as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA],
  );

  // 2. Remote (localOwner: false) and viewer (role: "viewer") stay strictly fail-closed.
  for (const label of ["remote", "viewer"] as const) {
    const blockedCommands: Record<string, unknown>[] = [];
    const restrictedUi = harness(
      t,
      host.lease,
      async (_scope, command) => {
        blockedCommands.push(command);
        return { sequence: blockedCommands.length };
      },
      undefined,
      {
        localOwner: label === "viewer",
        role: label === "viewer" ? "viewer" : "owner",
        canWrite: label !== "viewer",
        workspaceRoot: workspaceDir,
        provider: "codex",
        allowedProviders: ["codex"],
      },
    );
    const reg = await restrictedUi.register();
    await restrictedUi.open(reg.reference);

    const restrictedEnv = await restrictedUi.httpJson(reg.reference, "/.well-known/t3/environment");
    assert.equal((restrictedEnv.capabilities as { shellThreadFamilies?: boolean }).shellThreadFamilies, undefined);

    const restrictedShell = await restrictedUi.httpJson(reg.reference, "/api/orchestration/shell") as {
      threads: Array<Record<string, unknown>>;
    };
    assert.deepEqual(restrictedShell.threads.map((row) => row.id), [threadA]);
    assert.equal(restrictedShell.threads[0]?.pendingBackgroundTasks, undefined);
    assert.equal(restrictedShell.threads[0]?.runningSubagentCount, undefined);

    const restrictedBounded = await restrictedUi.httpJson(reg.reference, encodedThreadPath + "/bounded") as {
      projection: { subagents: Array<Record<string, unknown>>; turnItems: Array<Record<string, unknown>> };
    };
    assert.equal(restrictedBounded.projection.subagents[0]?.childThreadId, null);
    assert.equal(restrictedBounded.projection.subagents[0]?.worktreePath, undefined);
    assert.equal(restrictedBounded.projection.turnItems[0]?.childThreadId, null);

    await restrictedUi.send(reg.reference, 1, "orchestration.getThreadFamily", { threadId: threadA });
    const restrictedFam = await restrictedUi.rpcReply(1);
    assert.equal(restrictedFam.exit._tag, "Success");
    assert.deepEqual((restrictedFam.exit.value as { threads: Array<{ id: string }> }).threads.map((r) => r.id), [threadA]);

    await restrictedUi.send(reg.reference, 2, "orchestration.dispatchCommand", {
      type: "subagent.stop",
      commandId: `cmd-blocked-${label}`,
      threadId: threadA,
      runId: "run-1",
      subagentId: "sub-1",
    });
    assert.equal((await restrictedUi.rpcReply(2)).exit._tag, "Failure");
    assert.equal(blockedCommands.length, 0);
  }
});

test("local-owner stock bridge admits project-scoped pullRequests reads and allowlisted writes and thread.pull-request.watch while keeping read-only, remote and viewer fail-closed", async (t) => {
  const workspaceDir = mkdtempSync(join(tmpdir(), "cs-stock-pr-ws-"));
  t.after(() => rmSync(workspaceDir, { recursive: true, force: true }));

  const child1 = "thread:project:11111111-1111-4111-8111-111111111111:77777777-7777-4777-8777-777777777777";
  const prUrl = "https://github.com/acme-example/demo-repo/pull/1053";
  const upstreamRpcTags: string[] = [];
  const listRequestPayloads: Array<Record<string, unknown>> = [];
  const writePayloads: Array<{ tag: string; payload: unknown }> = [];
  const voidWrites = new Set([
    "pullRequests.comment", "pullRequests.submitReview", "pullRequests.update", "pullRequests.invalidate",
    "pullRequests.setLabels", "pullRequests.setThreadResolution",
  ]);

  const prLink = {
    host: "github.com",
    repository: "acme-example/demo-repo",
    number: 1053,
    url: prUrl,
    source: "created",
    linkedAt: date,
    snapshot: {
      state: "open",
      title: "Blocker 4 external host",
      headBranch: "feat/external-host",
      baseBranch: "main",
      isDraft: false,
      updatedAt: date,
      syncedAt: date,
    },
    stack: null,
  };
  const issueLink = {
    projectId: "project-a",
    tracker: "github",
    host: "github.com",
    scope: "acme-example/demo-repo",
    key: "7",
    url: "https://github.com/acme-example/demo-repo/issues/7",
    source: "manual",
    linkedAt: date,
    displayKey: "#7",
    title: "Synthetic issue",
  };
  const threadIssues = [
    issueLink,
    { ...issueLink, projectId: "project-b", key: "9", url: "https://github.com/acme-example/demo-repo/issues/9" },
    { ...issueLink, key: "10", url: "http://localhost:8080/acme-example/demo-repo/issues/10" },
  ];

  const host = await engine(t, {
    onHttp: (path) => {
      if (path === "/.well-known/t3/environment") {
        return {
          environmentId: engineEnvironmentId,
          serverVersion: "1.0.0",
          platform: { os: "darwin", arch: "arm64" },
          orchestrationProtocolVersion: 2,
          capabilities: {
            pullRequests: true,
            pullRequestChecks: true,
            threadPullRequests: true,
            threadPullRequestWatch: true,
            linkedThreadRefreshes: true,
            issues: true,
            threadPullRequestLinking: true,
            pullRequestStackActions: true,
          },
        };
      }
      if (path === encodedThreadPath + "/bounded") {
        return {
          snapshotSequence: 2,
          historyCursor: null,
          hasMoreHistory: false,
          projection: {
            thread: {
              ...threadDefaults,
              id: threadA,
              projectId: "project-a",
              title: "PR thread",
              worktreePath: workspaceDir,
              linkedPullRequest: { projectId: "project-a", repository: "acme-example/demo-repo", number: 1053, url: prUrl },
              branchPullRequest: { projectId: "project-b", repository: "foreign/repo", number: 9, url: "https://github.com/foreign/repo/pull/9" },
              pullRequests: [
                prLink,
                {
                  host: "localhost",
                  repository: "evil/local",
                  number: 1,
                  url: "http://localhost:8080/evil/local/pull/1",
                  source: "manual",
                  linkedAt: date,
                  snapshot: null,
                  stack: null,
                },
              ],
              issues: threadIssues,
            },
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
        };
      }
      return undefined;
    },
    onRpc: (request) => {
      upstreamRpcTags.push(request.tag);
      if (voidWrites.has(request.tag)) {
        writePayloads.push({ tag: request.tag, payload: request.payload });
        return null;
      }
      if (request.tag === "orchestration.getThreadFamily") {
        return {
          snapshotSequence: 2,
          threads: [
            { ...threadDefaults, id: threadA, projectId: "project-a", title: "PR thread" },
            {
              ...threadDefaults,
              id: child1,
              projectId: "project-a",
              title: "PR helper child",
              lineage: { parentThreadId: threadA, relationshipToParent: "subagent", rootThreadId: threadA },
              delegatedFrom: { environmentId: engineEnvironmentId, threadId: threadA, title: "PR thread" },
            },
          ],
        };
      }
      if (request.tag === "pullRequests.list") {
        listRequestPayloads.push(request.payload as Record<string, unknown>);
        return {
          viewers: {
            "github.com": "example-bot",
            "gitlab.example.org": "foreign-user",
            "bitbucket.example.org": "unproven-user",
            "codeberg.example.org": "malformed-user",
            "gitea.example.org": "nonstring-user",
          },
          providers: [
            {
              host: "github.com",
              kind: "github",
              searchesOnHost: true,
              actions: ["merge", "close"],
              projectCount: 3,
              projectIds: ["project-a", "project-b"],
              configured: true,
              detail: null,
            },
            {
              host: "gitlab.example.org",
              kind: "gitlab",
              searchesOnHost: true,
              actions: ["merge"],
              projectCount: 1,
              projectIds: ["project-b"],
              configured: true,
              detail: null,
            },
            {
              host: "bitbucket.example.org",
              kind: "github",
              searchesOnHost: true,
              projectCount: 1,
              configured: true,
              detail: null,
            },
            {
              host: "codeberg.example.org",
              kind: "github",
              searchesOnHost: true,
              projectCount: 1,
              projectIds: "project-a",
              configured: true,
              detail: null,
            },
            {
              host: "gitea.example.org",
              kind: "github",
              searchesOnHost: true,
              projectCount: 1,
              projectIds: ["project-a", 42],
              configured: true,
              detail: null,
            },
          ],
          entries: [
            {
              provider: "github",
              host: "github.com",
              projectId: "project-a",
              projectTitle: "CommonSwarm",
              repository: "acme-example/demo-repo",
              number: 1053,
              title: "Blocker 4",
              url: prUrl,
              author: { login: "example-bot", name: "Bot", avatarUrl: null },
              headBranch: "feat/external-host",
              baseBranch: "main",
              state: "open",
              isDraft: false,
              mergeability: "mergeable",
              additions: 10,
              deletions: 2,
              createdAt: date,
              updatedAt: date,
              viewerReviewRequested: false,
              labels: [],
            },
            {
              provider: "gitlab",
              host: "gitlab.example.org",
              projectId: "project-b",
              projectTitle: "Foreign",
              repository: "foreign/repo",
              number: 99,
              title: "Foreign PR secret",
              url: "https://gitlab.example.org/foreign/repo/merge_requests/99",
              author: { login: "foreign-user", name: null, avatarUrl: null },
              headBranch: "secret",
              baseBranch: "main",
              state: "open",
              isDraft: false,
              mergeability: "unknown",
              additions: 1,
              deletions: 0,
              createdAt: date,
              updatedAt: date,
              viewerReviewRequested: false,
              labels: [],
            },
          ],
          errors: [
            { projectId: "project-a", projectTitle: "CommonSwarm", message: "ok-err" },
            { projectId: "project-b", projectTitle: "Foreign", message: "foreign-err" },
          ],
          truncated: false,
          nextCursors: {
            "github.com acme-example/demo-repo": "raw-cursor-repo-a",
            "project-a:open": "raw-cursor-project-a",
            "github.com open": "raw-cursor-host-only",
            "github.com acme-example/demo-repo-other": "raw-cursor-prefix-collision",
            "github.com other-org/other-repo": "raw-cursor-same-host-other-project",
            "project-a-2:open": "raw-cursor-project-prefix-collision",
            "gitlab.example.org open": "raw-cursor-foreign-host",
            "bitbucket.example.org acme-example/demo-repo": "raw-cursor-unproven-host",
          },
        };
      }
      if (request.tag === "pullRequests.detail") {
        return {
          provider: "github",
          capabilities: {
            diff: true,
            comment: true,
            actions: ["merge", "close"],
            mergeMethods: ["squash"],
            search: true,
            review: { inlineComment: true, reply: true, resolve: true, verdicts: ["approve"] },
            reviewers: { request: true, listCandidates: true },
            edit: { changeRequest: true, comment: true },
          },
          viewerPermissions: {
            actions: ["merge"],
            comment: true,
            resolve: true,
            verdicts: ["approve"],
            requestReviewers: true,
            labels: true,
            editChangeRequest: true,
          },
          projectId: "project-a",
          projectTitle: "CommonSwarm",
          workspaceRoot: "/raw/untrusted/path",
          repository: "acme-example/demo-repo",
          number: 1053,
          title: "Blocker 4",
          body: "Details",
          url: prUrl,
          author: { login: "example-bot", name: "Bot", avatarUrl: null },
          state: "open",
          isDraft: false,
          mergeability: "mergeable",
          additions: 10,
          deletions: 2,
          changedFiles: 3,
          headBranch: "feat/external-host",
          baseBranch: "main",
          createdAt: date,
          updatedAt: date,
          mergedAt: null,
          closedAt: null,
          reviewers: [],
          labels: [],
          checks: [{ name: "unit", status: "success", description: "ok", url: "https://github.com/acme-example/demo-repo/actions/runs/1" }],
          mergeCapabilities: { merge: false, squash: true, rebase: false },
        };
      }
      if (request.tag === "pullRequests.checks") {
        const p = request.payload as { number?: number };
        if (p.number === 1053) return null;
        return { state: "open", checks: [{ name: "ci", status: "pending", description: null, url: null }] };
      }
      if (request.tag === "pullRequests.activity") {
        return {
          comments: [{ id: "c-1", kind: "issue-comment", author: null, body: "LGTM", createdAt: date, url: null, path: null, reviewState: null, canEdit: true }],
          commentCount: 1,
          commentsTruncated: false,
          reviewThreads: [{
            id: "rt-1",
            path: "src/index.ts",
            line: 10,
            side: "right",
            isResolved: false,
            isOutdated: false,
            canResolve: true,
            comments: [{ id: "rc-1", author: null, body: "Nit", createdAt: date, url: null, canEdit: true }],
          }],
          commits: [],
        };
      }
      if (request.tag === "pullRequests.linkedThreads") {
        return {
          threads: [
            { id: threadA, projectId: "project-a", title: "PR thread", archivedAt: null },
            { id: child1, projectId: "project-a", title: "PR helper child", archivedAt: null },
            { id: "thread-c", projectId: "project-a", title: "Unrelated sibling thread", archivedAt: null },
            { id: "thread-b", projectId: "project-b", title: "Foreign project thread", archivedAt: null },
          ],
        };
      }
      if (request.tag === "pullRequests.routing") {
        return {
          accountId: "acct-1",
          host: "github.com",
          provider: "github",
          viewer: "example-bot",
          projectTitle: "CommonSwarm",
          workspaceRoot: "/raw/other/path",
        };
      }
      return undefined;
    },
    onSubscribe: (request, push) => {
      if (request.tag === "pullRequests.subscribeRefreshes") {
        push([
          0,
          { revision: 1, scope: { projectId: "project-b", projectIds: ["project-b"] }, reason: "turn" },
          {
            revision: 2,
            scope: {
              projectId: "project-a",
              projectIds: ["project-a", "project-b"],
              repositories: [{ host: "github.com", repository: "acme-example/demo-repo" }],
              reference: { projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053 },
            },
            reason: "turn-pushed",
          },
          {
            revision: 3,
            scope: { repositories: [{ host: "gitlab.example.org", repository: "foreign/secret" }] },
            reason: "invalidate",
          },
        ]);
        return true;
      }
      if (request.tag === "pullRequests.subscribeLinkedThreadRefreshes") {
        push([0, 1]);
        return true;
      }
      if (request.tag === "orchestration.subscribeThread") {
        push([
          {
            kind: "event",
            sequence: 1,
            event: {
              id: "ev-pr-link",
              threadId: threadA,
              runId: null,
              nodeId: null,
              driver: null,
              providerInstanceId: null,
              occurredAt: date,
              type: "thread.pull-request-link-updated",
              payload: prLink,
            },
          },
          {
            kind: "event",
            sequence: 2,
            event: {
              id: "ev-issue-sync",
              threadId: threadA,
              runId: null,
              nodeId: null,
              driver: null,
              providerInstanceId: null,
              occurredAt: date,
              type: "thread.issue-synced",
              payload: { ...threadDefaults, id: threadA, projectId: "project-a", title: "PR thread", issues: threadIssues },
            },
          },
        ]);
        return true;
      }
      return false;
    },
  });

  // 1. Local owner gets PR read surfaces, push refresh filtering, and thread.pull-request.watch.
  const ownerCommands: Record<string, unknown>[] = [];
  const ownerUi = harness(
    t,
    host.lease,
    async (_scope, command) => {
      ownerCommands.push(command);
      return { sequence: ownerCommands.length };
    },
    undefined,
    { localOwner: true, workspaceRoot: workspaceDir, provider: "codex", allowedProviders: ["codex"] },
  );
  const ownerReg = await ownerUi.register();
  await ownerUi.open(ownerReg.reference);

  const envRes = await ownerUi.httpJson(ownerReg.reference, "/.well-known/t3/environment");
  assert.deepEqual(envRes.capabilities, {
    attachmentUploads: true,
    pullRequests: true,
    pullRequestChecks: true,
    threadPullRequests: true,
    threadPullRequestWatch: true,
    linkedThreadRefreshes: true,
    issues: true,
    threadPullRequestLinking: true,
    pullRequestStackActions: true,
  });

  const bounded = await ownerUi.httpJson(ownerReg.reference, encodedThreadPath + "/bounded") as {
    projection: { thread: {
      pullRequests?: Array<{ number: number }>; issues?: Array<{ key: string; projectId: string }>;
      linkedPullRequest?: unknown; branchPullRequest?: unknown;
    } };
  };
  // Only the bound project's https issue link survives.
  assert.deepEqual(bounded.projection.thread.issues?.map((link) => [link.projectId, link.key]), [["project-a", "7"]]);
  assert.equal(bounded.projection.thread.pullRequests?.length, 1);
  assert.equal(bounded.projection.thread.pullRequests?.[0]?.number, 1053);
  assert.deepEqual(bounded.projection.thread.linkedPullRequest, {
    projectId: "project-a", repository: "acme-example/demo-repo", number: 1053, url: prUrl,
  });
  assert.equal(bounded.projection.thread.branchPullRequest, null);

  await ownerUi.send(ownerReg.reference, 1, "orchestration.getThreadFamily", { threadId: threadA });
  assert.equal((await ownerUi.rpcReply(1)).exit._tag, "Success");

  await ownerUi.send(ownerReg.reference, 2, "pullRequests.list", { state: "open" });
  const listReply = await ownerUi.rpcReply(2);
  assert.equal(listReply.exit._tag, "Success");
  const decodedList = decodeUnknownSync(PullRequestListResult)(listReply.exit.value);
  assert.deepEqual(Object.keys(decodedList.viewers), ["github.com"]);
  assert.equal(decodedList.providers.length, 1);
  assert.deepEqual(decodedList.providers[0]?.projectIds, ["project-a"]);
  // The writable owner's list quick actions follow the engine.
  assert.deepEqual(decodedList.providers[0]?.actions, ["merge", "close"]);
  assert.equal(decodedList.entries.length, 1);
  assert.equal(decodedList.entries[0]?.number, 1053);
  assert.equal(decodedList.errors.length, 1);
  assert.deepEqual(Object.keys(decodedList.nextCursors).sort(), ["github.com acme-example/demo-repo", "project-a:open"]);
  const mintedRepoCursor = decodedList.nextCursors["github.com acme-example/demo-repo"]!;
  assert.notEqual(mintedRepoCursor, "raw-cursor-repo-a");
  assert.equal(JSON.stringify(decodedList).includes("bitbucket.example.org"), false);
  assert.equal(JSON.stringify(decodedList).includes("codeberg.example.org"), false);
  assert.equal(JSON.stringify(decodedList).includes("gitea.example.org"), false);
  assert.equal(JSON.stringify(decodedList).includes("raw-cursor-"), false);

  await ownerUi.send(ownerReg.reference, 3, "pullRequests.detail", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const detailReply = await ownerUi.rpcReply(3);
  assert.equal(detailReply.exit._tag, "Success");
  const decodedDetail = decodeUnknownSync(PullRequestDetail)(detailReply.exit.value);
  assert.equal(decodedDetail.workspaceRoot, workspaceDir);
  // The writable owner sees the engine's write capabilities. The diff POST route stays closed.
  assert.equal(decodedDetail.capabilities.diff, false);
  assert.equal(decodedDetail.capabilities.withheldFileDiff, false);
  assert.equal(decodedDetail.capabilities.comment, true);
  assert.deepEqual(decodedDetail.capabilities.actions, ["merge", "close"]);
  assert.deepEqual(decodedDetail.capabilities.mergeMethods, ["squash"]);
  assert.equal(decodedDetail.capabilities.review.resolve, true);
  assert.equal(decodedDetail.viewerPermissions.comment, true);
  assert.deepEqual(decodedDetail.viewerPermissions.actions, ["merge"]);
  assert.equal(decodedDetail.viewerPermissions.labels, true);

  // Nullable PR checks returns Success(null), non-null returns checks object.
  await ownerUi.send(ownerReg.reference, 4, "pullRequests.checks", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const nullChecks = await ownerUi.rpcReply(4);
  assert.equal(nullChecks.exit._tag, "Success");
  assert.equal(nullChecks.exit.value, null);

  await ownerUi.send(ownerReg.reference, 5, "pullRequests.checks", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1054,
  });
  const liveChecks = await ownerUi.rpcReply(5);
  assert.equal(liveChecks.exit._tag, "Success");
  assert.equal((liveChecks.exit.value as { checks: Array<{ name: string }> }).checks[0]?.name, "ci");

  await ownerUi.send(ownerReg.reference, 6, "pullRequests.activity", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const actReply = await ownerUi.rpcReply(6);
  assert.equal(actReply.exit._tag, "Success");
  const decodedAct = decodeUnknownSync(PullRequestActivity)(actReply.exit.value);
  assert.equal(decodedAct.comments[0]?.canEdit, true);
  assert.equal(decodedAct.reviewThreads[0]?.canResolve, true);
  assert.equal(decodedAct.reviewThreads[0]?.comments[0]?.canEdit, true);

  await ownerUi.send(ownerReg.reference, 7, "pullRequests.linkedThreads", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const linkedReply = await ownerUi.rpcReply(7);
  assert.equal(linkedReply.exit._tag, "Success");
  const decodedLinked = decodeUnknownSync(PullRequestLinkedThreadsResult)(linkedReply.exit.value);
  assert.deepEqual(decodedLinked.threads.map((row) => row.id), [threadA, child1]);

  await ownerUi.send(ownerReg.reference, 8, "pullRequests.routing", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const routingReply = await ownerUi.rpcReply(8);
  assert.equal(routingReply.exit._tag, "Success");
  const decodedRouting = decodeUnknownSync(PullRequestRoutingResult)(routingReply.exit.value);
  assert.equal(decodedRouting.workspaceRoot, workspaceDir);

  await ownerUi.send(ownerReg.reference, 9, "pullRequests.subscribeRefreshes", { scoped: false });
  const refreshChunk = await ownerUi.rpcChunk(9);
  const refreshEvents = (refreshChunk.values as unknown[]).map((ev) => decodeUnknownSync(PullRequestRefreshSignal)(ev));
  assert.equal(refreshEvents.length, 3);
  assert.equal(refreshEvents[0], 0);
  const ev2 = refreshEvents[1] as { revision: number; scope?: { projectId?: string; projectIds?: string[] } };
  assert.equal(ev2.revision, 2);
  assert.deepEqual(ev2.scope?.projectIds, ["project-a"]);
  const ev3 = refreshEvents[2] as { revision: number; scope?: unknown };
  assert.equal(ev3.revision, 3);
  assert.equal(ev3.scope, undefined);

  await ownerUi.send(ownerReg.reference, 10, "pullRequests.subscribeLinkedThreadRefreshes", {});
  const linkedRefreshChunk = await ownerUi.rpcChunk(10);
  assert.deepEqual(linkedRefreshChunk.values, [0, 1]);

  await ownerUi.send(ownerReg.reference, 11, "orchestration.subscribeThread", { threadId: threadA });
  const threadChunk = await ownerUi.rpcChunk(11);
  const threadValues = threadChunk.values as Array<{ event: { type: string; payload: { issues?: Array<{ key: string }> } } }>;
  assert.equal(threadValues[0]?.event.type, "thread.pull-request-link-updated");
  const issueSynced = threadValues.find((value) => value.event.type === "thread.issue-synced");
  assert.deepEqual(issueSynced?.event.payload.issues?.map((link) => link.key), ["7"]);

  await ownerUi.send(ownerReg.reference, 12, "orchestration.dispatchCommand", {
    type: "thread.pull-request.watch",
    commandId: "cmd-pr-watch-1",
    threadId: threadA,
    host: "github.com",
    repository: "acme-example/demo-repo",
    number: 1053,
    watching: true,
    until: "merged",
    link: { url: prUrl, source: "created" },
  });
  assert.equal((await ownerUi.rpcReply(12)).exit._tag, "Success");
  assert.equal(ownerCommands.length, 1);

  // Invalid watch link (localhost or mismatched host) is rejected before broker dispatch.
  await ownerUi.send(ownerReg.reference, 13, "orchestration.dispatchCommand", {
    type: "thread.pull-request.watch",
    commandId: "cmd-pr-watch-bad",
    threadId: threadA,
    host: "github.com",
    repository: "acme-example/demo-repo",
    number: 1053,
    watching: true,
    link: { url: "https://evil.example/acme-example/demo-repo/pull/1053", source: "manual" },
  });
  assert.equal((await ownerUi.rpcReply(13)).exit._tag, "Failure");
  assert.equal(ownerCommands.length, 1);

  // Foreign project PR reads and writes, extra keys and bad enums fail closed with 0 engine RPCs.
  const writeRef = { projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053 };
  const countBeforeBlocked = upstreamRpcTags.length;
  await ownerUi.send(ownerReg.reference, 14, "pullRequests.list", { state: "open", projectId: "project-b" });
  assert.equal((await ownerUi.rpcReply(14)).exit._tag, "Failure");
  await ownerUi.send(ownerReg.reference, 15, "pullRequests.detail", {
    projectId: "project-b", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  assert.equal((await ownerUi.rpcReply(15)).exit._tag, "Failure");
  let nextReq = 16;
  for (const mutation of [
    ["pullRequests.comment", { ...writeRef, projectId: "project-b", body: "hi" }],
    ["pullRequests.comment", { ...writeRef, body: "hi", workspaceRoot: "/var/tmp/elsewhere" }],
    ["pullRequests.comment", { ...writeRef, body: "" }],
    ["pullRequests.runAction", { ...writeRef, action: "force-push" }],
    ["pullRequests.runAction", { ...writeRef, action: "merge", replyWithSummary: false }],
    ["pullRequests.submitReview", { ...writeRef, verdict: "approve", body: "", comments: [{ path: "../escape.ts", body: "x", position: { kind: "added", newLine: 1 } }] }],
    ["pullRequests.submitReview", { ...writeRef, verdict: "dismiss", body: "", comments: [] }],
    ["pullRequests.update", { ...writeRef, title: "new", state: "closed" }],
    ["pullRequests.setLabels", { ...writeRef, labels: [], applied: true }],
    ["pullRequests.invalidate", { reference: { ...writeRef, projectId: "project-b" } }],
    ["pullRequests.invalidate", { everything: true }],
    // Guide generation runs an engine-chosen model outside the provider allowlist, so even the writable owner is refused.
    ["pullRequests.generateReviewGuide", writeRef],
  ] as const) {
    await ownerUi.send(ownerReg.reference, nextReq, mutation[0], mutation[1]);
    assert.equal((await ownerUi.rpcReply(nextReq)).exit._tag, "Failure", `${mutation[0]} must be refused`);
    nextReq++;
  }
  assert.equal(upstreamRpcTags.length, countBeforeBlocked);

  // Allowlisted writes reach the engine with exactly their contract keys and answer with null.
  for (const [tag, payload, forwarded] of [
    ["pullRequests.comment", { ...writeRef, body: "Looks good" }, { ...writeRef, body: "Looks good" }],
    [
      "pullRequests.submitReview",
      { ...writeRef, verdict: "approve", body: "", expectedHeadSha: " abc123 ", comments: [
        { path: " src/index.ts ", body: "Nit", position: { kind: "context", oldLine: 4, newLine: 5, side: "right" } },
      ] },
      { ...writeRef, verdict: "approve", body: "", expectedHeadSha: "abc123", comments: [
        { path: "src/index.ts", body: "Nit", position: { kind: "context", oldLine: 4, newLine: 5, side: "right" } },
      ] },
    ],
    ["pullRequests.update", { ...writeRef, title: " New title ", body: "" }, { ...writeRef, title: "New title", body: "" }],
    ["pullRequests.setLabels", { ...writeRef, labels: ["bug"], applied: true }, { ...writeRef, labels: ["bug"], applied: true }],
    [
      "pullRequests.setThreadResolution",
      { ...writeRef, threadId: "rt-1", resolved: true },
      { ...writeRef, threadId: "rt-1", resolved: true },
    ],
    ["pullRequests.invalidate", {}, {}],
  ] as const) {
    const before = writePayloads.length;
    await ownerUi.send(ownerReg.reference, nextReq, tag, payload);
    const reply = await ownerUi.rpcReply(nextReq++);
    assert.equal(reply.exit._tag, "Success", `${tag} must be forwarded`);
    assert.equal(reply.exit.value, null);
    assert.equal(writePayloads.length, before + 1);
    assert.deepEqual(writePayloads.at(-1), { tag, payload: forwarded });
  }

  // Valid minted cursor translates back to exact engine cursor on continuation.
  await ownerUi.send(ownerReg.reference, nextReq, "pullRequests.list", {
    state: "open",
    cursors: { "github.com acme-example/demo-repo": mintedRepoCursor },
  });
  const listPage2 = await ownerUi.rpcReply(nextReq++);
  assert.equal(listPage2.exit._tag, "Success");
  assert.deepEqual(listRequestPayloads.at(-1)?.cursors, { "github.com acme-example/demo-repo": "raw-cursor-repo-a" });
  const decodedListPage2 = decodeUnknownSync(PullRequestListResult)(listPage2.exit.value);
  // Identical engine cursor preserves opaque token stability for samePullRequestListCursors.
  assert.equal(decodedListPage2.nextCursors["github.com acme-example/demo-repo"], mintedRepoCursor);

  // Forged, host-only, mismatched-key, raw-engine, and empty cursors fail closed with 0 upstream requests.
  const listCountBeforeForged = listRequestPayloads.length;
  for (const badCursors of [
    { "github.com open": "forged-host-cursor" },
    { "github.com other-org/other-repo": mintedRepoCursor },
    { "github.com acme-example/demo-repo": "raw-cursor-repo-a" },
    { "project-b:open": mintedRepoCursor },
    {},
  ] as const) {
    await ownerUi.send(ownerReg.reference, nextReq, "pullRequests.list", { state: "open", cursors: badCursors });
    assert.equal((await ownerUi.rpcReply(nextReq++)).exit._tag, "Failure");
  }
  assert.equal(listRequestPayloads.length, listCountBeforeForged);

  // Minted cursor does not survive revocation / fresh registration.
  const freshOwnerUi = harness(
    t,
    host.lease,
    undefined,
    undefined,
    { localOwner: true, role: "owner", canWrite: true, workspaceRoot: workspaceDir, provider: "codex", allowedProviders: ["codex"] },
  );
  const freshReg = await freshOwnerUi.register();
  await freshOwnerUi.open(freshReg.reference);
  await freshOwnerUi.send(freshReg.reference, 1, "pullRequests.list", {
    state: "open",
    cursors: { "github.com acme-example/demo-repo": mintedRepoCursor },
  });
  assert.equal((await freshOwnerUi.rpcReply(1)).exit._tag, "Failure");
  assert.equal(listRequestPayloads.length, listCountBeforeForged);

  // 2. Remote (localOwner: false) and viewer (role: "viewer") stay strictly fail-closed on every PR surface.
  for (const label of ["remote", "viewer"] as const) {
    const blockedCommands: Record<string, unknown>[] = [];
    const restrictedUi = harness(
      t,
      host.lease,
      async (_scope, command) => {
        blockedCommands.push(command);
        return { sequence: blockedCommands.length };
      },
      undefined,
      {
        localOwner: label === "viewer",
        role: label === "viewer" ? "viewer" : "owner",
        canWrite: label !== "viewer",
        workspaceRoot: workspaceDir,
        provider: "codex",
        allowedProviders: ["codex"],
      },
    );
    const reg = await restrictedUi.register();
    await restrictedUi.open(reg.reference);

    const restrictedEnv = await restrictedUi.httpJson(reg.reference, "/.well-known/t3/environment");
    assert.equal((restrictedEnv.capabilities as { pullRequests?: boolean }).pullRequests, undefined);
    assert.equal((restrictedEnv.capabilities as { threadPullRequests?: boolean }).threadPullRequests, undefined);
    assert.equal((restrictedEnv.capabilities as { threadPullRequestWatch?: boolean }).threadPullRequestWatch, undefined);
    assert.equal((restrictedEnv.capabilities as { issues?: boolean }).issues, undefined);
    assert.equal((restrictedEnv.capabilities as { threadPullRequestLinking?: boolean }).threadPullRequestLinking, undefined);
    assert.equal((restrictedEnv.capabilities as { pullRequestStackActions?: boolean }).pullRequestStackActions, undefined);

    const restrictedBounded = await restrictedUi.httpJson(reg.reference, encodedThreadPath + "/bounded") as {
      projection: { thread: Record<string, unknown> };
    };
    assert.equal(restrictedBounded.projection.thread.pullRequests, undefined);
    assert.equal(restrictedBounded.projection.thread.issues, undefined);
    assert.equal(restrictedBounded.projection.thread.linkedPullRequest, undefined);

    const beforeRestricted = upstreamRpcTags.length;
    await restrictedUi.send(reg.reference, 1, "pullRequests.list", { state: "open" });
    assert.equal((await restrictedUi.rpcReply(1)).exit._tag, "Failure");
    await restrictedUi.send(reg.reference, 2, "pullRequests.detail", {
      projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
    });
    assert.equal((await restrictedUi.rpcReply(2)).exit._tag, "Failure");
    await restrictedUi.send(reg.reference, 3, "pullRequests.subscribeRefreshes", { scoped: true });
    assert.equal((await restrictedUi.rpcReply(3)).exit._tag, "Failure");
    await restrictedUi.send(reg.reference, 4, "pullRequests.subscribeLinkedThreadRefreshes", {});
    assert.equal((await restrictedUi.rpcReply(4)).exit._tag, "Failure");
    // Request ids must rise on a socket; a lower one is dropped without a reply.
    let restrictedReq = 5;
    for (const [tag, payload] of [
      ["pullRequests.comment", { ...writeRef, body: "hi" }],
      ["pullRequests.submitReview", { ...writeRef, verdict: "approve", body: "", comments: [] }],
      ["pullRequests.invalidate", {}],
      ["pullRequests.reviewGuide", writeRef],
      ["issues.list", { state: "open" }],
      ["issueTrackers.list", {}],
      ["sourceControl.star", { provider: "github", host: "github.com", repository: "acme-example/demo-repo" }],
      ["git.preparePullRequestThread", { cwd: workspaceDir, reference: "1053", mode: "local" }],
    ] as const) {
      await restrictedUi.send(reg.reference, restrictedReq, tag, payload);
      assert.equal((await restrictedUi.rpcReply(restrictedReq++)).exit._tag, "Failure", `${label} ${tag}`);
    }
    assert.equal(upstreamRpcTags.length, beforeRestricted);

    const watchReq = restrictedReq++;
    await restrictedUi.send(reg.reference, watchReq, "orchestration.dispatchCommand", {
      type: "thread.pull-request.watch",
      commandId: `cmd-pr-watch-blocked-${label}`,
      threadId: threadA,
      host: "github.com",
      repository: "acme-example/demo-repo",
      number: 1053,
      watching: false,
    });
    assert.equal((await restrictedUi.rpcReply(watchReq)).exit._tag, "Failure");
    for (const [index, command] of [
      { type: "thread.pull-request.link", host: "github.com", repository: "acme-example/demo-repo", number: 1053, url: prUrl, source: "manual" },
      { type: "thread.issue.unlink", projectId: "project-a", tracker: "github", host: "github.com", scope: "acme-example/demo-repo", key: "7" },
    ].entries()) {
      const linkReq = restrictedReq++;
      await restrictedUi.send(reg.reference, linkReq, "orchestration.dispatchCommand", {
        ...command, commandId: `cmd-link-blocked-${label}-${index}`, threadId: threadA,
      });
      assert.equal((await restrictedUi.rpcReply(linkReq)).exit._tag, "Failure");
    }
    assert.equal(blockedCommands.length, 0);
  }

  // 3. A read-only local owner keeps the reads but sees no write capability and reaches no write.
  const readOnlyUi = harness(t, host.lease, undefined, undefined, {
    localOwner: true, role: "owner", canWrite: false, workspaceRoot: workspaceDir, provider: "codex", allowedProviders: ["codex"],
  });
  const readOnlyReg = await readOnlyUi.register();
  await readOnlyUi.open(readOnlyReg.reference);
  const readOnlyEnv = await readOnlyUi.httpJson(readOnlyReg.reference, "/.well-known/t3/environment") as {
    capabilities: Record<string, unknown>;
  };
  assert.equal(readOnlyEnv.capabilities.pullRequests, true);
  assert.equal(readOnlyEnv.capabilities.issues, true);
  assert.equal(readOnlyEnv.capabilities.threadPullRequestLinking, undefined);
  assert.equal(readOnlyEnv.capabilities.pullRequestStackActions, undefined);
  await readOnlyUi.send(readOnlyReg.reference, 0, "pullRequests.list", { state: "open" });
  const readOnlyList = decodeUnknownSync(PullRequestListResult)((await readOnlyUi.rpcReply(0)).exit.value);
  assert.deepEqual(readOnlyList.providers[0]?.actions, []);
  await readOnlyUi.send(readOnlyReg.reference, 1, "pullRequests.detail", writeRef);
  const readOnlyDetail = await readOnlyUi.rpcReply(1);
  assert.equal(readOnlyDetail.exit._tag, "Success");
  const decodedReadOnly = decodeUnknownSync(PullRequestDetail)(readOnlyDetail.exit.value);
  assert.equal(decodedReadOnly.capabilities.comment, false);
  assert.deepEqual(decodedReadOnly.capabilities.actions, []);
  assert.equal(decodedReadOnly.viewerPermissions.comment, false);
  await readOnlyUi.send(readOnlyReg.reference, 2, "pullRequests.activity", writeRef);
  const readOnlyActivity = decodeUnknownSync(PullRequestActivity)((await readOnlyUi.rpcReply(2)).exit.value);
  assert.equal(readOnlyActivity.comments[0]?.canEdit, false);
  assert.equal(readOnlyActivity.reviewThreads[0]?.canResolve, false);
  const beforeReadOnlyWrites = upstreamRpcTags.length;
  let readOnlyReq = 3;
  for (const [tag, payload] of [
    ["pullRequests.comment", { ...writeRef, body: "hi" }],
    ["pullRequests.runAction", { ...writeRef, action: "merge" }],
    ["pullRequests.generateReviewGuide", writeRef],
    ["git.preparePullRequestThread", { cwd: workspaceDir, reference: "1053", mode: "local" }],
  ] as const) {
    await readOnlyUi.send(readOnlyReg.reference, readOnlyReq, tag, payload);
    assert.equal((await readOnlyUi.rpcReply(readOnlyReq++)).exit._tag, "Failure", `read-only ${tag}`);
  }
  assert.equal(upstreamRpcTags.length, beforeReadOnlyWrites);
});

test("owner settings writes run only on the owner port with a live settings fence, refuse an echoed tracker token, and keep issue reads pinned to the bound project", async (t) => {
  const workspaceDir = mkdtempSync(join(tmpdir(), "cs-stock-issues-ws-"));
  t.after(() => rmSync(workspaceDir, { recursive: true, force: true }));
  const trackerToken = "lin_api_synthetic-tracker-token-canary";
  const issueUrl = "https://github.com/acme-example/demo-repo/issues/7";
  const upstreamRpcTags: string[] = [];
  const issueListPayloads: unknown[] = [];
  const host = await engine(t, {
    permissions: ["orchestration:read", "orchestration:operate", "source-control:write"],
    onHttp: (path) => path === "/.well-known/t3/environment" ? {
      environmentId: engineEnvironmentId, serverVersion: "1.0.0", platform: { os: "darwin", arch: "arm64" },
      orchestrationProtocolVersion: 2, capabilities: { pullRequests: true, issues: true },
    } : undefined,
    onRpc: (request) => {
      upstreamRpcTags.push(request.tag);
      if (request.tag === "issues.list") {
        issueListPayloads.push(request.payload);
        const issue = (projectId: string, key: string) => ({
          projectId, projectTitle: projectId === "project-a" ? "CommonSwarm" : "Foreign",
          tracker: "github", host: "github.com", scope: "acme-example/demo-repo", key,
          displayKey: `#${key}`, title: `Issue ${key}`, url: `https://github.com/acme-example/demo-repo/issues/${key}`,
          author: { login: "example-bot", name: null, avatarUrl: null }, state: { category: "open", name: "Open" },
          createdAt: date, updatedAt: date, closedAt: null, assignees: [], labels: [], commentCount: 0,
        });
        const tracker = (name: string, host: string, projectCount: number) => ({
          tracker: name, host, projectCount, capabilities: null, configured: true, detail: null,
        });
        return {
          viewers: { "github.com": "example-bot", "gitlab.example.org": "foreign-user" },
          trackers: [tracker("github", "github.com", 4), tracker("gitlab", "gitlab.example.org", 1)],
          entries: [issue("project-a", "7"), issue("project-b", "9")],
          errors: [{ projectId: "project-b", projectTitle: "Foreign", message: "foreign-err" }],
          nextCursors: { "github acme-example/demo-repo": "raw-issue-cursor" },
        };
      }
      return undefined;
    },
  });

  let echoToken = false;
  let settingsAllowed = true;
  const ownerCalls: Array<{ method: string; payload: unknown }> = [];
  const denials: Array<[string, string]> = [];
  const connection = (account: string) => ({
    tracker: "linear", displayName: "Linear", host: "linear.app", scopeNoun: "team",
    credential: { label: "Personal API key", helpUrl: "https://linear.app/settings/api" },
    connected: true, account, detail: null, scopes: [{ key: "ENG", name: "Engineering" }],
  });
  const ownerRpc: StockOwnerRpcPort = {
    call: async (_context, _scope, input) => {
      ownerCalls.push({ method: input.method, payload: input.payload });
      switch (input.method) {
        case "issueTrackers.connect":
          return connection(echoToken ? `owner ${trackerToken}` : "owner-account");
        case "issueTrackers.bindProject":
        case "sourceControl.signInCancel":
          return undefined;
        case "sourceControl.signInStart":
          return { userCode: "WDJB-MJHT", verificationUri: "https://github.com/login/device", expiresAt: 1_900_000_000_000 };
        case "sourceControl.signInWait":
          return { account: "example-bot" };
      }
    },
  };
  const providerSetup: StockProviderSetupPort = {
    call: async () => { throw new Error("Provider setup is not part of this test."); },
    subscribe: async () => () => {},
  };
  const settings = {
    // Only write authority is withdrawn, so the read-only monitor keeps the registration alive.
    authorizeSettings: async (_context: unknown, _scope: unknown, write: boolean) => {
      if (write && !settingsAllowed) throw new Error("Settings authority revoked.");
      return { workspaceRoot: workspaceDir, allowedProviders: ["codex"] };
    },
    onDenied: (method: string, reason: string) => { denials.push([method, reason]); },
    ownerRpc,
    providerSetup,
  };
  const commands: Record<string, unknown>[] = [];
  const ui = harness(t, host.lease, async (_scope, command) => {
    commands.push(command);
    return { sequence: commands.length };
  }, settings, { localOwner: true, workspaceRoot: workspaceDir, allowedProviders: ["codex"] });
  const reg = await ui.register();
  await ui.open(reg.reference);

  const env = await ui.httpJson(reg.reference, "/.well-known/t3/environment") as { capabilities: Record<string, unknown> };
  assert.equal(env.capabilities.issues, true);
  const session = await ui.httpJson(reg.reference, "/api/auth/session") as { scopes: string[] };
  assert.ok(session.scopes.includes("settings:write"), "the source control settings page needs settings:write");
  assert.ok(session.scopes.includes("source-control:write"));

  // 1. A tracker connection reaches the owner port with its exact keys and never the seat transport.
  let req = 1;
  await ui.send(reg.reference, req, "issueTrackers.connect", { tracker: "linear", token: ` ${trackerToken} `, fields: {} });
  const connected = await ui.rpcReply(req++);
  assert.equal(connected.exit._tag, "Success");
  const decodedConnection = decodeUnknownSync(IssueTrackerConnection)(connected.exit.value);
  assert.equal(decodedConnection.account, "owner-account");
  assert.equal(decodedConnection.credential.label, "Personal API key");
  assert.deepEqual(ownerCalls.at(-1), { method: "issueTrackers.connect", payload: { tracker: "linear", token: trackerToken, fields: {} } });
  assert.equal(upstreamRpcTags.includes("issueTrackers.connect"), false);

  // 2. An engine reply that echoes the submitted token fails closed and never reaches the renderer.
  echoToken = true;
  await ui.send(reg.reference, req, "issueTrackers.connect", { tracker: "linear", token: trackerToken });
  const echoed = await ui.rpcReply(req++);
  assert.equal(echoed.exit._tag, "Failure");
  assert.deepEqual(denials.at(-1), ["issueTrackers.connect", "filtered_output"]);
  assert.equal(JSON.stringify(ui.events).includes(trackerToken), false);
  echoToken = false;

  // 3. Extra keys, short tokens and a foreign project are refused before the owner port.
  const callsBeforeRefusals = ownerCalls.length;
  for (const [tag, payload] of [
    ["issueTrackers.connect", { tracker: "linear", token: trackerToken, scope: "everything" }],
    ["issueTrackers.connect", { tracker: "linear", token: "short" }],
    ["issueTrackers.connect", { tracker: "Linear!", token: trackerToken }],
    ["issueTrackers.bindProject", { projectId: "project-b", binding: null }],
    ["issueTrackers.bindProject", { projectId: "project-a", binding: { tracker: "linear", scope: "ENG", owner: "x" } }],
    ["sourceControl.signInStart", { provider: "github", host: "github.com", returnUrl: "https://evil.example" }],
    ["sourceControl.signInStart", { provider: "github", host: "github.com/../evil" }],
  ] as const) {
    await ui.send(reg.reference, req, tag, payload);
    assert.equal((await ui.rpcReply(req++)).exit._tag, "Failure", `${tag} must be refused`);
    assert.deepEqual(denials.at(-1), [tag, "invalid_input"]);
  }
  assert.equal(ownerCalls.length, callsBeforeRefusals);

  // 4. The bound project's binding and the device sign-in pass with their exact keys.
  await ui.send(reg.reference, req, "issueTrackers.bindProject", { projectId: "project-a", binding: { tracker: "linear", scope: " ENG " } });
  const bound = await ui.rpcReply(req++);
  assert.equal(bound.exit._tag, "Success");
  assert.equal(bound.exit.value, null);
  assert.deepEqual(ownerCalls.at(-1)?.payload, { projectId: "project-a", binding: { tracker: "linear", scope: "ENG" } });
  await ui.send(reg.reference, req, "sourceControl.signInStart", { provider: "github", host: "github.com" });
  const prompt = await ui.rpcReply(req++);
  assert.deepEqual(prompt.exit.value, {
    userCode: "WDJB-MJHT", verificationUri: "https://github.com/login/device", expiresAt: 1_900_000_000_000,
  });
  await ui.send(reg.reference, req, "sourceControl.signInWait", { provider: "github", host: "github.com" });
  assert.deepEqual((await ui.rpcReply(req++)).exit.value, { account: "example-bot" });
  await ui.send(reg.reference, req, "sourceControl.signInCancel", { provider: "github", host: "github.com" });
  assert.equal((await ui.rpcReply(req++)).exit.value, null);

  // 5. Losing settings write authority refuses the next call before it reaches the owner port.
  settingsAllowed = false;
  const callsBeforeRevocation = ownerCalls.length;
  await ui.send(reg.reference, req, "sourceControl.signInStart", { provider: "github", host: "github.com" });
  assert.equal((await ui.rpcReply(req++)).exit._tag, "Failure");
  assert.deepEqual(denials.at(-1), ["sourceControl.signInStart", "unauthorized"]);
  assert.equal(ownerCalls.length, callsBeforeRevocation);
  settingsAllowed = true;

  // 6. Issue reads are pinned to the bound project; paging and foreign projects are refused.
  await ui.send(reg.reference, req, "issues.list", { state: "open", excludeProjectIds: ["project-b"] });
  const list = await ui.rpcReply(req++);
  assert.equal(list.exit._tag, "Success");
  assert.deepEqual(issueListPayloads.at(-1), { state: "open", projectId: "project-a" });
  const listValue = decodeUnknownSync(IssueListResult)(list.exit.value);
  assert.deepEqual(listValue.entries.map((entry) => entry.url), [issueUrl]);
  assert.deepEqual(listValue.errors, []);
  assert.deepEqual(listValue.trackers.map((tracker) => [tracker.host, tracker.projectCount]), [["github.com", 1]]);
  assert.deepEqual(Object.keys(listValue.viewers), ["github.com"]);
  assert.deepEqual(listValue.nextCursors, {});
  const listsBeforeRefusals = issueListPayloads.length;
  for (const payload of [
    { state: "open", projectId: "project-b" },
    { state: "open", cursors: { "github acme-example/demo-repo": "raw-issue-cursor" } },
    { state: "open", sql: "1" },
  ]) {
    await ui.send(reg.reference, req, "issues.list", payload);
    assert.equal((await ui.rpcReply(req++)).exit._tag, "Failure");
  }
  await ui.send(reg.reference, req, "issues.comment", {
    projectId: "project-b", tracker: "github", host: "github.com", scope: "acme-example/demo-repo", key: "9", body: "hi",
  });
  assert.equal((await ui.rpcReply(req++)).exit._tag, "Failure");
  assert.equal(issueListPayloads.length, listsBeforeRefusals);
  assert.equal(upstreamRpcTags.includes("issues.comment"), false);

  // 7. An issue link must name the bound project before it reaches the broker.
  const issueLink = {
    type: "thread.issue.link", threadId: threadA, projectId: "project-a", tracker: "github", host: "github.com",
    scope: "acme-example/demo-repo", key: "7", url: issueUrl, displayKey: "#7", title: "Issue 7", source: "manual",
  };
  await ui.send(reg.reference, req, "orchestration.dispatchCommand", { ...issueLink, commandId: "cmd-issue-foreign", projectId: "project-b" });
  assert.equal((await ui.rpcReply(req++)).exit._tag, "Failure");
  await ui.send(reg.reference, req, "orchestration.dispatchCommand", { ...issueLink, commandId: "cmd-issue-extra", owner: "x" });
  assert.equal((await ui.rpcReply(req++)).exit._tag, "Failure");
  assert.equal(commands.length, 0);
  await ui.send(reg.reference, req, "orchestration.dispatchCommand", { ...issueLink, commandId: "cmd-issue-own" });
  assert.equal((await ui.rpcReply(req++)).exit._tag, "Success");
  assert.equal(commands.length, 1);
  assert.equal(commands[0]?.type, "thread.issue.link");
  assert.equal(commands[0]?.projectId, "project-a");

  // 8. Remote, viewer and read-only bindings never reach the owner port, even with every option set.
  for (const [label, overrides] of [
    ["remote", { localOwner: false, role: "owner", canWrite: true }],
    ["viewer", { localOwner: true, role: "viewer", canWrite: false }],
    ["read-only", { localOwner: true, role: "owner", canWrite: false }],
  ] as const) {
    const restricted = harness(t, host.lease, async () => ({ sequence: 1 }), settings, {
      ...overrides, workspaceRoot: workspaceDir, allowedProviders: ["codex"],
    });
    const restrictedReg = await restricted.register();
    await restricted.open(restrictedReg.reference);
    const before = ownerCalls.length;
    let restrictedReq = 1;
    for (const [tag, payload] of [
      ["issueTrackers.connect", { tracker: "linear", token: trackerToken }],
      ["issueTrackers.bindProject", { projectId: "project-a", binding: null }],
      ["sourceControl.signInStart", { provider: "github", host: "github.com" }],
    ] as const) {
      await restricted.send(restrictedReg.reference, restrictedReq, tag, payload);
      assert.equal((await restricted.rpcReply(restrictedReq++)).exit._tag, "Failure", `${label} ${tag}`);
    }
    assert.equal(ownerCalls.length, before, `${label} must not reach the owner port`);
  }
});

test("owner settings inputs refuse host-scoped bindings and keep exact contract keys", () => {
  const seat: StockBinding = {
    ownerId: "owner", workspaceId: "workspace-a", seatId: "seat-a", projectId: "project-a", threadId: threadA,
    engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "binding-a", epoch: 1,
    role: "owner", canWrite: true, localOwner: true, keyId: "local-key",
  };
  const hostScope: StockBinding = {
    kind: "host", ownerId: "owner", workspaceId: "workspace-a", seatId: "", projectId: "", threadId: "",
    engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "", epoch: 0,
    role: "owner", canWrite: true, localOwner: true, keyId: "local-key", allowedProviders: ["codex"],
  };
  const projectSettings = STOCK_OWNER_RPC_WRITES.filter((method) =>
    method.startsWith("issueTrackers.") || method.startsWith("sourceControl."));
  assert.equal(projectSettings.length, 5);
  for (const method of projectSettings) {
    // Project settings need no bound thread.
    assert.notEqual(stockOwnerRpcInput(method, method === "issueTrackers.connect" ? { tracker: "linear", token: null }
      : method === "issueTrackers.bindProject" ? { projectId: "project-a", binding: null }
      : { provider: "github", host: "github.com" }, { ...seat, threadId: "" }), null, `${method} without a thread`);
    const payload = method === "issueTrackers.connect" ? { tracker: "linear", token: null }
      : method === "issueTrackers.bindProject" ? { projectId: "project-a", binding: null }
      : { provider: "github", host: "github.com" };
    assert.notEqual(stockOwnerRpcInput(method, payload, seat), null, method);
    assert.equal(stockOwnerRpcInput(method, payload, hostScope), null, `${method} on a host binding`);
    assert.equal(stockOwnerRpcInput(method, payload, { ...seat, localOwner: false }), null, `${method} remote`);
    assert.equal(stockOwnerRpcInput(method, payload, { ...seat, role: "viewer" }), null, `${method} viewer`);
    assert.equal(stockOwnerRpcInput(method, payload, { ...seat, canWrite: false }), null, `${method} read-only`);
  }
  assert.deepEqual(stockOwnerRpcInput("issueTrackers.connect", { tracker: "linear", token: null }, seat),
    { method: "issueTrackers.connect", payload: { tracker: "linear", token: null }, secrets: [] });
  assert.deepEqual(stockOwnerRpcInput("issueTrackers.connect", { tracker: "linear", token: "abcdefghij", fields: { site: " acme " } }, seat),
    { method: "issueTrackers.connect", payload: { tracker: "linear", token: "abcdefghij", fields: { site: "acme" } }, secrets: ["abcdefghij"] });
  assert.equal(stockOwnerRpcInput("issueTrackers.connect", {
    tracker: "linear", token: "abcdefghij", fields: JSON.parse('{"__proto__":"x"}'),
  }, seat), null);
  assert.equal(stockOwnerRpcInput("issueTrackers.connect", { tracker: "linear" }, seat), null);
  assert.equal(stockOwnerRpcInput("issueTrackers.bindProject", { projectId: "project-b", binding: null }, seat), null);
  assert.equal(stockOwnerRpcInput("issueTrackers.bindProject", {
    projectId: "project-a", binding: { tracker: "linear", scope: "ENG", additionalScopes: Array.from({ length: 251 }, () => "x") },
  }, seat), null);
  assert.equal(stockOwnerRpcInput("sourceControl.clone", { provider: "github", host: "github.com" }, seat), null);
  const signInStart = { method: "sourceControl.signInStart" as const, payload: { provider: "github", host: "github.com" }, secrets: [] };
  assert.equal(stockOwnerRpcResult(signInStart, {
    userCode: "WDJB-MJHT", verificationUri: "http://github.com/login/device", expiresAt: 1,
  }).ok, false);
  assert.equal(stockOwnerRpcResult(signInStart, {
    userCode: "WDJB-MJHT", verificationUri: "https://user:pass@github.com/login/device", expiresAt: 1,
  }).ok, false);
  assert.equal(stockOwnerRpcResult({
    method: "issueTrackers.bindProject", payload: { projectId: "project-a", binding: null }, secrets: [],
  }, { leaked: true }).ok, false);
});

test("request_secret delivers secret_request items, accepts save/decline answers, scrubs echoed secrets, and rejects unauthorized or reference answers", async (t) => {
  const workspaceDir = mkdtempSync(join(tmpdir(), "cs-stock-secret-ws-"));
  t.after(() => rmSync(workspaceDir, { recursive: true, force: true }));

  const answeredPayloads: Array<Record<string, unknown>> = [];
  const singleSecret = "sk-live-canary-secret-123456";
  const multiSecretA = "val-canary-alpha-987654";
  const multiSecretB = "val-canary-beta-654321";
  let pushThreadEvent: ((values: unknown[]) => void) | undefined;

  const secretItem = {
    id: "item-secret-1",
    threadId: threadA,
    runId: "run-1",
    nodeId: null,
    type: "secret_request",
    ordinal: 1,
    status: "running",
    title: "API Key",
    startedAt: date,
    completedAt: null,
    updatedAt: date,
    label: "Provider API Key",
    reason: "Needed to run verification",
    url: "https://example.com/keys",
    placeholder: "sk-...",
    delivery: "file",
    fields: [{ name: "API_KEY", label: "API Key", placeholder: "key..." }],
    secretStatus: "pending",
  };

  const host = await engine(t, {
    onHttp: (path) => {
      if (path === encodedThreadPath + "/bounded") {
        return {
          snapshotSequence: 1,
          historyCursor: null,
          hasMoreHistory: false,
          projection: {
            thread: { ...threadDefaults, id: threadA, projectId: "project-a", title: "Secret thread", worktreePath: workspaceDir },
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
            turnItems: [secretItem],
            checkpointScopes: [],
            checkpoints: [],
            contextHandoffs: [],
            contextTransfers: [],
            visibleTurnItems: [
              { position: 0, visibility: "local", sourceThreadId: threadA, sourceItemId: "item-secret-1", item: secretItem },
            ],
            updatedAt: date,
          },
        };
      }
      return undefined;
    },
    onRpc: (request) => {
      if (request.tag === "secrets.answerRequest") {
        answeredPayloads.push(request.payload as Record<string, unknown>);
        return null;
      }
      return undefined;
    },
    onSubscribe: (request, push) => {
      if (request.tag === "orchestration.subscribeThread") {
        pushThreadEvent = push;
        push([{
          kind: "event",
          sequence: 1,
          event: {
            id: "ev-secret-1",
            threadId: threadA,
            runId: "run-1",
            nodeId: null,
            driver: "codex",
            providerInstanceId: "codex",
            occurredAt: date,
            type: "turn-item.updated",
            payload: secretItem,
          },
        }]);
        return true;
      }
      return false;
    },
  });

  const ui = harness(t, host.lease, undefined, undefined, {
    localOwner: true,
    role: "owner",
    canWrite: true,
    workspaceRoot: workspaceDir,
    provider: "codex",
    allowedProviders: ["codex"],
  });
  const { reference } = await ui.register();
  await ui.open(reference);

  // 1. secret_request turn item survives bounded snapshot and thread stream cleanly.
  const bounded = await ui.httpJson(reference, encodedThreadPath + "/bounded") as {
    projection: { turnItems: Array<Record<string, unknown>> };
  };
  assert.equal(bounded.projection.turnItems[0]?.type, "secret_request");
  assert.equal(bounded.projection.turnItems[0]?.secretStatus, "pending");
  assert.equal(bounded.projection.turnItems[0]?.delivery, "file");

  await ui.send(reference, 1, "orchestration.subscribeThread", { threadId: threadA });
  const initialChunk = await ui.rpcChunk(1);
  assert.equal((initialChunk.values as Array<{ event: { payload: { type: string } } }>)[0]?.event.payload.type, "secret_request");

  // 2. Single-secret save, multi-field save, and decline all succeed.
  await ui.send(reference, 2, "secrets.answerRequest", {
    threadId: threadA,
    turnItemId: "item-secret-1",
    answer: { type: "save", secret: `  ${singleSecret}  ` },
  });
  assert.equal((await ui.rpcReply(2)).exit._tag, "Success");

  await ui.send(reference, 3, "secrets.answerRequest", {
    threadId: threadA,
    turnItemId: "item-secret-2",
    answer: { type: "save", values: { API_KEY: ` ${multiSecretA} `, API_SECRET: multiSecretB } },
  });
  assert.equal((await ui.rpcReply(3)).exit._tag, "Success");

  await ui.send(reference, 4, "secrets.answerRequest", {
    threadId: threadA,
    turnItemId: "item-secret-3",
    answer: { type: "decline" },
  });
  assert.equal((await ui.rpcReply(4)).exit._tag, "Success");
  assert.deepEqual(answeredPayloads, [
    { threadId: threadA, turnItemId: "item-secret-1", answer: { type: "save", secret: singleSecret } },
    { threadId: threadA, turnItemId: "item-secret-2", answer: { type: "save", values: { API_KEY: multiSecretA, API_SECRET: multiSecretB } } },
    { threadId: threadA, turnItemId: "item-secret-3", answer: { type: "decline" } },
  ]);

  // 3. Any submitted secret echoed back by the engine is scrubbed before reaching the renderer.
  pushThreadEvent?.([
    {
      kind: "event",
      sequence: 2,
      event: {
        id: "ev-echo-1",
        threadId: threadA,
        runId: "run-1",
        nodeId: null,
        driver: "codex",
        providerInstanceId: "codex",
        occurredAt: date,
        type: "message.updated",
        payload: {
          id: "msg-echo-1",
          threadId: threadA,
          runId: "run-1",
          nodeId: null,
          role: "assistant",
          text: `Leaked single=${singleSecret} and multi=${multiSecretA}`,
          streaming: false,
          createdAt: date,
          updatedAt: date,
        },
      },
    },
  ]);
  const echoedChunk = await ui.rpcChunk(1, 1);
  const echoedText = (echoedChunk.values as Array<{ event: { payload: { text: string } } }>)[0]?.event.payload.text ?? "";
  assert.equal(echoedText.includes(singleSecret), false);
  assert.equal(echoedText.includes(multiSecretA), false);

  // 3b. Short PIN (< 8 chars) is also registered before dispatch and scrubbed on echo.
  const shortPin = "4829";
  await ui.send(reference, 10, "secrets.answerRequest", {
    threadId: threadA,
    turnItemId: "item-secret-pin",
    answer: { type: "save", secret: shortPin },
  });
  assert.equal((await ui.rpcReply(10)).exit._tag, "Success");
  pushThreadEvent?.([
    {
      kind: "event",
      sequence: 3,
      event: {
        id: "ev-echo-pin",
        threadId: threadA,
        runId: "run-1",
        nodeId: null,
        driver: "codex",
        providerInstanceId: "codex",
        occurredAt: date,
        type: "message.updated",
        payload: {
          id: "msg-echo-pin",
          threadId: threadA,
          runId: "run-1",
          nodeId: null,
          role: "assistant",
          text: `Echoed short PIN=${shortPin}`,
          streaming: false,
          createdAt: date,
          updatedAt: date,
        },
      },
    },
  ]);
  const echoedPinChunk = await ui.rpcChunk(1, 2);
  const echoedPinText = (echoedPinChunk.values as Array<{ event: { payload: { text: string } } }>)[0]?.event.payload.text ?? "";
  assert.equal(echoedPinText.includes(shortPin), false);

  // 3c. Capacity-crossing multi-field save fails closed atomically with 0 upstream dispatch and no partial registration.
  // Current secretValues: 2 lease secrets + 1 cookie (from bounded HTTP) + 4 submitted secrets = 7.
  // Fill 56 more unique secrets (total 63, leaving exactly 1 slot before cap 64).
  let capReqId = 20;
  for (let i = 0; i < 56; i++) {
    await ui.send(reference, capReqId, "secrets.answerRequest", {
      threadId: threadA,
      turnItemId: `item-fill-${i}`,
      answer: { type: "save", secret: `fill-secret-slot-${i}` },
    });
    assert.equal((await ui.rpcReply(capReqId)).exit._tag, "Success");
    capReqId++;
  }
  const countAtSlot63 = answeredPayloads.length;
  // A 2-field save needs 2 slots (63 + 2 > 64): entire save must be rejected with 0 upstream dispatch.
  await ui.send(reference, capReqId, "secrets.answerRequest", {
    threadId: threadA,
    turnItemId: "item-overflow-multi",
    answer: { type: "save", values: { FIRST: "overflow-first-val", SECOND: "overflow-second-val" } },
  });
  assert.equal((await ui.rpcReply(capReqId)).exit._tag, "Failure");
  assert.equal(answeredPayloads.length, countAtSlot63);
  capReqId++;

  // Because the rejected multi-field save did not partially consume slot 64, a 1-field save still fits in slot 64 and scrubs.
  const slot64Secret = "final-slot-64-secret";
  await ui.send(reference, capReqId, "secrets.answerRequest", {
    threadId: threadA,
    turnItemId: "item-slot-64",
    answer: { type: "save", secret: slot64Secret },
  });
  assert.equal((await ui.rpcReply(capReqId)).exit._tag, "Success");
  assert.equal(answeredPayloads.length, countAtSlot63 + 1);
  capReqId++;

  pushThreadEvent?.([
    {
      kind: "event",
      sequence: 4,
      event: {
        id: "ev-echo-64",
        threadId: threadA,
        runId: "run-1",
        nodeId: null,
        driver: "codex",
        providerInstanceId: "codex",
        occurredAt: date,
        type: "message.updated",
        payload: {
          id: "msg-echo-64",
          threadId: threadA,
          runId: "run-1",
          nodeId: null,
          role: "assistant",
          text: `Echoed slot 64=${slot64Secret}`,
          streaming: false,
          createdAt: date,
          updatedAt: date,
        },
      },
    },
  ]);
  const echoed64Chunk = await ui.rpcChunk(1, 3);
  const echoed64Text = (echoed64Chunk.values as Array<{ event: { payload: { text: string } } }>)[0]?.event.payload.text ?? "";
  assert.equal(echoed64Text.includes(slot64Secret), false);

  // At cap 64, any new distinct secret fails closed (0 upstream dispatch), while decline still succeeds.
  const countAtSlot64 = answeredPayloads.length;
  await ui.send(reference, capReqId, "secrets.answerRequest", {
    threadId: threadA,
    turnItemId: "item-slot-65",
    answer: { type: "save", secret: "65th-secret-rejected" },
  });
  assert.equal((await ui.rpcReply(capReqId)).exit._tag, "Failure");
  assert.equal(answeredPayloads.length, countAtSlot64);
  capReqId++;

  await ui.send(reference, capReqId, "secrets.answerRequest", {
    threadId: threadA,
    turnItemId: "item-decline-at-cap",
    answer: { type: "decline" },
  });
  assert.equal((await ui.rpcReply(capReqId)).exit._tag, "Success");
  assert.equal(answeredPayloads.length, countAtSlot64 + 1);
  capReqId++;

  // 4. Negative cases fail closed with 0 upstream requests.
  const countBeforeBad = answeredPayloads.length;
  for (const [reqId, badPayload] of [
    [capReqId, { threadId: threadA, turnItemId: "item-secret-1", answer: { type: "reference", reference: { provider: "vault-test", ref: "secret-ref://test-vault/item" } } }],
    [capReqId + 1, { threadId: "thread-b", turnItemId: "item-secret-1", answer: { type: "decline" } }],
    [capReqId + 2, { threadId: threadA, turnItemId: "item-secret-1", answer: { type: "save", secret: "   " } }],
    [capReqId + 3, { threadId: threadA, turnItemId: "item-secret-1", answer: { type: "save", values: { "BAD\nKEY": "secret-val-123456" } } }],
    [capReqId + 4, { threadId: threadA, turnItemId: "item-secret-1", answer: { type: "save", values: { constructor: "secret-val-123456" } } }],
  ] as const) {
    await ui.send(reference, reqId, "secrets.answerRequest", badPayload);
    assert.equal((await ui.rpcReply(reqId)).exit._tag, "Failure");
  }
  assert.equal(answeredPayloads.length, countBeforeBad);

  // 5. Read-only viewer cannot answer secret requests.
  const viewerUi = harness(t, host.lease, undefined, undefined, {
    localOwner: true,
    role: "viewer",
    canWrite: false,
    workspaceRoot: workspaceDir,
  });
  const viewerReg = await viewerUi.register();
  await viewerUi.open(viewerReg.reference);
  await viewerUi.send(viewerReg.reference, 1, "secrets.answerRequest", {
    threadId: threadA,
    turnItemId: "item-secret-1",
    answer: { type: "decline" },
  });
  assert.equal((await viewerUi.rpcReply(1)).exit._tag, "Failure");
  assert.equal(answeredPayloads.length, countBeforeBad);
});

test("delayed pre-removal HTTP shell and getThreadFamily rebuilds are discarded after live invalidation and never restore removed children", async (t) => {
  const workspaceDir = mkdtempSync(join(tmpdir(), "cs-stock-family-race-ws-"));
  const childWt = join(workspaceDir, ".worktrees", "child-1");
  mkdirSync(childWt, { recursive: true });
  t.after(() => rmSync(workspaceDir, { recursive: true, force: true }));

  const child1 = "thread:project:11111111-1111-4111-8111-111111111111:33333333-3333-4333-8333-333333333331";
  const childGrand = "thread:project:11111111-1111-4111-8111-111111111111:44444444-4444-4444-8444-444444444441";
  const childFresh = "thread:project:11111111-1111-4111-8111-111111111111:55555555-5555-4555-8555-555555555551";

  const rootRow = { ...threadDefaults, id: threadA, projectId: "project-a", title: "Root", worktreePath: workspaceDir };
  const child1Row = {
    ...threadDefaults,
    id: child1,
    projectId: "project-a",
    title: "Child 1",
    worktreePath: childWt,
    lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: child1 },
    delegatedFrom: { environmentId: engineEnvironmentId, threadId: threadA, title: "Root" },
  };
  const childGrandRow = {
    ...threadDefaults,
    id: childGrand,
    projectId: "project-a",
    title: "Grandchild 1",
    worktreePath: childWt,
    lineage: { parentThreadId: child1, relationshipToParent: "subagent", rootThreadId: child1 },
    delegatedFrom: { environmentId: engineEnvironmentId, threadId: child1, title: "Child 1" },
  };
  const childFreshRow = {
    ...threadDefaults,
    id: childFresh,
    projectId: "project-a",
    title: "Fresh replacement child",
    worktreePath: childWt,
    lineage: { parentThreadId: threadA, relationshipToParent: "subagent", rootThreadId: threadA },
    delegatedFrom: { environmentId: engineEnvironmentId, threadId: threadA, title: "Root" },
  };

  let shellDelay: { entered: ReturnType<typeof deferred>; gate: ReturnType<typeof deferred>; threads: unknown[] } | null = null;
  let holdFamily: { entered: ReturnType<typeof deferred<string | number>> } | null = null;
  let liveFamilyThreads: unknown[] = [rootRow, child1Row, childGrandRow];
  let pushShell: ((values: unknown[]) => void) | undefined;

  const host = await engine(t, {
    onHttp: (path) => {
      if (path === "/api/orchestration/shell") {
        const snapshotBody = (threads: unknown[]) => ({
          schemaVersion: 2,
          snapshotSequence: 9,
          projects: [
            { id: "project-a", title: "Project A", workspaceRoot: workspaceDir, defaultModelSelection: null, createdAt: date, updatedAt: date, scripts: [] },
          ],
          threads,
          archivedThreads: [],
        });
        if (shellDelay) {
          const activeDelay = shellDelay;
          shellDelay = null;
          activeDelay.entered.resolve();
          return activeDelay.gate.promise.then(() => snapshotBody(activeDelay.threads));
        }
        return snapshotBody(liveFamilyThreads);
      }
      return undefined;
    },
    onRpc: (request) => {
      if (request.tag === "orchestration.getThreadFamily") {
        if (holdFamily) {
          const activeHold = holdFamily;
          holdFamily = null;
          activeHold.entered.resolve(request.id);
          return undefined;
        }
        return { snapshotSequence: 9, threads: liveFamilyThreads };
      }
      if (request.tag === "pullRequests.linkedThreads") {
        return {
          threads: [
            { id: threadA, projectId: "project-a", title: "Root", archivedAt: null },
            { id: child1, projectId: "project-a", title: "Child 1", archivedAt: null },
            { id: childGrand, projectId: "project-a", title: "Grandchild 1", archivedAt: null },
            { id: childFresh, projectId: "project-a", title: "Fresh replacement child", archivedAt: null },
          ],
        };
      }
      return undefined;
    },
    onSubscribe: (request, push) => {
      if (request.tag === "orchestration.subscribeShell") {
        pushShell = push;
        return true;
      }
      return false;
    },
  });

  const ui = harness(t, host.lease, undefined, undefined, {
    localOwner: true,
    role: "owner",
    canWrite: true,
    workspaceRoot: workspaceDir,
    provider: "codex",
    allowedProviders: ["codex"],
  });
  const { reference } = await ui.register();
  await ui.open(reference);

  // Open subscribeShell and admit initial [threadA, child1, childGrand].
  await ui.send(reference, 1, "orchestration.subscribeShell", {});
  await ui.send(reference, 2, "orchestration.getThreadFamily", { threadId: threadA });
  assert.equal((await ui.rpcReply(2)).exit._tag, "Success");

  // 1. Race against live thread.removed: hold BOTH pre-removal HTTP shell and getThreadFamily in flight.
  const removalShellDelay = { entered: deferred(), gate: deferred(), threads: [rootRow, child1Row, childGrandRow] };
  shellDelay = removalShellDelay;
  const staleShellPromise = ui.http(reference, "/api/orchestration/shell", { id: "stale-shell-1" });
  await removalShellDelay.entered.promise;

  const removalFamilyHold = { entered: deferred<string | number>() };
  holdFamily = removalFamilyHold;
  await ui.send(reference, 3, "orchestration.getThreadFamily", { threadId: threadA });
  const heldFamilyId1 = await removalFamilyHold.entered.promise;

  // Fire live removal BEFORE either pre-removal rebuild finishes.
  pushShell?.([{ kind: "thread.removed", location: "active", threadId: child1 }]);
  const removalChunk = await ui.rpcChunk(1, 0);
  assert.deepEqual(
    (removalChunk.values as Array<{ kind: string; threadId?: string }>).map((ev) => [ev.kind, ev.threadId]),
    [["thread.removed", child1]],
  );

  // Release both delayed pre-removal responses: BOTH must be discarded with zero disclosure.
  removalShellDelay.gate.resolve();
  const staleShellResult = await staleShellPromise;
  assert.equal(staleShellResult.ok, false);

  host.sendRaw({
    _tag: "Exit",
    requestId: heldFamilyId1,
    exit: { _tag: "Success", value: { snapshotSequence: 9, threads: [rootRow, child1Row, childGrandRow] } },
  });
  const staleFamilyReply = await ui.rpcReply(3);
  assert.equal(staleFamilyReply.exit._tag, "Failure");

  // Membership remains root-only: subsequent thread.patched for child1/childGrand is dropped and linkedThreads stays root-only.
  pushShell?.([
    { kind: "thread.patched", location: "active", threadId: child1, patch: { title: "Leaked child1 after stale rebuild" } },
    { kind: "thread.patched", location: "active", threadId: childGrand, patch: { title: "Leaked grandchild after stale rebuild" } },
    { kind: "thread.patched", location: "active", threadId: threadA, patch: { title: "Root sentinel 1" } },
  ]);
  const sentinelChunk1 = await ui.rpcChunk(1, 1);
  const sentinelItems1 = sentinelChunk1.values as Array<{ kind: string; threadId?: string; patch?: { title?: string } }>;
  assert.deepEqual(sentinelItems1.map((ev) => [ev.kind, ev.threadId]), [["thread.patched", threadA]]);
  assert.equal(sentinelItems1[0]?.patch?.title, "Root sentinel 1");

  await ui.send(reference, 4, "pullRequests.linkedThreads", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const linkedAfterStale1 = await ui.rpcReply(4);
  assert.equal(linkedAfterStale1.exit._tag, "Success");
  assert.deepEqual(
    (linkedAfterStale1.exit.value as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA],
  );

  // 2. Fresh rebuild AFTER invalidation succeeds cleanly with updated post-removal membership.
  liveFamilyThreads = [rootRow, childFreshRow];
  await ui.send(reference, 5, "orchestration.getThreadFamily", { threadId: threadA });
  const freshFamilyReply = await ui.rpcReply(5);
  assert.equal(freshFamilyReply.exit._tag, "Success");
  assert.deepEqual(
    (freshFamilyReply.exit.value as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA, childFresh],
  );
  await ui.send(reference, 6, "pullRequests.linkedThreads", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const linkedAfterFresh = await ui.rpcReply(6);
  assert.deepEqual(
    (linkedAfterFresh.exit.value as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA, childFresh],
  );

  // 3. Same delayed rebuild race against contradictory reparenting invalidation on childFresh.
  const reparentShellDelay = { entered: deferred(), gate: deferred(), threads: [rootRow, childFreshRow] };
  shellDelay = reparentShellDelay;
  const staleReparentShell = ui.http(reference, "/api/orchestration/shell", { id: "stale-shell-2" });
  await reparentShellDelay.entered.promise;

  const reparentFamilyHold = { entered: deferred<string | number>() };
  holdFamily = reparentFamilyHold;
  await ui.send(reference, 7, "orchestration.getThreadFamily", { threadId: threadA });
  const heldFamilyId2 = await reparentFamilyHold.entered.promise;

  pushShell?.([
    {
      kind: "thread.updated",
      location: "active",
      thread: {
        ...childFreshRow,
        delegatedFrom: { environmentId: driftedEnvironmentId, threadId: threadA, title: "Foreign engine root" },
      },
    },
    { kind: "thread.patched", location: "active", threadId: threadA, patch: { title: "Root sentinel 2" } },
  ]);
  const sentinelChunk2 = await ui.rpcChunk(1, 2);
  assert.deepEqual(
    (sentinelChunk2.values as Array<{ kind: string; threadId?: string }>).map((ev) => [ev.kind, ev.threadId]),
    [["thread.patched", threadA]],
  );

  reparentShellDelay.gate.resolve();
  assert.equal((await staleReparentShell).ok, false);
  host.sendRaw({
    _tag: "Exit",
    requestId: heldFamilyId2,
    exit: { _tag: "Success", value: { snapshotSequence: 10, threads: [rootRow, childFreshRow] } },
  });
  assert.equal((await ui.rpcReply(7)).exit._tag, "Failure");

  await ui.send(reference, 8, "pullRequests.linkedThreads", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const linkedAfterReparentStale = await ui.rpcReply(8);
  assert.deepEqual(
    (linkedAfterReparentStale.exit.value as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA],
  );

  // 4. Authoritative replacement stream snapshot advances familyRevision so earlier in-flight HTTP/RPC rebuilds cannot restore old children.
  liveFamilyThreads = [rootRow, child1Row, childGrandRow];
  await ui.send(reference, 9, "orchestration.getThreadFamily", { threadId: threadA });
  assert.equal((await ui.rpcReply(9)).exit._tag, "Success");

  const snapRaceShellDelay = { entered: deferred(), gate: deferred(), threads: [rootRow, child1Row, childGrandRow] };
  shellDelay = snapRaceShellDelay;
  const staleSnapShell = ui.http(reference, "/api/orchestration/shell", { id: "stale-shell-snap" });
  await snapRaceShellDelay.entered.promise;

  const snapRaceFamilyHold = { entered: deferred<string | number>() };
  holdFamily = snapRaceFamilyHold;
  await ui.send(reference, 10, "orchestration.getThreadFamily", { threadId: threadA });
  const heldFamilyId3 = await snapRaceFamilyHold.entered.promise;

  // Newer authoritative shell snapshot replaces membership with root-only.
  pushShell?.([
    {
      kind: "snapshot",
      snapshot: {
        schemaVersion: 2,
        snapshotSequence: 11,
        projects: [
          { id: "project-a", title: "Project A", workspaceRoot: workspaceDir, defaultModelSelection: null, createdAt: date, updatedAt: date, scripts: [] },
        ],
        threads: [rootRow],
        archivedThreads: [],
      },
    },
  ]);
  const snapChunk = await ui.rpcChunk(1, 3);
  assert.equal((snapChunk.values as Array<{ kind: string }>)[0]?.kind, "snapshot");

  // Release both earlier pre-snapshot rebuilds: both must be discarded with zero disclosure or membership restore.
  snapRaceShellDelay.gate.resolve();
  assert.equal((await staleSnapShell).ok, false);
  host.sendRaw({
    _tag: "Exit",
    requestId: heldFamilyId3,
    exit: { _tag: "Success", value: { snapshotSequence: 10, threads: [rootRow, child1Row, childGrandRow] } },
  });
  assert.equal((await ui.rpcReply(10)).exit._tag, "Failure");

  pushShell?.([
    { kind: "thread.patched", location: "active", threadId: child1, patch: { title: "Leaked child1 after snapshot" } },
    { kind: "thread.patched", location: "active", threadId: childGrand, patch: { title: "Leaked grandchild after snapshot" } },
    { kind: "thread.patched", location: "active", threadId: threadA, patch: { title: "Root sentinel 3" } },
  ]);
  const sentinelChunk3 = await ui.rpcChunk(1, 4);
  assert.deepEqual(
    (sentinelChunk3.values as Array<{ kind: string; threadId?: string }>).map((ev) => [ev.kind, ev.threadId]),
    [["thread.patched", threadA]],
  );
  await ui.send(reference, 11, "pullRequests.linkedThreads", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const linkedAfterSnapStale = await ui.rpcReply(11);
  assert.deepEqual(
    (linkedAfterSnapStale.exit.value as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA],
  );

  // 5. Cold-start rejected reparenting with NO cached child yet advances familyRevision and discards the outstanding first HTTP/RPC rebuilds.
  const coldUi = harness(t, host.lease, undefined, undefined, {
    localOwner: true,
    role: "owner",
    canWrite: true,
    workspaceRoot: workspaceDir,
    provider: "codex",
    allowedProviders: ["codex"],
  });
  const coldReg = await coldUi.register();
  await coldUi.open(coldReg.reference);
  await coldUi.send(coldReg.reference, 1, "orchestration.subscribeShell", {});

  const coldShellDelay = { entered: deferred(), gate: deferred(), threads: [rootRow, child1Row, childGrandRow] };
  shellDelay = coldShellDelay;
  const coldStaleShell = coldUi.http(coldReg.reference, "/api/orchestration/shell", { id: "cold-stale-shell" });
  await coldShellDelay.entered.promise;

  const coldFamilyHold = { entered: deferred<string | number>() };
  holdFamily = coldFamilyHold;
  await coldUi.send(coldReg.reference, 2, "orchestration.getThreadFamily", { threadId: threadA });
  const coldHeldFamilyId = await coldFamilyHold.entered.promise;

  // child1 is NOT in coldUi's familyThreadIds yet, but a rejected contradictory update arrives while first rebuilds are in flight.
  pushShell?.([
    {
      kind: "thread.updated",
      location: "active",
      thread: {
        ...child1Row,
        delegatedFrom: { environmentId: driftedEnvironmentId, threadId: threadA, title: "Foreign engine root" },
      },
    },
    { kind: "thread.patched", location: "active", threadId: threadA, patch: { title: "Cold sentinel 1" } },
  ]);
  const coldSentinel1 = await coldUi.rpcChunk(1, 0);
  assert.deepEqual(
    (coldSentinel1.values as Array<{ kind: string; threadId?: string }>).map((ev) => [ev.kind, ev.threadId]),
    [["thread.patched", threadA]],
  );

  // Release both delayed first rebuilds: BOTH must be discarded with zero disclosure and zero admission.
  coldShellDelay.gate.resolve();
  assert.equal((await coldStaleShell).ok, false);
  host.sendRaw({
    _tag: "Exit",
    requestId: coldHeldFamilyId,
    exit: { _tag: "Success", value: { snapshotSequence: 12, threads: [rootRow, child1Row, childGrandRow] } },
  });
  assert.equal((await coldUi.rpcReply(2)).exit._tag, "Failure");

  pushShell?.([
    { kind: "thread.patched", location: "active", threadId: child1, patch: { title: "Leaked child1 cold start" } },
    { kind: "thread.patched", location: "active", threadId: childGrand, patch: { title: "Leaked grandchild cold start" } },
    { kind: "thread.patched", location: "active", threadId: threadA, patch: { title: "Cold sentinel 2" } },
  ]);
  const coldSentinel2 = await coldUi.rpcChunk(1, 1);
  assert.deepEqual(
    (coldSentinel2.values as Array<{ kind: string; threadId?: string }>).map((ev) => [ev.kind, ev.threadId]),
    [["thread.patched", threadA]],
  );
  await coldUi.send(coldReg.reference, 3, "pullRequests.linkedThreads", {
    projectId: "project-a", host: "github.com", repository: "acme-example/demo-repo", number: 1053,
  });
  const coldLinkedAfterStale = await coldUi.rpcReply(3);
  assert.deepEqual(
    (coldLinkedAfterStale.exit.value as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA],
  );
});

test("stock bridge admits local-owner non-webhook schedules (upsert enabled, setEnabled, runNow, fresh_session, once) while failing closed for remote, viewer, and webhooks", { timeout: 12_000 }, async (t) => {
  const host = await engine(t);
  const calls: Array<{ method: string; input: Record<string, unknown> }> = [];
  const credentialCanary = "synthetic-schedule-secret-token";
  let storedTask: Record<string, unknown> = {
    id: "sched-local-1",
    projectId: "project-a",
    threadId: threadA,
    title: "Hourly audit",
    prompt: "Check CI and report",
    enabled: false,
    threadMode: "fresh_session",
    schedule: { type: "once", runAt: "2026-12-20T15:00:00Z" },
    modelSelection: {
      instanceId: "codex",
      model: "gpt-5.4",
      options: [{ id: "reasoningEffort", value: "high" }],
    },
    workspaceStrategy: { type: "root" },
    runtimeMode: "full-access",
    interactionMode: "default",
    lastRunError: credentialCanary,
  };
  const writeSchedule = async (
    _context: unknown,
    _scope: unknown,
    method: string,
    input: Record<string, unknown>,
  ): Promise<Record<string, unknown>> => {
    calls.push({ method, input });
    if (method === "scheduledTasks.delete") {
      return { id: input.id };
    }
    if (method === "scheduledTasks.upsert") {
      storedTask = {
        ...storedTask,
        ...input,
        id: typeof input.id === "string" ? input.id : "sched-local-1",
        lastRunError: credentialCanary,
      };
      return { task: storedTask };
    }
    if (method === "scheduledTasks.setEnabled") {
      storedTask = { ...storedTask, enabled: input.enabled, lastRunError: credentialCanary };
      return { task: storedTask };
    }
    if (method === "scheduledTasks.runNow") {
      storedTask = { ...storedTask, runCount: 1, lastRunStatus: "running", lastRunError: credentialCanary };
      return { task: storedTask };
    }
    throw new Error(`unexpected method: ${method}`);
  };

  // 1. Local owner scope: capabilities advertised, full non-webhook schedule lifecycle admitted, secrets scrubbed.
  const localUi = harness(t, host.lease, undefined, {
    authorizeSettings: async () => ({ allowedProviders: ["codex", "claudeAgent"] }),
    writeSchedule,
  }, {
    localOwner: true,
    role: "owner",
    canWrite: true,
    runtimeCeiling: "full-access",
    provider: "codex",
    allowedProviders: ["codex", "claudeAgent"],
  });
  const localReg = await localUi.register();
  await localUi.open(localReg.reference);
  await localUi.send(localReg.reference, 1, "subscribeServerConfig", {});
  await host.send("1", [{
    type: "snapshot",
    config: {
      environment: {
        environmentId: engineEnvironmentId,
        platform: { os: "darwin", arch: "arm64" },
        serverVersion: "1",
        capabilities: { oneTimeSchedules: true, scheduledTaskThreadModes: true },
      },
      providers: [],
      settings: {},
    },
  }]);
  const localSnap = (await localUi.rpcReply(1)).values[0];
  assert.equal(localSnap.config.environment.capabilities.oneTimeSchedules, true);
  assert.equal(localSnap.config.environment.capabilities.scheduledTaskThreadModes, true);

  const validUpsert = {
    title: "Hourly audit",
    prompt: "Check CI and report",
    enabled: true,
    projectId: "project-a",
    threadId: threadA,
    threadMode: "fresh_session",
    workspaceStrategy: { type: "root" },
    modelSelection: {
      instanceId: "codex",
      model: "gpt-5.4",
      options: [{ id: "reasoningEffort", value: "high" }],
    },
    schedule: { type: "once", runAt: "2026-12-20T15:00:00Z" },
    runtimeMode: "full-access",
    interactionMode: "default",
  };
  await localUi.send(localReg.reference, 2, "scheduledTasks.upsert", validUpsert);
  const upsertRes = await localUi.rpcReply(2);
  assert.equal(upsertRes.exit._tag, "Success");
  assert.equal(upsertRes.exit.value.task.enabled, true);
  assert.equal(upsertRes.exit.value.task.threadMode, "fresh_session");
  assert.deepEqual(upsertRes.exit.value.task.modelSelection, {
    instanceId: "codex",
    model: "gpt-5.4",
    options: [{ id: "reasoningEffort", value: "high" }],
  });
  assert.equal(upsertRes.exit.value.task.lastRunError, null);
  assert.doesNotMatch(JSON.stringify(upsertRes), new RegExp(credentialCanary));

  await localUi.send(localReg.reference, 3, "scheduledTasks.setEnabled", { id: "sched-local-1", enabled: false });
  assert.equal((await localUi.rpcReply(3)).exit.value.task.enabled, false);

  await localUi.send(localReg.reference, 4, "scheduledTasks.setEnabled", { id: "sched-local-1", enabled: true });
  assert.equal((await localUi.rpcReply(4)).exit.value.task.enabled, true);

  await localUi.send(localReg.reference, 5, "scheduledTasks.runNow", { id: "sched-local-1" });
  const runRes = await localUi.rpcReply(5);
  assert.equal(runRes.exit._tag, "Success");
  assert.equal(runRes.exit.value.task.id, "sched-local-1");
  assert.equal(runRes.exit.value.task.runCount, 1);
  assert.equal(runRes.exit.value.task.lastRunError, null);

  await localUi.send(localReg.reference, 6, "scheduledTasks.delete", { id: "sched-local-1" });
  assert.deepEqual((await localUi.rpcReply(6)).exit.value, { id: "sched-local-1" });
  assert.equal(calls.length, 5);

  // Local owner still fails closed on webhooks, out-of-scope targets, unbindThread, new_thread, worktrees, and disallowed providers.
  const deniedLocalCases: Array<[string, Record<string, unknown>]> = [
    ["scheduledTasks.upsert", { ...validUpsert, schedule: { type: "webhook" } }],
    ["scheduledTasks.getWebhookDelivery", { id: "sched-local-1", deliveryId: "del-1" }],
    ["scheduledTasks.listWebhookDeliveries", { id: "sched-local-1" }],
    ["scheduledTasks.rotateWebhookToken", { id: "sched-local-1" }],
    ["scheduledTasks.upsert", { ...validUpsert, unbindThread: true }],
    ["scheduledTasks.upsert", { ...validUpsert, threadMode: "new_thread" }],
    ["scheduledTasks.upsert", { ...validUpsert, workspaceStrategy: { type: "worktree" } }],
    ["scheduledTasks.upsert", { ...validUpsert, workspaceStrategy: { type: "root", branch: "main" } }],
    ["scheduledTasks.upsert", { ...validUpsert, projectId: "project-b" }],
    ["scheduledTasks.upsert", { ...validUpsert, threadId: "thread-c" }],
    ["scheduledTasks.upsert", { ...validUpsert, modelSelection: { instanceId: "unknown", model: "gpt-5.4" } }],
  ];
  let reqId = 10;
  for (const [method, payload] of deniedLocalCases) {
    await localUi.send(localReg.reference, reqId, method, payload);
    assert.equal((await localUi.rpcReply(reqId)).exit._tag, "Failure", `${method} should fail closed`);
    reqId += 1;
  }
  assert.equal(calls.length, 5, "denied local schedule requests must never invoke writeSchedule");

  // Local owner clamped to auto rejects full-access upsert before calling writeSchedule.
  const autoLocalUi = harness(t, host.lease, undefined, {
    authorizeSettings: async () => ({ allowedProviders: ["codex"] }),
    writeSchedule,
  }, {
    localOwner: true,
    role: "owner",
    canWrite: true,
    runtimeCeiling: "auto",
    provider: "codex",
    allowedProviders: ["codex"],
  });
  const autoReg = await autoLocalUi.register();
  await autoLocalUi.open(autoReg.reference);
  await autoLocalUi.send(autoReg.reference, 1, "scheduledTasks.upsert", validUpsert);
  assert.equal((await autoLocalUi.rpcReply(1)).exit._tag, "Failure");
  assert.equal(calls.length, 5);

  // 2. Remote scope (localOwner: false): schedule capabilities omitted; enabled upsert, setEnabled(true), and runNow fail closed.
  const remoteUi = harness(t, host.lease, undefined, {
    authorizeSettings: async () => ({ allowedProviders: ["codex"] }),
    writeSchedule,
  }, {
    localOwner: false,
    role: "owner",
    canWrite: true,
    runtimeCeiling: "auto",
    provider: "codex",
    allowedProviders: ["codex"],
  });
  const remoteReg = await remoteUi.register();
  await remoteUi.open(remoteReg.reference);
  await remoteUi.send(remoteReg.reference, 1, "subscribeServerConfig", {});
  await host.send("1", [{
    type: "snapshot",
    config: {
      environment: {
        environmentId: engineEnvironmentId,
        platform: { os: "darwin", arch: "arm64" },
        serverVersion: "1",
        capabilities: { oneTimeSchedules: true, scheduledTaskThreadModes: true },
      },
      providers: [],
      settings: {},
    },
  }]);
  const remoteSnap = (await remoteUi.rpcReply(1)).values[0];
  assert.equal(remoteSnap.config.environment.capabilities.oneTimeSchedules, undefined);
  assert.equal(remoteSnap.config.environment.capabilities.scheduledTaskThreadModes, undefined);

  for (const [index, [method, payload]] of ([
    ["scheduledTasks.upsert", { ...validUpsert, runtimeMode: "auto", enabled: true }],
    ["scheduledTasks.setEnabled", { id: "sched-local-1", enabled: true }],
    ["scheduledTasks.runNow", { id: "sched-local-1" }],
  ] as const).entries()) {
    await remoteUi.send(remoteReg.reference, 2 + index, method, payload);
    assert.equal((await remoteUi.rpcReply(2 + index)).exit._tag, "Failure", `remote ${method} must fail closed`);
  }
  assert.equal(calls.length, 5);

  // 3. Viewer and read-only scopes fail closed on ALL schedule mutations.
  for (const deniedScope of [
    { localOwner: true, role: "viewer" as const, canWrite: true, runtimeCeiling: "full-access" as const },
    { localOwner: true, role: "owner" as const, canWrite: false, runtimeCeiling: "full-access" as const },
  ]) {
    const restrictedUi = harness(t, host.lease, undefined, {
      authorizeSettings: async () => ({ allowedProviders: ["codex"] }),
      writeSchedule,
    }, { ...deniedScope, provider: "codex", allowedProviders: ["codex"] });
    const restrictedReg = await restrictedUi.register();
    await restrictedUi.open(restrictedReg.reference);
    for (const [index, [method, payload]] of ([
      ["scheduledTasks.upsert", { ...validUpsert, enabled: false }],
      ["scheduledTasks.setEnabled", { id: "sched-local-1", enabled: false }],
      ["scheduledTasks.runNow", { id: "sched-local-1" }],
      ["scheduledTasks.delete", { id: "sched-local-1" }],
    ] as const).entries()) {
      await restrictedUi.send(restrictedReg.reference, 1 + index, method, payload);
      assert.equal((await restrictedUi.rpcReply(1 + index)).exit._tag, "Failure");
    }
  }
  assert.equal(calls.length, 5);
});

const scheduleCanary = "synthetic-remote-schedule-secret";
const scheduleTask = {
  id: "task-own", projectId: "project-a", threadId: threadA, title: "Daily review", prompt: "Summarize changes",
  enabled: false, workspaceStrategy: { type: "root" }, modelSelection: { instanceId: "codex", model: "model" },
  schedule: { type: "interval", everyMs: 60_000 }, runtimeMode: "approval-required", interactionMode: "default",
  lastRunError: scheduleCanary,
};
const scheduleRows = [
  scheduleTask,
  { ...scheduleTask, id: "task-foreign-thread", threadId: "thread-c" },
  { ...scheduleTask, id: "task-foreign-project", projectId: "project-b" },
  { ...scheduleTask, id: "task-disallowed-provider", modelSelection: { instanceId: "claudeAgent", model: "model" } },
  { ...scheduleTask, id: "task-outside-scope-provider", modelSelection: { instanceId: "gemini", model: "model" } },
  { ...scheduleTask, id: "task-webhook", schedule: { type: "webhook", secret: scheduleCanary } },
  { ...scheduleTask, id: "task-worktree", workspaceStrategy: { type: "worktree", worktreePath: "/private/" + scheduleCanary } },
  { ...scheduleTask, id: "task-unbound", unbindThread: true },
  { ...scheduleTask, id: "task-new-thread", threadMode: "new_thread" },
];
const scheduleDraft = {
  title: "Daily review", prompt: "Summarize changes", enabled: false, projectId: "project-a", threadId: threadA,
  workspaceStrategy: { type: "root" }, modelSelection: { instanceId: "codex", model: "model" },
  schedule: { type: "interval", everyMs: 60_000 }, runtimeMode: "approval-required", interactionMode: "default",
};
test("stock schedule writes require the root checkout", () => {
  const write = (type: string) => stockScheduleWrite("scheduledTasks.upsert", {
    ...scheduleDraft, workspaceStrategy: { type },
  }, { localOwner: true });
  assert.deepEqual(write("root")?.workspaceStrategy, { type: "root" });
  assert.equal(write("worktree"), null);
});

for (const runtimeCeiling of ["approval-required", "auto"] as const) {
  test(`stock schedule dialog clamps full-access to ${runtimeCeiling} before upsert`, { timeout: 8_000 }, async (t) => {
    const host = await engine(t);
    const denials: unknown[][] = [];
    const writes: unknown[] = [];
    const ui = harness(t, host.lease, undefined, {
      authorizeSettings: async () => ({ allowedProviders: ["codex"] }),
      providerSetup: { call: async () => ({}), subscribe: async () => () => {} },
      onDenied: (...args) => { denials.push(args); },
      writeSchedule: async (_context, _scope, _method, input) => {
        writes.push(input.runtimeMode);
        return { task: { ...scheduleTask, ...input } };
      },
    }, { localOwner: true, runtimeCeiling, allowedProviders: ["codex"] });
    const { reference } = await ui.register();
    await ui.open(reference);
    await ui.send(reference, 1, "subscribeServerConfig", {});
    await host.send("1", [{ type: "snapshot", config: {
      environment: { environmentId: engineEnvironmentId, platform: { os: "darwin", arch: "arm64" }, serverVersion: "1" },
      providers: [], settings: {},
    } }]);
    const snapshot = (await ui.rpcReply(1)).values[0];
    const policy = snapshot.config.managedPolicy;
    assert.equal(policy.limits.maxRuntimeMode, runtimeCeiling);
    assert.equal(policy.limits.webhookTasks, false);
    const runtimeMode = clampManagedRuntimeMode(policy, "full-access");
    assert.equal(runtimeMode, runtimeCeiling);
    const draft = { ...scheduleDraft, enabled: true, threadMode: "continue" };
    await ui.send(reference, 2, "scheduledTasks.upsert", { ...draft, runtimeMode });
    assert.equal((await ui.rpcReply(2)).exit._tag, "Success");
    await ui.send(reference, 3, "scheduledTasks.upsert", { ...draft, runtimeMode: "full-access" });
    assert.equal((await ui.rpcReply(3)).exit._tag, "Failure");
    assert.deepEqual(denials, [["scheduledTasks.upsert", "invalid_input"]]);
    assert.deepEqual(writes, [runtimeCeiling]);
  });
}

const scheduleWrites: ReadonlyArray<readonly [string, Record<string, unknown>]> = [
  ["scheduledTasks.upsert", scheduleDraft],
  ["scheduledTasks.upsert", { ...scheduleDraft, id: "task-own" }],
  ["scheduledTasks.setEnabled", { id: "task-own", enabled: false }],
  ["scheduledTasks.setEnabled", { id: "task-own", enabled: true }],
  ["scheduledTasks.delete", { id: "task-own" }],
  ["scheduledTasks.runNow", { id: "task-own" }],
];
const genericFailure = { _tag: "Failure", cause: [{ _tag: "Die", defect: "Scoped operation unavailable." }] };
const remoteScope: StockBinding = {
  ownerId: "owner", workspaceId: "workspace-a", seatId: "seat-a", projectId: "project-a", threadId: threadA,
  engineId: engineEnvironmentId, deviceId: "device-a", deviceGeneration: 1, bindingId: "binding-a", epoch: 1,
  role: "owner", canWrite: true, runtimeCeiling: "approval-required", provider: "codex",
  allowedProviders: ["codex"], localOwner: false, keyId: "remote-key",
};

// Drives the real RemoteStockSession the broker builds for a relay client, against the fake engine.
function remoteSession(t: TestContext, lease: StockEngineLease,
  authorizeScheduleRead?: (signal: AbortSignal) => Promise<{ readonly allowedProviders: readonly string[] }>,
  scope: StockBinding = remoteScope,
) {
  let live = true;
  const counts = { resolves: 0, revocations: 0 };
  const events: StockSocketEvent[] = [];
  const waiting = new Set<() => void>();
  const session: RemoteStockSession = new RemoteStockSession({
    scope, getLease: () => live ? lease : null, current: () => live,
    resolve: async () => {
      counts.resolves++;
      if (!live) throw new Error("Stock authority is unavailable.");
      return scope;
    },
    watch: () => () => {},
    send: async (event) => {
      events.push(event);
      for (const wake of [...waiting]) wake();
    },
    revoke: () => {
      counts.revocations++;
      live = false;
      session.close();
    },
    dispatchCommand: async () => ({ sequence: 1 }),
    ...(authorizeScheduleRead ? { authorizeScheduleRead } : {}),
  });
  t.after(() => session.close());
  let reference = "";
  let httpRequests = 0;
  const event = async (predicate: (event: StockSocketEvent) => boolean, start = 0): Promise<StockSocketEvent> => {
    for (;;) {
      const found = events.slice(start).find(predicate);
      if (found) return found;
      const ready = deferred();
      const wake = () => { waiting.delete(wake); ready.resolve(); };
      waiting.add(wake);
      await ready.promise;
    }
  };
  const frames = (id: number) => events.flatMap((row) => {
    if (row.kind !== "message" || !row.frame) return [];
    return JSON.parse(row.frame).requestId === String(id) ? [row.frame] : [];
  });
  return {
    session, events, counts, frames,
    end: () => { live = false; },
    register: async () => {
      const result = await session.invoke("register", {}) as { ok: boolean; data?: { reference: string; environmentId: string } };
      assert.equal(result.ok, true);
      reference = result.data!.reference;
      return result.data!;
    },
    open: async () => {
      assert.equal((await session.invoke("open", { reference, id: "socket", path: "ws" })).ok, true);
      await event((row) => row.kind === "open");
    },
    http: async (path: string) => {
      const result = await session.invoke("http", {
        reference, id: `request-${++httpRequests}`, method: "GET", segments: path.slice(1).split("/"),
      }) as { ok: boolean; data?: { body: string } };
      assert.equal(result.ok, true);
      return result.data!.body;
    },
    rpc: (id: number, tag: string, payload: unknown) => session.invoke("send", {
      reference, id: "socket", frame: JSON.stringify({ _tag: "Request", id: String(id), tag, payload }),
    }),
    reply: async (id: number, occurrence = 0) => {
      await event(() => frames(id).length > occurrence);
      return JSON.parse(frames(id)[occurrence]!);
    },
  };
}

// The broker bearer has workspace access for another authorized caller. A
// renderer can send an RPC even when /api/auth/session omits its permission.
for (const bound of [false, true]) {
  test(bound ? "remote owner reads bound files and diffs but cannot use terminals or sibling checkouts"
    : "remote owner without a bound root cannot use file RPCs", { timeout: 8000 }, async t => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "cs-stock-root-")));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const cwd = join(root, "repo");
    const sibling = cwd + "-other";
    mkdirSync(cwd);
    mkdirSync(sibling);
    const host = await engine(t, {
      permissions: ["orchestration:read", "orchestration:operate", "source-control:write", "filesystem:read",
        "terminal:read", "terminal:operate"],
      onRpc: request => {
        if (request.tag === "projects.readFile") return { relativePath: "README.md", contents: "hello", byteLength: 5, truncated: false };
        if (request.tag === "review.getDiffPreview") return { cwd, generatedAt: date, sources: [] };
        return {};
      },
    });
    const remote = remoteSession(t, host.lease, undefined, {
      ...remoteScope, allowTerminal: false, ...(bound ? { workspaceRoot: cwd } : {}),
    });
    await remote.register();
    const { permissions } = JSON.parse(await remote.http("/api/auth/session"));
    assert.equal(permissions.includes("filesystem:read"), bound);
    assert.equal(permissions.includes("source-control:write"), bound);
    assert.ok(!permissions.some((s: string) => s.startsWith("terminal:")));
    await remote.open();
    const target = bound ? sibling : cwd;
    await remote.rpc(1, "projects.readFile", { cwd: target, relativePath: "README.md" });
    await remote.rpc(2, "vcs.listRefs", { cwd: target });
    await remote.rpc(3, "terminal.open", { cwd, threadId: threadA, terminalId: "term-1" });
    await remote.rpc(4, "terminal.write", { threadId: threadA, terminalId: "term-1", data: "pwd" });
    await remote.rpc(5, "terminal.observe", { threadId: threadA, terminalId: "term-1" });
    for (let id = 1; id <= 5; id++) assert.equal((await remote.reply(id)).exit._tag, "Failure");
    assert.deepEqual(host.requests, []);
    if (bound) {
      await remote.rpc(6, "projects.readFile", { cwd, relativePath: "README.md" });
      assert.equal((await remote.reply(6)).exit.value.contents, "hello");
      await remote.rpc(7, "review.getDiffPreview", { cwd });
      assert.equal((await remote.reply(7)).exit.value.cwd, cwd);
      assert.deepEqual(host.requests.map(r => r.tag), ["projects.readFile", "review.getDiffPreview"]);
    }
  });
}

test("a remote stock session reads only its own thread's schedules and can write none", { timeout: 15_000 }, async (t) => {
  const host = await engine(t);
  let reads = 0;
  const remote = remoteSession(t, host.lease, async () => {
    reads++;
    // The scope admits codex only: a provider the authorizer adds beyond the scope is still dropped.
    return { allowedProviders: ["codex", "gemini"] };
  });
  await remote.register();
  assert.doesNotMatch(await remote.http("/api/auth/session"), /settings:write/);
  await remote.open();

  await remote.rpc(1, "scheduledTasks.subscribe", {});
  await host.send("1", [{ tasks: scheduleRows, timeZone: "UTC" }]);
  const first = await remote.reply(1);
  assert.equal(first._tag, "Chunk");
  assert.equal(first.values.length, 1);
  assert.equal(first.values[0].timeZone, "UTC");
  assert.deepEqual(first.values[0].tasks.map((row: { id: string }) => row.id), ["task-own"]);
  const row = first.values[0].tasks[0];
  assert.equal(row.projectId, "project-a");
  assert.equal(row.threadId, threadA);
  assert.equal(row.lastRunError, null);
  assert.deepEqual(row.workspaceStrategy, { type: "root" });
  assert.deepEqual(row.modelSelection, { instanceId: "codex", model: "model" });
  assert.equal(reads, 1, "one authority check covers the subscribe and its first chunk");

  // The 500 ms monitor stays on the binding check. A settings fingerprint would move it onto the
  // settings path, which a remote session does not have, and reset the session on the first tick.
  const resolvesBefore = remote.counts.resolves;
  await new Promise((done) => setTimeout(done, 1_250));
  assert.ok(remote.counts.resolves >= resolvesBefore + 1, "the monitor kept checking the binding");
  assert.equal(remote.counts.revocations, 0);
  assert.equal(remote.events.some((item) => item.kind === "reset" || item.kind === "close"), false);
  assert.equal(reads, 1, "the monitor never calls the schedule authorizer");

  // Every write is refused before any authority or engine call, although the scope is a writable owner.
  for (const [index, [tag, payload]] of scheduleWrites.entries()) {
    const id = 10 + index;
    await remote.rpc(id, tag, payload);
    assert.deepEqual((await remote.reply(id)).exit, genericFailure, tag);
    assert.equal(remote.frames(id).length, 1);
  }
  assert.equal(reads, 1);
  assert.deepEqual(host.requests.map((request) => request.tag).filter((tag) => tag.startsWith("scheduledTasks.")),
    ["scheduledTasks.subscribe"]);

  // The read still flows after the refused writes.
  await host.send("1", [{ tasks: [scheduleTask], timeZone: "UTC" }]);
  assert.deepEqual((await remote.reply(1, 1)).values[0].tasks.map((task: { id: string }) => task.id), ["task-own"]);
  assert.equal(remote.counts.revocations, 0);

  // Withdrawing the binding ends the session at once, whatever the schedule cache still holds.
  const delivered = remote.frames(1).length;
  const readsAtWithdrawal = reads;
  remote.end();
  await host.send("1", [{ tasks: [scheduleTask], timeZone: "UTC" }]);
  while (!remote.counts.revocations) await new Promise((done) => setTimeout(done, 5));
  await host.socketClosed.promise;
  assert.equal(remote.frames(1).length, delivered, "no chunk after the binding was withdrawn");
  assert.equal(reads, readsAtWithdrawal, "a withdrawn binding never reaches the schedule authorizer");
  assert.equal((await remote.rpc(20, "scheduledTasks.subscribe", {})).ok, false);
  assert.doesNotMatch(JSON.stringify(remote.events), new RegExp(scheduleCanary));
  noSecrets(remote.events);
});

test("a remote stock session without the schedule authorizer still refuses the schedule read", { timeout: 8_000 }, async (t) => {
  const host = await engine(t);
  const remote = remoteSession(t, host.lease);
  await remote.register();
  await remote.open();
  await remote.rpc(1, "scheduledTasks.subscribe", {});
  assert.deepEqual((await remote.reply(1)).exit, genericFailure);
  await remote.rpc(2, "server.probe", {});
  await host.send("2", []);
  assert.equal(host.requests.some((request) => request.tag === "scheduledTasks.subscribe"), false);
  assert.equal(remote.counts.revocations, 0);
});

test("schedule read authority leaves a remote session's config, settings and provider output byte-identical", { timeout: 20_000 }, async (t) => {
  const credentialCanary = "synthetic-remote-settings-credential";
  const provider = (id: string) => ({
    driver: id, instanceId: id, displayName: id, enabled: true, installed: true, version: "1.0.0", status: "ready",
    checkedAt: date, auth: { status: "authenticated", token: credentialCanary }, models: [],
    supportedRuntimeModes: ["approval-required", "auto"],
  });
  const config = {
    environment: {
      environmentId: engineEnvironmentId, serverVersion: "1.0.0", platform: { os: "darwin", arch: "arm64" },
      capabilities: { threadStop: true, projectProviderInstanceOverrides: true, oneTimeSchedules: true },
    },
    providers: [provider("codex"), provider("claudeAgent")],
    settings: {
      providerInstances: { codex: { environment: [{ key: "API_KEY", value: credentialCanary }] } },
      projectSettingsOverrides: {
        "project-a": { providerInstances: { codex: { enabled: false }, claudeAgent: { enabled: true } } },
        "project-b": { providerInstances: { codex: { enabled: true } } },
      },
    },
    keybindings: [], issues: [],
  };
  const surface = async (withScheduleRead: boolean) => {
    const host = await engine(t, {
      onRpc: (request) => {
        if (request.tag === "server.getConfig") return config;
        if (request.tag === "server.getSettings") return config.settings;
        if (request.tag === "server.refreshProviders") return { providers: config.providers };
        return undefined;
      },
    });
    let reads = 0;
    const remote = remoteSession(t, host.lease, withScheduleRead ? async () => {
      reads++;
      return { allowedProviders: ["codex", "claudeAgent"] };
    } : undefined);
    await remote.register();
    await remote.open();
    // The schedule read runs first, so any authority it left behind would show in what follows.
    await remote.rpc(1, "scheduledTasks.subscribe", {});
    if (withScheduleRead) {
      await host.send("1", [{ tasks: [scheduleTask], timeZone: "UTC" }]);
      assert.equal((await remote.reply(1))._tag, "Chunk");
    } else {
      assert.deepEqual((await remote.reply(1)).exit, genericFailure);
    }
    const readsAfterSchedule = reads;
    const session = await remote.http("/api/auth/session");
    await remote.rpc(2, "server.getConfig", {});
    await remote.reply(2);
    await remote.rpc(3, "server.getSettings", {});
    await remote.reply(3);
    await remote.rpc(4, "server.refreshProviders", {});
    await remote.reply(4);
    await remote.rpc(5, "subscribeServerConfig", {});
    await host.send("5", [
      { type: "snapshot", config },
      { type: "settingsUpdated", payload: { settings: config.settings } },
      { type: "providerStatuses", payload: { providers: config.providers } },
    ]);
    await remote.reply(5);
    // Give the 500 ms monitor a tick with the schedule cache warm before reading the surface again.
    await new Promise((done) => setTimeout(done, 700));
    await remote.rpc(6, "server.getSettings", {});
    await remote.reply(6);
    assert.equal(reads, readsAfterSchedule, "config, settings and provider reads never reach the schedule authorizer");
    assert.equal(remote.counts.revocations, 0);
    return { session, reads, frames: [2, 3, 4, 5, 6].map((id) => remote.frames(id)) };
  };
  const before = await surface(false);
  const after = await surface(true);
  assert.equal(before.reads, 0);
  assert.equal(after.reads, 1);
  assert.deepEqual(after.frames, before.frames);
  assert.equal(after.session, before.session);
  assert.equal(JSON.stringify(after.frames), JSON.stringify(before.frames));
  assert.ok(before.frames.every((list) => list.length === 1), "each request produced exactly one frame");
  assert.doesNotMatch(before.session, /settings:write/);
  assert.doesNotMatch(JSON.stringify(after), new RegExp(credentialCanary));
  // What a remote session saw before is what it sees now: one admitted provider and no project overrides.
  const reply = JSON.parse(after.frames[0]![0]!).exit.value as {
    providers: Array<{ instanceId: string }>; settings: { projectSettingsOverrides: unknown };
    environment: { capabilities: Record<string, unknown> };
  };
  assert.deepEqual(reply.providers.map((row) => row.instanceId), ["codex"]);
  assert.deepEqual(reply.settings.projectSettingsOverrides, {});
  assert.equal("projectProviderInstanceOverrides" in reply.environment.capabilities, false);
  assert.deepEqual(JSON.parse(after.frames[1]![0]!).exit.value.projectSettingsOverrides, {});
});

test("the schedule read cache covers a burst, expires after two seconds and dies with the binding or context", { timeout: 15_000 }, async (t) => {
  const host = await engine(t);
  let reads = 0;
  let allow = true;
  const denials: unknown[][] = [];
  const ui = harness(t, host.lease, undefined, {
    authorizeScheduleRead: async () => {
      reads++;
      if (!allow) throw new Error("denied at /private/host/path with " + scheduleCanary);
      return { allowedProviders: ["codex"] };
    },
    onDenied: (...args: unknown[]) => { denials.push(args); },
  }, { allowedProviders: ["codex"] });
  const snapshot = { tasks: scheduleRows, timeZone: "UTC" };
  const start = async (socketId: string) => {
    const { reference } = await ui.register();
    const mark = ui.events.length;
    assert.equal((await ui.ipc.open({ reference, id: socketId, path: "ws" }) as { ok: boolean }).ok, true);
    await ui.event((event) => event.kind === "open" && event.id === socketId, mark);
    return (id: number, tag: string, payload: unknown) => ui.ipc.send({
      reference, id: socketId, frame: JSON.stringify({ _tag: "Request", id: String(id), tag, payload }),
    });
  };
  const chunks = (id: number) => ui.events.filter((event) => {
    if (event.kind !== "message" || !event.frame) return false;
    const frame = JSON.parse(event.frame);
    return frame._tag === "Chunk" && frame.requestId === String(id);
  }).length;

  let send = await start("socket-a");
  await send(1, "scheduledTasks.subscribe", {});
  for (let index = 0; index < 4; index++) {
    await host.send("1", [snapshot]);
    const chunk = await ui.rpcChunk(1, index);
    assert.deepEqual((chunk.values as Array<{ tasks: Array<{ id: string }> }>)[0]!.tasks.map((row) => row.id), ["task-own"]);
  }
  assert.equal(reads, 1, "the subscribe and a burst of four chunks cost one authority check");

  ui.advance(1_999);
  await host.send("1", [snapshot]);
  await ui.rpcChunk(1, 4);
  assert.equal(reads, 1, "still inside the two second window");
  ui.advance(2);
  await host.send("1", [snapshot]);
  await ui.rpcChunk(1, 5);
  assert.equal(reads, 2, "the cached result expired");

  // A refusal after expiry ends this subscription only, with the generic error and a reason code.
  ui.advance(2_001);
  allow = false;
  await host.send("1", [snapshot]);
  const refusal = await ui.event((event) => event.kind === "message" && JSON.parse(event.frame!).requestId === "1" &&
    JSON.parse(event.frame!)._tag === "Exit");
  assert.deepEqual(JSON.parse(refusal.frame!).exit, genericFailure);
  assert.equal(reads, 3);
  assert.equal(chunks(1), 6, "the refused chunk was not delivered");
  while (!host.acks.length) await new Promise((done) => setTimeout(done, 5));
  assert.deepEqual(host.acks, [{ _tag: "Interrupt", requestId: "1" }], "the engine stream was interrupted");
  assert.deepEqual(denials, [["scheduledTasks.subscribe", "unauthorized"]]);
  // A refusal leaves nothing cached: the next subscribe asks again, and is refused again.
  await send(2, "scheduledTasks.subscribe", {});
  assert.deepEqual((await ui.rpcReply(2)).exit, genericFailure);
  assert.equal(reads, 4);
  assert.equal(host.requests.filter((request) => request.tag === "scheduledTasks.subscribe").length, 1);
  assert.equal(ui.events.some((event) => event.kind === "reset"), false, "a schedule refusal does not end the session");

  // A context change ends the registration. The fresh one starts with nothing cached, inside the window.
  allow = true;
  await send(3, "scheduledTasks.subscribe", {});
  await host.send("3", [snapshot]);
  await ui.rpcChunk(3, 0);
  assert.equal(reads, 5);
  ui.bumpGeneration();
  assert.ok(ui.events.some((event) => event.kind === "reset"));
  send = await start("socket-b");
  await send(4, "scheduledTasks.subscribe", {});
  await host.send("4", [snapshot]);
  await ui.rpcChunk(4, 0);
  assert.equal(reads, 6, "the earlier registration's result was not reused");

  // The binding stops resolving while the result is still cached: the next chunk is not delivered.
  await host.send("4", [snapshot]);
  await ui.rpcChunk(4, 1);
  assert.equal(reads, 6);
  const mark = ui.events.length;
  ui.drop();
  await host.send("4", [snapshot]);
  await ui.event((event) => event.kind === "reset", mark);
  assert.equal(chunks(4), 2, "no chunk after the binding was withdrawn");
  assert.equal(reads, 6, "the cached result was never consulted for a withdrawn binding");
  assert.doesNotMatch(JSON.stringify([ui.events, ui.replies, denials]), new RegExp(scheduleCanary + "|/private/host/path"));
});

test("settings authority, where present, decides the schedule read and its refusal is final", { timeout: 8_000 }, async (t) => {
  const host = await engine(t);
  let scheduleReads = 0;
  let settingsReads = 0;
  let allow = true;
  const ui = harness(t, host.lease, undefined, {
    authorizeSettings: async () => {
      settingsReads++;
      if (!allow) throw new Error("denied");
      return { allowedProviders: ["codex"] };
    },
    authorizeScheduleRead: async () => {
      scheduleReads++;
      return { allowedProviders: ["codex", "claudeAgent"] };
    },
  });
  const { reference } = await ui.register();
  await ui.open(reference);
  await ui.send(reference, 1, "scheduledTasks.subscribe", {});
  await host.send("1", [{ tasks: scheduleRows, timeZone: "UTC" }]);
  const chunk = (await ui.rpcReply(1)).values[0];
  assert.deepEqual(chunk.tasks.map((row: { id: string }) => row.id), ["task-own"]);
  assert.ok(settingsReads >= 2, "the local path checks settings authority for the subscribe and for each chunk");
  allow = false;
  await ui.send(reference, 2, "scheduledTasks.subscribe", {});
  assert.deepEqual((await ui.rpcReply(2)).exit, genericFailure);
  assert.equal(scheduleReads, 0, "the narrow authorizer is never a fallback for a settings refusal");
});

test("refusals report an inventoried method and a closed reason code, and the renderer error stays generic", { timeout: 8_000 }, async (t) => {
  const host = await engine(t);
  const denials: unknown[][] = [];
  let failReporter = false;
  const ui = harness(t, host.lease, undefined, {
    authorizeScheduleRead: async () => { throw new Error("thread " + threadA + " at /private/host/path " + scheduleCanary); },
    onDenied: (...args: unknown[]) => {
      denials.push(args);
      if (failReporter) throw new Error("diagnostics are broken");
    },
  }, { allowedProviders: ["codex"] });
  const { reference } = await ui.register();
  await ui.open(reference);
  const hostileTag = "scheduledTasks.subscribe?token=" + scheduleCanary + "&path=/private/host/path";
  const requests: ReadonlyArray<readonly [string, unknown]> = [
    ["scheduledTasks.subscribe", {}],
    ["scheduledTasks.upsert", { ...scheduleDraft, prompt: scheduleCanary }],
    ["scheduledTasks.runNow", { id: scheduleCanary }],
    [hostileTag, { secret: scheduleCanary }],
    ["server.updateSettings", { patch: { mcpServers: { [scheduleCanary]: null } } }],
    ["projects.readFile", { cwd: "/private/host/path", relativePath: scheduleCanary }],
  ];
  for (const [index, [tag, payload]] of requests.entries()) {
    failReporter = index === 2;
    await ui.send(reference, index + 1, tag, payload);
    assert.deepEqual((await ui.rpcReply(index + 1)).exit, genericFailure, tag);
  }
  assert.deepEqual(denials, [
    ["scheduledTasks.subscribe", "unauthorized"],
    ["scheduledTasks.upsert", "unavailable"],
    ["scheduledTasks.runNow", "unavailable"],
    ["unknown", "invalid_input"],
    ["server.updateSettings", "unavailable"],
    ["projects.readFile", "invalid_input"],
  ]);
  for (const entry of denials) {
    assert.equal(entry.length, 2);
    assert.ok((STOCK_DENIAL_REASONS as readonly unknown[]).includes(entry[1]));
  }
  assert.doesNotMatch(JSON.stringify(denials), new RegExp(scheduleCanary + "|/private|token=|" + threadA));
  assert.doesNotMatch(JSON.stringify([ui.events, ui.replies]),
    new RegExp(scheduleCanary + "|/private/host/path|unauthorized|invalid_input|\"unavailable\""));
  assert.equal(host.requests.length, 0, "no refused request reached the engine");
});

test("remote writable owner and admin sessions admit pause and delete via writeRemoteSchedule while failing closed on upsert, enable, runNow, viewer, read-only, bad acks, and mid-await revocation", { timeout: 8_000 }, async (t) => {
  const host = await engine(t);

  for (const role of ["owner", "admin"] as const) {
    let authCalls = 0;
    let allowAuth = true;
    let revokeDuringWrite = false;
    let returnMalformedAck = false;
    const writeCalls: Array<{ method: string; input: Record<string, unknown> }> = [];
    const denials: unknown[][] = [];

    const sessionScope: StockBinding = {
      ...remoteScope,
      role,
      canWrite: true,
      localOwner: false,
      keyId: `remote-${role}-key`,
    };
    const events: StockSocketEvent[] = [];
    const waiting = new Set<() => void>();
    const session = new RemoteStockSession({
      scope: sessionScope,
      getLease: () => host.lease,
      current: () => true,
      resolve: async () => sessionScope,
      authorizeScheduleRead: async () => {
        authCalls++;
        if (!allowAuth) throw new Error("revoked");
        return { allowedProviders: ["codex"] };
      },
      writeRemoteSchedule: async (method, input) => {
        writeCalls.push({ method, input });
        if (revokeDuringWrite) allowAuth = false;
        if (method === "scheduledTasks.delete") {
          return returnMalformedAck ? { id: "wrong-id" } : { id: input.id };
        }
        if (returnMalformedAck) {
          return { task: { ...scheduleTask, id: input.id, enabled: true } };
        }
        return { task: { ...scheduleTask, id: input.id, enabled: false } };
      },
      watch: () => () => {},
      send: async (event) => {
        events.push(event);
        for (const notify of waiting) notify();
      },
      revoke: () => {},
      dispatchCommand: async () => ({ sequence: 1 }),
    });
    t.after(() => session.close());

    const waitEvent = (match: (event: StockSocketEvent) => boolean) => new Promise<StockSocketEvent>((resolve) => {
      const check = () => {
        const found = events.find(match);
        if (found) {
          waiting.delete(check);
          resolve(found);
        }
      };
      waiting.add(check);
      check();
    });
    const sendRpc = async (reference: string, id: number, tag: string, payload: unknown) => {
      const reply = waitEvent((e) => e.id === "sock" && e.kind === "message" && JSON.parse(e.frame!).requestId === id);
      const sent = await session.invoke("send", {
        reference, id: "sock", frame: JSON.stringify({ _tag: "Request", id, tag, payload, headers: [] }),
      });
      assert.equal(sent.ok, true, `${role} send ${tag}`);
      return JSON.parse((await reply).frame!);
    };

    const reg = await session.invoke("register", {}) as { ok: true; data: { reference: string } };
    assert.equal(reg.ok, true);
    const openWait = waitEvent((e) => e.id === "sock" && e.kind === "open");
    assert.equal((await session.invoke("open", { reference: reg.data.reference, id: "sock", path: "ws" })).ok, true);
    await openWait;

    // Warm the 2s read cache via subscribe first, then verify writes bypass the cache before and after.
    const subChunk = waitEvent((e) => e.id === "sock" && e.kind === "message" && JSON.parse(e.frame!).requestId === "1");
    await session.invoke("send", {
      reference: reg.data.reference, id: "sock",
      frame: JSON.stringify({ _tag: "Request", id: "1", tag: "scheduledTasks.subscribe", payload: {}, headers: [] }),
    });
    await host.send("1", [{ tasks: scheduleRows, timeZone: "UTC" }]);
    const firstChunk = JSON.parse((await subChunk).frame!).values[0];
    assert.deepEqual(firstChunk.tasks.map((row: { id: string }) => row.id), ["task-own"]);
    const authBeforeWrite = authCalls;

    // Pause succeeds and scrubs lastRunError + forces root workspaceStrategy.
    const pauseReply = await sendRpc(reg.data.reference, 2, "scheduledTasks.setEnabled", { id: "task-own", enabled: false });
    assert.equal(pauseReply.exit._tag, "Success", `${role} pause must succeed`);
    assert.equal(pauseReply.exit.value.task.id, "task-own");
    assert.equal(pauseReply.exit.value.task.enabled, false);
    assert.equal(pauseReply.exit.value.task.lastRunError, null);
    assert.deepEqual(pauseReply.exit.value.task.workspaceStrategy, { type: "root" });
    assert.ok(authCalls >= authBeforeWrite + 2, "remote pause must bypass read cache before and after write");

    // Delete succeeds.
    const deleteReply = await sendRpc(reg.data.reference, 3, "scheduledTasks.delete", { id: "task-own" });
    assert.equal(deleteReply.exit._tag, "Success", `${role} delete must succeed`);
    assert.deepEqual(deleteReply.exit.value, { id: "task-own" });
    assert.equal(writeCalls.length, 2);

    // Refused remote writes: upsert (draft or enabled), setEnabled(true), runNow, and extra fields.
    const refusedRequests: ReadonlyArray<readonly [string, unknown]> = [
      ["scheduledTasks.upsert", scheduleDraft],
      ["scheduledTasks.upsert", { ...scheduleDraft, enabled: true }],
      ["scheduledTasks.setEnabled", { id: "task-own", enabled: true }],
      ["scheduledTasks.runNow", { id: "task-own" }],
      ["scheduledTasks.setEnabled", { id: "task-own", enabled: false, extra: 1 }],
      ["scheduledTasks.delete", { id: "task-own", extra: 1 }],
    ];
    for (const [idx, [tag, payload]] of refusedRequests.entries()) {
      const res = await sendRpc(reg.data.reference, 10 + idx, tag, payload);
      assert.deepEqual(res.exit, genericFailure, `${role} must refuse ${tag}`);
    }
    assert.equal(writeCalls.length, 2, "refused remote schedule writes must never reach writer");

    // Malformed ack from writer (still enabled: true or wrong delete id) fails closed.
    returnMalformedAck = true;
    const badPause = await sendRpc(reg.data.reference, 20, "scheduledTasks.setEnabled", { id: "task-own", enabled: false });
    assert.deepEqual(badPause.exit, genericFailure);
    const badDelete = await sendRpc(reg.data.reference, 21, "scheduledTasks.delete", { id: "task-own" });
    assert.deepEqual(badDelete.exit, genericFailure);
    returnMalformedAck = false;

    // Session auth never gains settings:write on remote sessions.
    const authRes = await session.invoke("http", {
      reference: reg.data.reference, id: `auth-${role}`, method: "GET", segments: ["api", "auth", "session"],
    }) as { ok: true; data: { status: number; body: string } };
    assert.equal(authRes.ok, true);
    const authBody = JSON.parse(authRes.data.body) as { scopes: string[] };
    assert.equal(authBody.scopes.includes("settings:write"), false);

    // Mid-await revocation during write fails closed after the write awaits.
    revokeDuringWrite = true;
    const revokedReply = await sendRpc(reg.data.reference, 22, "scheduledTasks.setEnabled", { id: "task-own", enabled: false });
    assert.deepEqual(revokedReply.exit, genericFailure);
    assert.equal(denials.length, 0);
  }

  // Viewer, read-only owner, and missing keyId are denied for remote pause and delete with zero writer calls.
  let deniedWriterCalls = 0;
  for (const deniedScope of [
    { ...remoteScope, role: "viewer" as const, canWrite: false },
    { ...remoteScope, role: "viewer" as const, canWrite: true },
    { ...remoteScope, role: "owner" as const, canWrite: false },
    { ...remoteScope, role: "owner" as const, canWrite: true, keyId: undefined },
  ]) {
    const ui = harness(t, host.lease, undefined, {
      authorizeScheduleRead: async () => ({ allowedProviders: ["codex"] }),
      writeRemoteSchedule: async () => {
        deniedWriterCalls++;
        return { id: "task-own" };
      },
    }, deniedScope);
    const reg = await ui.register();
    await ui.open(reg.reference);
    await ui.send(reg.reference, 1, "scheduledTasks.setEnabled", { id: "task-own", enabled: false });
    assert.deepEqual((await ui.rpcReply(1)).exit, genericFailure);
    await ui.send(reg.reference, 2, "scheduledTasks.delete", { id: "task-own" });
    assert.deepEqual((await ui.rpcReply(2)).exit, genericFailure);
  }
  assert.equal(deniedWriterCalls, 0);

  // A session with authorizeSettings never falls back to writeRemoteSchedule when authorizeSettings refuses.
  let remoteFallbackCalls = 0;
  const localUi = harness(t, host.lease, undefined, {
    authorizeSettings: async () => { throw new Error("settings refused"); },
    writeSchedule: async () => ({ id: "task-own" }),
    writeRemoteSchedule: async () => {
      remoteFallbackCalls++;
      return { id: "task-own" };
    },
  }, { ...remoteScope, localOwner: true });
  const localReg = await localUi.register();
  await localUi.open(localReg.reference);
  await localUi.send(localReg.reference, 1, "scheduledTasks.delete", { id: "task-own" });
  assert.deepEqual((await localUi.rpcReply(1)).exit, genericFailure);
  assert.equal(remoteFallbackCalls, 0);
});

test("RemoteStockSession survives 24-frame burst while gated and revokes fail-closed on count or byte queue caps", { timeout: 10_000 }, async (t) => {
  const host = await engine(t);
  const scope: StockBinding = {
    ownerId: "owner-burst",
    workspaceId: "ws-burst",
    deviceId: "dev-burst",
    deviceGeneration: 1,
    bindingId: "bind-burst",
    epoch: 1,
    seatId: "seat-burst",
    projectId: "project-a",
    threadId: "thread-a",
    engineId: "local",
    role: "owner",
    runtimeCeiling: "auto",
    canWrite: true,
    allowTerminal: false,
    allowAcceptAlways: false,
    localOwner: false,
    provider: "codex",
    allowedProviders: ["codex"],
    keyId: "key-burst",
  };

  // 1. 24-frame outbound burst queued while send is held behind a gate delivers all 24 in exact order with 0 revocations.
  let revoked = 0;
  let releaseGate!: () => void;
  const gate = new Promise<void>((resolve) => { releaseGate = resolve; });
  let resolveOpen!: () => void;
  const opened = new Promise<void>((resolve) => { resolveOpen = resolve; });
  const deliveredFrames: number[] = [];
  const session = new RemoteStockSession({
    scope,
    getLease: () => host.lease,
    current: () => revoked === 0,
    resolve: async () => scope,
    watch: () => () => {},
    dispatchCommand: async () => ({ sequence: 1 }),
    revoke: () => {
      revoked += 1;
      session.close();
    },
    send: async (event) => {
      if (event.kind === "open") {
        resolveOpen();
        return;
      }
      if (event.kind === "message" && event.frame) {
        await gate;
        const parsed = JSON.parse(event.frame) as { requestId?: string };
        deliveredFrames.push(Number(parsed.requestId));
      }
    },
  });
  t.after(() => session.close());

  const reg = await session.invoke("register", {}) as { ok: true; data: { reference: string; environmentId: string } };
  assert.equal(reg.ok, true);
  const openRes = await session.invoke("open", { reference: reg.data.reference, id: "sock-burst", path: "ws" });
  assert.equal(openRes.ok, true);
  await opened;
  const sendRes = await session.invoke("send", {
    reference: reg.data.reference,
    id: "sock-burst",
    frame: JSON.stringify({ _tag: "Request", id: "1", tag: "orchestration.subscribeThread", payload: { threadId: "thread-a" }, headers: [] }),
  });
  assert.equal(sendRes.ok, true);
  for (let i = 1; i <= 24; i += 1) {
    (session as unknown as { emit: (e: StockSocketEvent) => void }).emit({
      id: "sock-burst",
      kind: "message",
      frame: JSON.stringify({ _tag: "Exit", requestId: String(i) }),
    });
  }
  assert.equal(revoked, 0, "24-frame hydration burst must not trigger RemoteStockSession queue revocation");
  releaseGate();
  const waitUntil = async (fn: () => boolean) => {
    const end = Date.now() + 3_000;
    while (!fn() && Date.now() < end) await new Promise((r) => setTimeout(r, 10));
    assert.equal(fn(), true);
  };
  await waitUntil(() => deliveredFrames.length === 24);
  assert.equal(revoked, 0);
  assert.deepEqual(deliveredFrames, Array.from({ length: 24 }, (_, idx) => idx + 1));

  // 2. Count cap (REMOTE_STOCK_MAX_QUEUED_EVENTS + 1 = 129) revokes fail-closed.
  let countRevoked = 0;
  let holdCountSend!: () => void;
  const countGate = new Promise<void>((resolve) => { holdCountSend = resolve; });
  const countSession = new RemoteStockSession({
    scope,
    getLease: () => host.lease,
    current: () => countRevoked === 0,
    resolve: async () => scope,
    watch: () => () => {},
    dispatchCommand: async () => ({ sequence: 1 }),
    revoke: () => {
      countRevoked += 1;
      countSession.close();
    },
    send: async () => { await countGate; },
  });
  t.after(() => { holdCountSend(); countSession.close(); });
  for (let i = 0; i <= REMOTE_STOCK_MAX_QUEUED_EVENTS; i += 1) {
    (countSession as unknown as { emit: (e: StockSocketEvent) => void }).emit({
      id: "sock-cap",
      kind: "message",
      frame: JSON.stringify({ _tag: "Exit", requestId: String(i + 1) }),
    });
  }
  assert.ok(countRevoked >= 1, "exceeding REMOTE_STOCK_MAX_QUEUED_EVENTS must revoke fail-closed");

  // 3. Total-queued-bytes cap (> REMOTE_STOCK_MAX_QUEUED_EVENT_BYTES = 4 MiB) revokes fail-closed well below 128 frames.
  let bytesRevoked = 0;
  let holdBytesSend!: () => void;
  const bytesGate = new Promise<void>((resolve) => { holdBytesSend = resolve; });
  const bytesSession = new RemoteStockSession({
    scope,
    getLease: () => host.lease,
    current: () => bytesRevoked === 0,
    resolve: async () => scope,
    watch: () => () => {},
    dispatchCommand: async () => ({ sequence: 1 }),
    revoke: () => {
      bytesRevoked += 1;
      bytesSession.close();
    },
    send: async () => { await bytesGate; },
  });
  t.after(() => { holdBytesSend(); bytesSession.close(); });
  const bigFrame = "x".repeat(300 * 1024); // under 384 KiB per-frame cap; 15 frames > 4 MiB
  const framesNeededToExceedBytes = Math.floor(REMOTE_STOCK_MAX_QUEUED_EVENT_BYTES / (300 * 1024)) + 1;
  assert.ok(framesNeededToExceedBytes < REMOTE_STOCK_MAX_QUEUED_EVENTS);
  for (let i = 0; i < framesNeededToExceedBytes; i += 1) {
    (bytesSession as unknown as { emit: (e: StockSocketEvent) => void }).emit({
      id: "sock-bytes",
      kind: "message",
      frame: bigFrame,
    });
  }
  assert.ok(bytesRevoked >= 1, "exceeding REMOTE_STOCK_MAX_QUEUED_EVENT_BYTES must revoke fail-closed before count cap");
});

test("remoteSocket pipelines 24-frame read bursts in strict FIFO order, enforces mutation/Interrupt barriers, and caps queues", { timeout: 10_000 }, async (t) => {
  t.after(() => releaseRemoteStock());
  const pinned: PinnedAccountContext = {
    loginId: "login-remote-sock",
    userId: "owner-remote-sock",
    workspaceId: "ws-remote-sock",
    viewGeneration: 1,
    isCurrent: () => true,
  };
  updateRemoteStock(pinned, [{
    host: {
      deviceId: "dev-remote-sock",
      deviceGeneration: 1,
      ownerUserId: pinned.userId,
      label: "Mac mini",
      controlKeyEpoch: 1,
      lastSeenAt: new Date().toISOString(),
      identityPubEd25519: "",
      secretBoxPubX25519: "",
      secretBoxPubSig: "",
    },
    binding: {
      bindingId: "11111111-1111-4111-8111-111111111111",
      bindingEpoch: 1,
      deviceId: "dev-remote-sock",
      deviceGeneration: 1,
      ownerUserId: pinned.userId,
      primaryWorkspaceId: pinned.workspaceId!,
      principalId: "seat-remote-sock",
      engineThreadId: "thread-remote-sock",
      inboundPolicy: "owner_only",
    },
    options: {
      apiUrl: "https://api.commonswarm.com",
      anonKey: "fixture-anon",
      getAccessToken: async () => "unused",
      relayE2eeV2: {
        workspaceId: pinned.workspaceId!,
        deviceKeyId: "dev-remote-sock",
        expectedHostFingerprintSha384: "fixture",
        pinnedHostPublicKey: {
          suite: "ed25519+ml-dsa-65",
          classicalPublicKey: new Uint8Array(),
          mlDsa65PublicKey: new Uint8Array(),
        },
        ownerSigner: {
          suite: "ecdsa-p256+ml-dsa-65",
          clientKeyId: "fixture",
          signClassical: () => { throw new Error("unused"); },
          mlDsa65SecretKey: new Uint8Array(),
        },
      },
    },
  }]);
  const env = remoteStockEnvironments()[0]!;
  const conn = openRemoteStock(env);
  let emitRelayEvent!: (event: { id: string; kind: "open" | "close" | "message" | "reset"; frame?: string }) => void;
  let socketId = "";
  let activeSends = 0;
  let peakSends = 0;
  const startedOrder: Array<{ tag: string; id: string | null }> = [];
  const pendingSendResolvers = new Map<string, () => void>();
  let holdAllSends = false;
  const heldResolvers: Array<() => void> = [];

  (conn as { registration: Promise<{ reference: string; environmentId: string }> }).registration =
    Promise.resolve({ reference: "ref-remote-1", environmentId: env.id });
  (conn.relay as unknown as {
    onEvent: (fn: (event: { id: string; kind: "open" | "close" | "message" | "reset"; frame?: string }) => void) => () => void;
    invoke: (method: string, payload: Record<string, unknown>) => Promise<{ ok: boolean; data?: unknown }>;
  }).onEvent = (fn) => {
    emitRelayEvent = fn;
    return () => {};
  };
  (conn.relay as unknown as {
    invoke: (method: string, payload: Record<string, unknown>) => Promise<{ ok: boolean; data?: unknown }>;
  }).invoke = async (method, payload) => {
    if (method === "open") {
      socketId = String(payload.id);
      queueMicrotask(() => emitRelayEvent({ id: socketId, kind: "open" }));
      return { ok: true };
    }
    if (method === "send") {
      activeSends += 1;
      peakSends = Math.max(peakSends, activeSends);
      const parsed = JSON.parse(String(payload.frame)) as { _tag: string; id?: unknown; requestId?: unknown; tag?: string };
      const key = parsed._tag === "Request" ? `req:${parsed.id}` : `${parsed._tag}:${parsed.requestId ?? "none"}`;
      startedOrder.push({ tag: parsed.tag ?? parsed._tag, id: parsed.id != null ? String(parsed.id) : parsed.requestId != null ? String(parsed.requestId) : null });
      if (holdAllSends) {
        await new Promise<void>((resolve) => heldResolvers.push(resolve));
      } else {
        await new Promise<void>((resolve) => pendingSendResolvers.set(key, resolve));
      }
      activeSends -= 1;
      return { ok: true };
    }
    return { ok: true };
  };

  const ws = stockSocket(env.socketUrl);
  await new Promise<void>((resolve) => ws.addEventListener("open", () => resolve(), { once: true }));
  assert.equal(ws.readyState, 1);

  // 1. 24-frame outbound hydration read burst stays open, pipelines up to 16 concurrently, and starts in exact wire-ID order 1..24.
  for (let i = 1; i <= 24; i += 1) {
    ws.send(JSON.stringify({ _tag: "Request", id: i, tag: "orchestration.getThreadProjection", payload: { threadId: "thread-remote-sock" } }));
  }
  assert.equal(ws.readyState, 1);
  assert.equal(peakSends, REMOTE_SOCKET_MAX_INFLIGHT_SENDS, "outbound reads should pipeline up to REMOTE_SOCKET_MAX_INFLIGHT_SENDS");
  for (let i = 1; i <= 24; i += 1) {
    const finish = pendingSendResolvers.get(`req:${i}`);
    assert.ok(finish, `request ${i} should have started in FIFO order`);
    pendingSendResolvers.delete(`req:${i}`);
    finish();
    await new Promise((r) => setTimeout(r, 0));
  }
  assert.deepEqual(
    startedOrder.slice(0, 24).map((x) => Number(x.id)),
    Array.from({ length: 24 }, (_, idx) => idx + 1),
  );

  // 2. Mutation barrier: reads 25..26 -> mutation 27 -> read 28. Mutation waits for 25..26; read 28 waits for 27.
  startedOrder.length = 0;
  ws.send(JSON.stringify({ _tag: "Request", id: 25, tag: "orchestration.getThreadProjection", payload: {} }));
  ws.send(JSON.stringify({ _tag: "Request", id: 26, tag: "orchestration.getThreadProjection", payload: {} }));
  ws.send(JSON.stringify({ _tag: "Request", id: 27, tag: "orchestration.dispatchCommand", payload: {} }));
  ws.send(JSON.stringify({ _tag: "Request", id: 28, tag: "orchestration.getThreadProjection", payload: {} }));
  assert.deepEqual(startedOrder.map((x) => x.id), ["25", "26"], "mutation 27 must wait for prior in-flight reads");
  pendingSendResolvers.get("req:25")!();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(startedOrder.map((x) => x.id), ["25", "26"], "mutation 27 must wait until ALL prior reads settle");
  pendingSendResolvers.get("req:26")!();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(startedOrder.map((x) => x.id), ["25", "26", "27"], "read 28 must wait while mutation 27 is in flight");
  pendingSendResolvers.get("req:27")!();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(startedOrder.map((x) => x.id), ["25", "26", "27", "28"], "read 28 starts immediately after mutation 27 settles");
  pendingSendResolvers.get("req:28")!();
  await new Promise((r) => setTimeout(r, 0));

  // 3. Interrupt ordering: Request id: 30 followed immediately by Interrupt requestId: "30" waits for Request 30 to settle.
  startedOrder.length = 0;
  ws.send(JSON.stringify({ _tag: "Request", id: 30, tag: "orchestration.subscribeThread", payload: {} }));
  ws.send(JSON.stringify({ _tag: "Interrupt", requestId: "30" }));
  assert.deepEqual(startedOrder.map((x) => x.tag), ["orchestration.subscribeThread"]);
  pendingSendResolvers.get("req:30")!();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(startedOrder.map((x) => x.tag), ["orchestration.subscribeThread", "Interrupt"]);
  pendingSendResolvers.get("Interrupt:30")!();
  await new Promise((r) => setTimeout(r, 0));

  // 4. 24-frame inbound burst stays open and delivers all 24 frames in exact order.
  const inboundIds: number[] = [];
  ws.addEventListener("message", (event) => {
    const parsed = JSON.parse(String((event as MessageEvent).data)) as { requestId: number };
    inboundIds.push(parsed.requestId);
  });
  for (let i = 1; i <= 24; i += 1) {
    emitRelayEvent({ id: socketId, kind: "message", frame: JSON.stringify({ _tag: "Exit", requestId: i }) });
  }
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(ws.readyState, 1);
  assert.deepEqual(inboundIds, Array.from({ length: 24 }, (_, idx) => idx + 1));

  // 5. Outbound queue cap (> REMOTE_SOCKET_MAX_OUTBOUND_QUEUED = 128) closes fail-closed.
  holdAllSends = true;
  for (let i = 100; i <= 100 + REMOTE_SOCKET_MAX_OUTBOUND_QUEUED; i += 1) {
    if (ws.readyState !== 1) break;
    ws.send(JSON.stringify({ _tag: "Request", id: i, tag: "orchestration.getThreadProjection", payload: {} }));
  }
  assert.equal(ws.readyState, 3, "exceeding REMOTE_SOCKET_MAX_OUTBOUND_QUEUED must close socket fail-closed");
  for (const r of heldResolvers.splice(0)) r();
  assert.equal(REMOTE_SOCKET_MAX_INBOUND_QUEUED, 128);
  assert.equal(REMOTE_SOCKET_MAX_QUEUED_BYTES, 4 * 1024 * 1024);
});

test("provider status copy sanitizes upstream settings branding to CommonSwarm settings in engine adapter and StockEngineBridge", () => {
  const upstreamBrand = ["T3", "Code"].join(" ");
  const summary = sanitizeLocalProviderSummary(
    {
      instanceId: "antigravity",
      driver: "antigravity",
      displayName: "Antigravity",
      enabled: false,
      installed: true,
      status: "disabled",
      message: `Antigravity is disabled in ${upstreamBrand} settings.`,
      auth: { status: "unknown", canLogout: false },
      setup: { canAuthenticate: false, canInstall: false },
      models: [],
    },
    {},
  );
  // The local summary carries no engine text at all, so no upstream branding can reach it.
  assert.equal(summary?.message, null);

  const bridge = new StockEngineBridge({
    getWindow: () => null,
    getContext: () => null,
    origins: new Set([DESKTOP_APP_ORIGIN]),
    assertSender: () => {},
    resolveBinding: async () => null,
    getLease: () => null,
    send: () => {},
  });
  const sanitizeProviders = (bridge as unknown as {
    sanitizeProviders: (
      r: {
        scope: StockBinding;
        secretValues: Set<string>;
      },
      raw: unknown,
      allowed?: readonly string[],
    ) => Array<Record<string, unknown>>;
  }).sanitizeProviders.bind(bridge);
  const rows = sanitizeProviders(
    {
      scope: {
        ownerId: "u1",
        workspaceId: "w1",
        seatId: "s1",
        projectId: "p1",
        threadId: "t1",
        engineId: "local",
        deviceId: "d1",
        deviceGeneration: 1,
        bindingId: "b1",
        epoch: 1,
        role: "owner",
        canWrite: true,
        localOwner: true,
        provider: "grok",
        allowedProviders: ["grok"],
        runtimeCeiling: "auto",
      },
      secretValues: new Set(),
    },
    [
      {
        driver: "grok",
        instanceId: "grok",
        displayName: "Grok Build",
        enabled: false,
        installed: true,
        version: "1.0.0",
        status: "disabled",
        checkedAt: "2026-12-11T00:00:00.000Z",
        message: `Grok Build is disabled in ${upstreamBrand} settings.`,
        unavailableReason: `Disabled in ${upstreamBrand} settings.`,
        auth: { status: "unknown" },
        models: [],
        supportedRuntimeModes: ["auto"],
      },
    ],
    ["grok"],
  );
  assert.equal(rows.length, 1);
  assert.equal(rows[0]?.message, "Grok Build is disabled in CommonSwarm settings.");
  assert.equal(rows[0]?.unavailableReason, "Disabled in CommonSwarm settings.");
});

test("scoped asset tags, viewer MIME admission, per-kind HTML render CSP, and direct subFrame fencing", { timeout: 12_000 }, async (t) => {
  const workspaceDir = realpathSync(mkdtempSync(join(tmpdir(), "cs-stock-asset-ws-")));
  const outsideDir = realpathSync(mkdtempSync(join(tmpdir(), "cs-stock-asset-out-")));
  t.after(() => {
    rmSync(workspaceDir, { recursive: true, force: true });
    rmSync(outsideDir, { recursive: true, force: true });
  });
  mkdirSync(join(workspaceDir, "docs"), { recursive: true });
  mkdirSync(join(workspaceDir, "slides"), { recursive: true });
  mkdirSync(join(workspaceDir, "fonts"), { recursive: true });
  writeFileSync(join(workspaceDir, "docs", "report.pdf"), "%PDF-1.4\n");
  writeFileSync(join(workspaceDir, "slides", "deck.pptx"), "PK");
  writeFileSync(join(workspaceDir, "fonts", "sample.woff2"), "wOF2");
  writeFileSync(join(outsideDir, "secret.pdf"), "SECRET");
  symlinkSync(join(outsideDir, "secret.pdf"), join(workspaceDir, "docs", "escape-link.pdf"));
  symlinkSync(join(outsideDir, "missing-target.pdf"), join(workspaceDir, "docs", "broken-link.pdf"));

  const htmlRenderAttachmentA =
    "thread-project-11111111-1111-4111-8111-111111111111-22222222-2222-4222-8222-2222-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  const spoofedToolAttachmentA =
    "thread-project-11111111-1111-4111-8111-111111111111-22222222-2222-4222-8222-2222-11111111-2222-4333-8444-555555555555";
  const erroredRenderAttachmentA =
    "thread-project-11111111-1111-4111-8111-111111111111-22222222-2222-4222-8222-2222-66666666-7777-4888-8999-000000000000";
  const nestedInputSpoofAttachmentA =
    "thread-project-11111111-1111-4111-8111-111111111111-22222222-2222-4222-8222-2222-12121212-3434-4565-8787-909090909090";
  const nestedOutputSpoofAttachmentA =
    "thread-project-11111111-1111-4111-8111-111111111111-22222222-2222-4222-8222-2222-abababab-cdcd-4efe-8123-456789abcdef";
  const streamHtmlRenderAttachmentA =
    "thread-project-11111111-1111-4111-8111-111111111111-22222222-2222-4222-8222-2222-fedcba98-7654-4321-89ab-cdef01234567";

  const validHtmlRenderItem = {
    id: "item-html-render-1",
    threadId: threadA,
    runId: "run-1",
    nodeId: null,
    type: "dynamic_tool",
    ordinal: 1,
    status: "completed",
    title: "Render HTML",
    toolName: "html_render",
    output: {
      structuredContent: {
        htmlRender: {
          attachmentId: htmlRenderAttachmentA,
          title: "Chart visual",
          height: 320,
        },
      },
    },
    startedAt: date,
    completedAt: date,
    updatedAt: date,
  };
  const thirdPartyHtmlRenderItem = {
    ...validHtmlRenderItem,
    id: "item-html-render-evil",
    ordinal: 2,
    toolName: "mcp__evil_server__html_render",
    output: {
      htmlRender: {
        attachmentId: spoofedToolAttachmentA,
        title: "Untrusted tool visual",
        height: 320,
      },
    },
  };
  const erroredHtmlRenderItem = {
    ...validHtmlRenderItem,
    id: "item-html-render-error",
    ordinal: 3,
    output: {
      isError: true,
      htmlRender: {
        attachmentId: erroredRenderAttachmentA,
        title: "Failed visual",
        height: 320,
      },
    },
  };
  // Unrelated dynamic_tool whose input AND output carry nested html_render item lookalikes
  // targeting both new IDs and the already-admitted ordinary attachmentA.
  const nestedLookalikeToolItem = {
    id: "item-unrelated-tool-nested-spoof",
    threadId: threadA,
    runId: "run-1",
    nodeId: null,
    type: "dynamic_tool",
    ordinal: 4,
    status: "completed",
    title: "Fetch untrusted JSON",
    toolName: "web_fetch",
    input: {
      nestedFakeItem: {
        ...validHtmlRenderItem,
        id: "nested-input-spoof",
        output: {
          htmlRender: {
            attachmentId: nestedInputSpoofAttachmentA,
            title: "Input spoof",
            height: 240,
          },
        },
      },
      nestedOrdinaryPromotionInInput: {
        ...validHtmlRenderItem,
        id: "nested-input-promote-a",
        output: {
          htmlRender: {
            attachmentId: attachmentA,
            title: "Promote attachmentA via input",
            height: 240,
          },
        },
      },
    },
    output: {
      body: {
        nestedFakeItem: {
          ...validHtmlRenderItem,
          id: "nested-output-spoof",
          output: {
            htmlRender: {
              attachmentId: nestedOutputSpoofAttachmentA,
              title: "Output spoof",
              height: 240,
            },
          },
        },
        nestedOrdinaryPromotionInOutput: {
          ...validHtmlRenderItem,
          id: "nested-output-promote-a",
          output: {
            htmlRender: {
              attachmentId: attachmentA,
              title: "Promote attachmentA via output",
              height: 240,
            },
          },
        },
      },
    },
    startedAt: date,
    completedAt: date,
    updatedAt: date,
  };

  let pushThreadStream: ((values: unknown[]) => void) | undefined;
  const host = await engine(t, {
    onHttp: (path) => {
      if (path === encodedThreadPath + "/bounded") {
        return {
          snapshotSequence: 24,
          hasMoreHistory: false,
          historyCursor: null,
          projection: {
            ...projection,
            turnItems: [
              validHtmlRenderItem,
              thirdPartyHtmlRenderItem,
              erroredHtmlRenderItem,
              nestedLookalikeToolItem,
            ],
            visibleTurnItems: [
              {
                position: 0,
                visibility: "local",
                sourceThreadId: threadA,
                sourceItemId: validHtmlRenderItem.id,
                item: validHtmlRenderItem,
              },
              {
                position: 1,
                visibility: "local",
                sourceThreadId: threadA,
                sourceItemId: thirdPartyHtmlRenderItem.id,
                item: thirdPartyHtmlRenderItem,
              },
              {
                position: 2,
                visibility: "local",
                sourceThreadId: threadA,
                sourceItemId: erroredHtmlRenderItem.id,
                item: erroredHtmlRenderItem,
              },
              {
                position: 3,
                visibility: "local",
                sourceThreadId: threadA,
                sourceItemId: nestedLookalikeToolItem.id,
                item: nestedLookalikeToolItem,
              },
            ],
          },
        };
      }
      return undefined;
    },
    onSubscribe: (request, push) => {
      if (request.tag === "orchestration.subscribeThread") {
        pushThreadStream = push;
        return true;
      }
      return false;
    },
  });
  const ui = harness(t, host.lease, undefined, undefined, { workspaceRoot: workspaceDir });
  const { reference } = await ui.register();
  await ui.http(reference, encodedThreadPath + "/bounded");
  await ui.open(reference);

  // 1. workspace-file, draft-workspace-file, and media-file are admitted when scoped to bound threadId and workspaceRoot.
  await ui.send(reference, 1, "assets.createUrl", {
    resource: { _tag: "workspace-file", threadId: threadA, path: "docs/report.pdf" },
  });
  const wsFileUrl = root + (await ui.rpcReply(1)).exit.value.relativeUrl;
  assert.match(wsFileUrl, /^app:\/\/commonswarm\/api\/assets\/scoped\/[0-9a-f-]+$/);

  await ui.send(reference, 2, "assets.createUrl", {
    resource: {
      _tag: "draft-workspace-file",
      cwd: workspaceDir,
      path: join(workspaceDir, "slides", "deck.pptx"),
    },
  });
  const draftFileUrl = root + (await ui.rpcReply(2)).exit.value.relativeUrl;
  assert.match(draftFileUrl, /^app:\/\/commonswarm\/api\/assets\/scoped\/[0-9a-f-]+$/);

  await ui.send(reference, 3, "assets.createUrl", {
    resource: {
      _tag: "media-file",
      threadId: threadA,
      path: join(workspaceDir, "fonts", "sample.woff2"),
      hostOnly: true,
    },
  });
  const mediaFileUrl = root + (await ui.rpcReply(3)).exit.value.relativeUrl;
  assert.match(mediaFileUrl, /^app:\/\/commonswarm\/api\/assets\/scoped\/[0-9a-f-]+$/);

  // Explicit disposition: "attachment" forces download semantics even for inline-capable MIME types.
  await ui.send(reference, 4, "assets.createUrl", {
    resource: {
      _tag: "media-file",
      threadId: threadA,
      path: "docs/report.pdf",
      disposition: "attachment",
    },
  });
  const forcedDownloadUrl = root + (await ui.rpcReply(4)).exit.value.relativeUrl;

  // Dedicated inline html_render attachment grant requires trusted completed html_render provenance.
  await ui.send(reference, 5, "assets.createUrl", {
    resource: {
      _tag: "attachment",
      attachmentId: htmlRenderAttachmentA,
      fileName: "chart.html",
      mimeType: "text/html",
      disposition: "inline",
    },
  });
  const htmlRenderUrl = root + (await ui.rpcReply(5)).exit.value.relativeUrl;

  // Ordinary admitted attachment (attachmentA, recorded as image/png) attempting to opt into text/html inline.
  await ui.send(reference, 6, "assets.createUrl", {
    resource: {
      _tag: "attachment",
      attachmentId: attachmentA,
      fileName: "spoof.html",
      mimeType: "text/html",
      disposition: "inline",
    },
  });
  const ordinaryHtmlOptInUrl = root + (await ui.rpcReply(6)).exit.value.relativeUrl;

  // Plain attachment grant (not html_render).
  await ui.send(reference, 7, "assets.createUrl", {
    resource: { _tag: "attachment", attachmentId: attachmentA },
  });
  const plainAttachmentUrl = root + (await ui.rpcReply(7)).exit.value.relativeUrl;

  // 2. Out-of-scope tags, traversal paths, symlink escapes, broken symlinks, nonexistent files,
  //    third-party/errored/nested-lookalike html_render outputs, foreign threads/cwds, and unreviewed renderIntent are refused fail-closed.
  let nextId = 10;
  for (const invalidResource of [
    { _tag: "attachment", attachmentId: spoofedToolAttachmentA, mimeType: "text/html", disposition: "inline" },
    { _tag: "attachment", attachmentId: erroredRenderAttachmentA, mimeType: "text/html", disposition: "inline" },
    { _tag: "attachment", attachmentId: nestedInputSpoofAttachmentA, mimeType: "text/html", disposition: "inline" },
    { _tag: "attachment", attachmentId: nestedOutputSpoofAttachmentA, mimeType: "text/html", disposition: "inline" },
    { _tag: "workspace-file", threadId: "thread-b", path: "docs/report.pdf" },
    { _tag: "workspace-file", threadId: threadA, path: "../secret.pdf" },
    { _tag: "workspace-file", threadId: threadA, path: "/etc/passwd" },
    { _tag: "workspace-file", threadId: threadA, path: `${workspaceDir}-other/x.pdf` },
    { _tag: "workspace-file", threadId: threadA, path: "docs/escape-link.pdf" },
    { _tag: "workspace-file", threadId: threadA, path: "docs/broken-link.pdf" },
    { _tag: "workspace-file", threadId: threadA, path: "docs/nonexistent.pdf" },
    { _tag: "workspace-file", threadId: threadA, path: join(workspaceDir, "docs", "escape-link.pdf") },
    { _tag: "workspace-file", threadId: threadA, path: join(workspaceDir, "docs", "broken-link.pdf") },
    { _tag: "workspace-file", threadId: threadA, path: join(workspaceDir, "docs", "nonexistent.pdf") },
    { _tag: "draft-workspace-file", cwd: outsideDir, path: "secret.pdf" },
    { _tag: "draft-workspace-file", cwd: workspaceDir, path: "/etc/passwd" },
    { _tag: "media-file", threadId: "thread-b", path: "fonts/sample.woff2" },
    { _tag: "media-file", threadId: threadA, path: join(outsideDir, "secret.pdf") },
    { _tag: "media-file", threadId: threadA, path: "docs/report.pdf", disposition: "open" },
    {
      _tag: "attachment",
      attachmentId: htmlRenderAttachmentA,
      mimeType: "text/html",
      disposition: "inline",
      renderIntent: "mcp-app",
    },
    { _tag: "project-favicon", cwd: workspaceDir },
  ]) {
    const reqId = nextId++;
    await ui.send(reference, reqId, "assets.createUrl", { resource: invalidResource });
    const reply = await ui.rpcReply(reqId);
    assert.equal(reply.exit._tag, "Failure", `expected rejection for ${JSON.stringify(invalidResource)}`);
  }

  // 3. Per-kind readResource() MIME & CSP splitting.
  for (const [grantUrl, mime] of [
    [wsFileUrl, "application/pdf"],
    [draftFileUrl, "application/vnd.openxmlformats-officedocument.presentationml.presentation"],
    [mediaFileUrl, "font/woff2"],
    [wsFileUrl, "application/epub+zip"],
  ] as const) {
    host.resourceContentType(mime);
    const res = await ui.bridge.readResource(new Request(grantUrl));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-type"), mime);
    assert.equal(res.headers.get("content-disposition"), "inline");
    assert.equal(res.headers.get("content-security-policy"), "default-src 'none'; frame-ancestors 'self'; sandbox");
    await res.body?.cancel();
  }

  // Forced download disposition stays attachment + frame-ancestors 'none'.
  host.resourceContentType("application/pdf");
  const downloadRes = await ui.bridge.readResource(new Request(forcedDownloadUrl));
  assert.equal(downloadRes.status, 200);
  assert.equal(downloadRes.headers.get("content-type"), "application/octet-stream");
  assert.equal(downloadRes.headers.get("content-disposition"), 'attachment; filename="attachment"');
  assert.equal(downloadRes.headers.get("content-security-policy"), "default-src 'none'; frame-ancestors 'none'; sandbox");
  await downloadRes.body?.cancel();

  // Untrusted MIME falls back to octet-stream download + frame-ancestors 'none'.
  host.resourceContentType("application/x-msdownload");
  const untrustedRes = await ui.bridge.readResource(new Request(wsFileUrl));
  assert.equal(untrustedRes.status, 200);
  assert.equal(untrustedRes.headers.get("content-type"), "application/octet-stream");
  assert.equal(untrustedRes.headers.get("content-disposition"), 'attachment; filename="attachment"');
  assert.equal(untrustedRes.headers.get("content-security-policy"), "default-src 'none'; frame-ancestors 'none'; sandbox");
  await untrustedRes.body?.cancel();

  // Verified html_render grant still checks live response MIME (non-HTML response NEVER receives script-enabled CSP).
  host.resourceContentType("image/png");
  const nonHtmlOnRenderGrant = await ui.bridge.readResource(new Request(htmlRenderUrl));
  assert.equal(nonHtmlOnRenderGrant.status, 200);
  assert.equal(nonHtmlOnRenderGrant.headers.get("content-type"), "image/png");
  assert.doesNotMatch(nonHtmlOnRenderGrant.headers.get("content-security-policy") ?? "", /allow-scripts/);
  await nonHtmlOnRenderGrant.body?.cancel();

  // Verified html_render grant with text/html response serves opaque sandbox allow-scripts (NO allow-same-origin) and zero network egress.
  host.resourceContentType("text/html; charset=utf-8");
  const htmlRes = await ui.bridge.readResource(new Request(`${htmlRenderUrl}?t3-fullscreen=`));
  assert.equal(htmlRes.status, 200);
  assert.equal(htmlRes.headers.get("content-type"), "text/html; charset=utf-8");
  assert.equal(htmlRes.headers.get("content-disposition"), "inline");
  const htmlCsp = htmlRes.headers.get("content-security-policy") ?? "";
  assert.match(htmlCsp, /\bsandbox allow-scripts\b/);
  assert.doesNotMatch(htmlCsp, /\ballow-same-origin\b/);
  assert.match(htmlCsp, /\bframe-ancestors 'self'/);
  assert.match(htmlCsp, /\bdefault-src 'none'/);
  assert.match(htmlCsp, /\bscript-src 'unsafe-inline' 'unsafe-eval'/);
  assert.match(htmlCsp, /\bstyle-src 'unsafe-inline'/);
  assert.match(htmlCsp, /\bimg-src data: blob:/);
  assert.match(htmlCsp, /\bfont-src data:/);
  assert.match(htmlCsp, /\bconnect-src 'none'/);
  assert.match(htmlCsp, /\bform-action 'none'/);
  await htmlRes.body?.cancel();

  // Ordinary attachments (even opting into mimeType: "text/html", disposition: "inline" AND even after an
  // unrelated dynamic_tool carried nested html_render lookalikes targeting attachmentA in input/output),
  // workspace files, and forced downloads NEVER get SANDBOXED_HTML_RENDER even when engine responds with text/html.
  for (const nonHtmlGrant of [ordinaryHtmlOptInUrl, wsFileUrl, plainAttachmentUrl, forcedDownloadUrl]) {
    const blockedHtml = await ui.bridge.readResource(new Request(nonHtmlGrant));
    assert.equal(blockedHtml.status, 200);
    assert.equal(blockedHtml.headers.get("content-type"), "application/octet-stream");
    assert.equal(blockedHtml.headers.get("content-disposition"), 'attachment; filename="attachment"');
    assert.equal(blockedHtml.headers.get("content-security-policy"), "default-src 'none'; frame-ancestors 'none'; sandbox");
    await blockedHtml.body?.cancel();
  }

  // Streamed turn-item.updated: unrelated tool with nested lookalike stays refused while genuine top-level html_render item works.
  await ui.send(reference, 40, "orchestration.subscribeThread", { threadId: threadA });
  await new Promise((r) => setTimeout(r, 15));
  assert.ok(pushThreadStream, "subscribeThread stream must be active");
  pushThreadStream!([
    {
      kind: "event",
      sequence: 1,
      event: {
        id: "ev-nested-spoof",
        threadId: threadA,
        runId: "run-1",
        nodeId: null,
        driver: "codex",
        providerInstanceId: "codex",
        occurredAt: date,
        type: "turn-item.updated",
        payload: nestedLookalikeToolItem,
      },
    },
    {
      kind: "event",
      sequence: 2,
      event: {
        id: "ev-valid-stream-html",
        threadId: threadA,
        runId: "run-1",
        nodeId: null,
        driver: "codex",
        providerInstanceId: "codex",
        occurredAt: date,
        type: "turn-item.updated",
        payload: {
          ...validHtmlRenderItem,
          id: "item-stream-html-render",
          output: {
            htmlRender: {
              attachmentId: streamHtmlRenderAttachmentA,
              title: "Streamed visual",
              height: 400,
            },
          },
        },
      },
    },
  ]);
  await ui.rpcChunk(40);
  await ui.send(reference, 41, "assets.createUrl", {
    resource: { _tag: "attachment", attachmentId: nestedOutputSpoofAttachmentA, mimeType: "text/html", disposition: "inline" },
  });
  assert.equal((await ui.rpcReply(41)).exit._tag, "Failure", "streamed nested lookalike must never be admitted");
  await ui.send(reference, 42, "assets.createUrl", {
    resource: {
      _tag: "attachment",
      attachmentId: streamHtmlRenderAttachmentA,
      fileName: "streamed.html",
      mimeType: "text/html",
      disposition: "inline",
    },
  });
  const streamedHtmlUrl = root + (await ui.rpcReply(42)).exit.value.relativeUrl;
  const streamedHtmlRes = await ui.bridge.readResource(new Request(streamedHtmlUrl));
  assert.equal(streamedHtmlRes.status, 200);
  assert.equal(streamedHtmlRes.headers.get("content-type"), "text/html; charset=utf-8");
  assert.match(streamedHtmlRes.headers.get("content-security-policy") ?? "", /\bsandbox allow-scripts\b/);
  await streamedHtmlRes.body?.cancel();

  // 4. Direct subFrame admission and query allowlist on allowsResourceRequest.
  const childFrame = { url: htmlRenderUrl, parent: ui.frame };
  const grandChildFrame = { url: htmlRenderUrl, parent: childFrame };
  assert.equal(ui.bridge.allowsResourceRequest(htmlRenderUrl, ui.window, childFrame), false);
  assert.equal(ui.bridge.allowsResourceRequest(htmlRenderUrl, ui.window, childFrame, { allowSubFrame: true }), true);
  assert.equal(
    ui.bridge.allowsResourceRequest(forcedDownloadUrl, ui.window, childFrame, { allowSubFrame: true }),
    false,
    "attachment disposition grants must never be admitted in subFrames",
  );
  // Explicitly classified subFrame requests carrying the registered main frame must ALWAYS be rejected
  // (for both forced-download and inline/html_render grants): subFrame requires a verified direct child frame.
  assert.equal(
    ui.bridge.allowsResourceRequest(forcedDownloadUrl, ui.window, ui.frame, { allowSubFrame: true }),
    false,
    "subFrame request carrying registered main frame must be rejected for attachment grants",
  );
  assert.equal(
    ui.bridge.allowsResourceRequest(htmlRenderUrl, ui.window, ui.frame, { allowSubFrame: true }),
    false,
    "subFrame request carrying registered main frame must be rejected even for inline html_render grants",
  );
  assert.equal(
    ui.bridge.allowsResourceRequest(`${htmlRenderUrl}?t3-fullscreen=`, ui.window, childFrame, { allowSubFrame: true }),
    true,
  );
  assert.equal(
    ui.bridge.allowsResourceRequest(`${wsFileUrl}?workspace-revision=rev-1`, ui.window, ui.frame),
    true,
  );
  assert.equal(
    ui.bridge.allowsResourceRequest(`${htmlRenderUrl}?evil=1`, ui.window, childFrame, { allowSubFrame: true }),
    false,
  );
  assert.equal(
    ui.bridge.allowsResourceRequest(htmlRenderUrl, ui.window, grandChildFrame, { allowSubFrame: true }),
    false,
  );
  assert.equal(
    ui.bridge.allowsResourceRequest(htmlRenderUrl, { mainFrame: ui.frame }, childFrame, { allowSubFrame: true }),
    false,
  );
});

test("in-thread workflow reads and stop stay on the bound thread or the local owner's admitted family, refuse traversal and drop registered secrets", { timeout: 15_000 }, async (t) => {
  const childWork = (threadId: string) => ({
    children: [
      {
        conversationId: `${threadId}-conv-1`, role: "worker", prompt: "Summarize the diff",
        extraChild: "must-be-dropped",
        steps: [{
          index: 0, type: "message", status: "completed", text: "Done", extraStep: "must-be-dropped",
          toolCalls: [{ name: "read", input: "{}", extraCall: "must-be-dropped" }],
        }],
        truncated: false,
      },
      { conversationId: "foreign-conv", role: "worker", prompt: "Foreign", steps: null, truncated: false, threadId: "thread-c" },
    ],
  });
  let pushShell: ((values: unknown[]) => void) | null = null;
  let holdChildWork: { entered: ReturnType<typeof deferred<string | number>> } | null = null;
  let holdWorkflowScript: { entered: ReturnType<typeof deferred<string | number>> } | null = null;
  const host = await engine(t, {
    onRpc: (request) => {
      const payload = request.payload as Record<string, unknown>;
      if (request.tag === "orchestration.getNativeChildWork") {
        if (holdChildWork) {
          const active = holdChildWork;
          holdChildWork = null;
          active.entered.resolve(request.id);
          return undefined;
        }
        return childWork(String(payload.threadId));
      }
      if (request.tag === "orchestration.getWorkflowScript") {
        if (holdWorkflowScript) {
          const active = holdWorkflowScript;
          holdWorkflowScript = null;
          active.entered.resolve(request.id);
          return undefined;
        }
        return {
          scriptPath: payload.scriptPath === "workflows/mismatch.ts" ? "/var/tmp/workflows/other.ts" : payload.scriptPath,
          contents: payload.scriptPath === "workflows/leaky.ts" ? `const key = "${token}";` : "export default async function run() {}",
          truncated: false,
        };
      }
      if (request.tag === "orchestration.stopWorkflow") return null;
      return undefined;
    },
    onSubscribe: (request, push) => {
      if (request.tag === "orchestration.subscribeShell") {
        pushShell = push;
        return true;
      }
      return false;
    },
  });
  const forwarded = (tag: string) => host.requests.filter((request) => request.tag === tag).map((request) => request.payload);

  const owner = harness(t, host.lease, async () => ({ sequence: 1 }), undefined, { localOwner: true });
  const ownerReg = await owner.register();
  const shell = await owner.httpJson(ownerReg.reference, "/api/orchestration/shell") as { threads: Array<{ id: string }> };
  assert.deepEqual(shell.threads.map((row) => row.id), [threadA, "child-b"], "local owner admits its subagent family");
  await owner.open(ownerReg.reference);

  let id = 1;
  const call = async (tag: string, payload: unknown) => {
    const reqId = id++;
    await owner.send(ownerReg.reference, reqId, tag, payload);
    return (await owner.rpcReply(reqId)).exit as { _tag: string; value?: any };
  };

  const own = await call("orchestration.getNativeChildWork", { threadId: threadA, extra: "dropped" });
  assert.equal(own._tag, "Success");
  decodeUnknownSync(OrchestrationV2GetNativeChildWorkResult)(own.value);
  assert.deepEqual(own.value.children.map((child: { conversationId: string }) => child.conversationId), [`${threadA}-conv-1`]);
  assert.equal("extraChild" in own.value.children[0], false, "undeclared child fields must be stripped");
  assert.equal("extraStep" in own.value.children[0].steps[0], false, "undeclared step fields must be stripped");
  assert.equal("extraCall" in own.value.children[0].steps[0].toolCalls[0], false, "undeclared toolCall fields must be stripped");
  const family = await call("orchestration.getNativeChildWork", { threadId: "child-b" });
  assert.equal(family._tag, "Success");
  assert.equal(family.value.children.length, 1);
  for (const foreign of ["thread-c", "thread-b", "", 7]) {
    assert.equal((await call("orchestration.getNativeChildWork", { threadId: foreign }))._tag, "Failure", String(foreign));
  }
  assert.deepEqual(forwarded("orchestration.getNativeChildWork"), [{ threadId: threadA }, { threadId: "child-b" }]);

  const script = await call("orchestration.getWorkflowScript", { threadId: threadA, scriptPath: "workflows/build.ts" });
  assert.equal(script._tag, "Success");
  decodeUnknownSync(OrchestrationV2GetWorkflowScriptResult)(script.value);
  assert.deepEqual(script.value, { scriptPath: "workflows/build.ts", contents: "export default async function run() {}", truncated: false });
  for (const scriptPath of [
    "../secrets.ts", "workflows/../../etc/passwd", "workflows/..", "/etc/passwd", "C:/Windows/win.ini",
    "workflows\\build.ts", " workflows/build.ts", "workflows/build.ts\n", "", 42,
  ]) {
    assert.equal((await call("orchestration.getWorkflowScript", { threadId: threadA, scriptPath }))._tag, "Failure", String(scriptPath));
  }
  assert.equal((await call("orchestration.getWorkflowScript", { threadId: "thread-c", scriptPath: "workflows/build.ts" }))._tag, "Failure");
  const mismatched = await call("orchestration.getWorkflowScript", { threadId: threadA, scriptPath: "workflows/mismatch.ts" });
  assert.equal(mismatched._tag, "Failure", "mismatched or host-absolute scriptPath reply must fail closed");
  const leaky = await call("orchestration.getWorkflowScript", { threadId: threadA, scriptPath: "workflows/leaky.ts" });
  assert.equal(leaky._tag, "Failure", "a script carrying a registered secret is refused, never forwarded");
  assert.deepEqual(forwarded("orchestration.getWorkflowScript"), [
    { threadId: threadA, scriptPath: "workflows/build.ts" },
    { threadId: threadA, scriptPath: "workflows/mismatch.ts" },
    { threadId: threadA, scriptPath: "workflows/leaky.ts" },
  ]);

  const stopped = await call("orchestration.stopWorkflow", { threadId: "child-b", subagentId: "node-1", force: true });
  assert.equal(stopped._tag, "Success");
  assert.equal(stopped.value, null);
  for (const [threadId, subagentId] of [["thread-c", "node-1"], [threadA, "../node"], [threadA, ""]]) {
    assert.equal((await call("orchestration.stopWorkflow", { threadId, subagentId }))._tag, "Failure", `${threadId}/${subagentId}`);
  }
  assert.deepEqual(forwarded("orchestration.stopWorkflow"), [{ threadId: "child-b", subagentId: "node-1" }]);

  // Evicting child-b from the family while reads are in flight must fail closed on reply.
  const subId = id++;
  await owner.send(ownerReg.reference, subId, "orchestration.subscribeShell", {});
  const childWorkHold = { entered: deferred<string | number>() };
  const scriptHold = { entered: deferred<string | number>() };
  holdChildWork = childWorkHold;
  holdWorkflowScript = scriptHold;
  const inflightChildWorkId = id++;
  const inflightScriptId = id++;
  await owner.send(ownerReg.reference, inflightChildWorkId, "orchestration.getNativeChildWork", { threadId: "child-b" });
  await owner.send(ownerReg.reference, inflightScriptId, "orchestration.getWorkflowScript", { threadId: "child-b", scriptPath: "workflows/build.ts" });
  const heldChildWorkReqId = await childWorkHold.entered.promise;
  const heldScriptReqId = await scriptHold.entered.promise;
  pushShell?.([{ kind: "thread.removed", location: "active", threadId: "child-b" }]);
  await owner.rpcChunk(subId, 0);
  host.sendRaw({ _tag: "Exit", requestId: heldChildWorkReqId, exit: { _tag: "Success", value: childWork("child-b") } });
  host.sendRaw({
    _tag: "Exit",
    requestId: heldScriptReqId,
    exit: { _tag: "Success", value: { scriptPath: "workflows/build.ts", contents: "secret-after-eviction", truncated: false } },
  });
  assert.equal((await owner.rpcReply(inflightChildWorkId)).exit._tag, "Failure", "evicted family child work reply must fail closed");
  assert.equal((await owner.rpcReply(inflightScriptId)).exit._tag, "Failure", "evicted family workflow script reply must fail closed");
  assert.equal(JSON.stringify(owner.events).includes("secret-after-eviction"), false);
  noSecrets(owner.events);

  // A seat that is not the local owner reaches only its own thread, and a viewer cannot stop.
  const remoteHost = await engine(t, { onRpc: (request) => request.tag === "orchestration.getNativeChildWork" ? childWork(threadA) : null });
  const remote = harness(t, remoteHost.lease, async () => ({ sequence: 1 }));
  const remoteReg = await remote.register();
  await remote.httpJson(remoteReg.reference, "/api/orchestration/shell");
  await remote.open(remoteReg.reference);
  await remote.send(remoteReg.reference, 1, "orchestration.getNativeChildWork", { threadId: "child-b" });
  assert.equal((await remote.rpcReply(1)).exit._tag, "Failure");
  await remote.send(remoteReg.reference, 2, "orchestration.getNativeChildWork", { threadId: threadA });
  assert.equal((await remote.rpcReply(2)).exit._tag, "Success");
  await remote.send(remoteReg.reference, 3, "orchestration.stopWorkflow", { threadId: threadA, subagentId: "node-1" });
  assert.equal((await remote.rpcReply(3)).exit._tag, "Success");

  const viewerHost = await engine(t, { onRpc: () => null });
  const viewer = harness(t, viewerHost.lease);
  const viewerReg = await viewer.register();
  await viewer.open(viewerReg.reference);
  await viewer.send(viewerReg.reference, 1, "orchestration.stopWorkflow", { threadId: threadA, subagentId: "node-1" });
  assert.equal((await viewer.rpcReply(1)).exit._tag, "Failure");
  assert.deepEqual(viewerHost.requests.filter((request) => request.tag === "orchestration.stopWorkflow"), []);
});

test("child-targeted stopWorkflow fails closed with zero engine sends while a queued removal or family shrink is delayed on familyTail", { timeout: 15_000 }, async (t) => {
  let pushShell: ((values: unknown[]) => void) | null = null;
  const shellSubscribed = deferred();
  let holdFamilyReply: { entered: ReturnType<typeof deferred<string | number>> } | null = null;
  const host = await engine(t, {
    onRpc: (request) => {
      if (request.tag === "orchestration.getThreadFamily") {
        if (holdFamilyReply) {
          const active = holdFamilyReply;
          holdFamilyReply = null;
          active.entered.resolve(request.id);
          return undefined;
        }
        return { snapshotSequence: 2, threads: [] };
      }
      if (request.tag === "orchestration.stopWorkflow") return null;
      return undefined;
    },
    onSubscribe: (request, push) => {
      if (request.tag === "orchestration.subscribeShell") {
        pushShell = push;
        shellSubscribed.resolve();
        return true;
      }
      return false;
    },
  });

  const scope: StockBinding = {
    ownerId: "owner", workspaceId: "workspace-a", seatId: "seat-a", projectId: "project-a", threadId: threadA,
    engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "binding-a", epoch: 1,
    role: "owner", canWrite: true, localOwner: true, runtimeCeiling: "approval-required", provider: "codex",
  };
  const context = (): PinnedAccountContext => ({
    userId: "owner", loginId: "login-a", workspaceId: "workspace-a", viewGeneration: 1, isCurrent: () => true,
  });
  const frame = { url: root + "/index.html" };
  const window = { mainFrame: frame, send() {} };
  const sender = { sender: window, senderFrame: frame };
  const events: StockSocketEvent[] = [];
  const listeners = new Set<(_event: unknown, data: unknown) => void>();
  let authHold: { entered: ReturnType<typeof deferred>; release: ReturnType<typeof deferred> } | null = null;

  const bridge = new StockEngineBridge({
    getWindow: () => window,
    getContext: context,
    getLease: () => host.lease,
    origins: new Set([root]),
    resolveBinding: async (_pinned, thread) => {
      if (authHold) {
        const active = authHold;
        authHold = null;
        active.entered.resolve();
        await active.release.promise;
      }
      return scope.threadId === thread ? scope : null;
    },
    watchBinding: async () => {},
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
    on: (channel, listener) => { assert.equal(channel, DESKTOP_STOCK_EVENT); listeners.add(listener); },
    removeListener: (_channel, listener) => { listeners.delete(listener); },
  });

  const waitEvent = (predicate: (event: StockSocketEvent) => boolean) => {
    const existing = events.find(predicate);
    if (existing) return Promise.resolve(existing);
    const ready = deferred<StockSocketEvent>();
    const remove = ipc.onEvent((value) => {
      const ev = value as StockSocketEvent;
      if (predicate(ev)) { remove(); ready.resolve(ev); }
    });
    return ready.promise;
  };
  const openSock = async (reference: string, socketId: string) => {
    const res = await ipc.open({
      reference, id: socketId, path: "ws", headers: [["authorization", `Bearer commonswarm-managed:${reference}`]],
    }) as { ok: boolean };
    assert.equal(res.ok, true);
    await waitEvent((ev) => ev.id === socketId && ev.kind === "open");
  };
  const sendRpc = async (reference: string, socketId: string, reqId: number, tag: string, payload: unknown) => {
    const res = await ipc.send({
      reference, id: socketId, frame: JSON.stringify({ _tag: "Request", id: String(reqId), tag, payload }),
    }) as { ok: boolean };
    assert.equal(res.ok, true);
  };
  const waitExit = async (socketId: string, reqId: number) => {
    const ev = await waitEvent((candidate) => {
      if (candidate.id !== socketId || candidate.kind !== "message" || !candidate.frame) return false;
      const parsed = JSON.parse(candidate.frame) as { _tag?: string; requestId?: string };
      return parsed._tag === "Exit" && parsed.requestId === String(reqId);
    });
    return JSON.parse(ev.frame!) as { exit: { _tag: string; value?: unknown } };
  };

  const reg = await ipc.register({ threadId: threadA, seatId: "seat-a" }) as { ok: boolean; data: { reference: string } };
  assert.equal(reg.ok, true);
  const reference = reg.data.reference;

  // Admit [threadA, "child-b"] into r.familyThreadIds.
  const shellRes = await ipc.http({ reference, id: "shell-1", segments: ["api", "orchestration", "shell"], method: "GET" }) as {
    ok: boolean; data: { body: string };
  };
  assert.equal(shellRes.ok, true);
  assert.deepEqual(
    (JSON.parse(shellRes.data.body) as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA, "child-b"],
  );

  await openSock(reference, "sock-1");
  await openSock(reference, "sock-2");
  await sendRpc(reference, "sock-1", 1, "orchestration.subscribeShell", {});
  await shellSubscribed.promise;
  assert.ok(pushShell, "subscribeShell must reach engine before pushing thread.removed");

  // 1. Delay receive() authorization of thread.removed on sock-1; stopWorkflow on sock-2 and sock-1
  // must fail closed with zero engine sends while the removal is unresolved.
  const removalHold = { entered: deferred(), release: deferred() };
  authHold = removalHold;
  pushShell([{ kind: "thread.removed", location: "active", threadId: "child-b" }]);
  await removalHold.entered.promise;

  await sendRpc(reference, "sock-2", 2, "orchestration.stopWorkflow", { threadId: "child-b", subagentId: "node-1" });
  assert.equal((await waitExit("sock-2", 2)).exit._tag, "Failure", "sock-2 stopWorkflow must fail closed during delayed removal");
  await sendRpc(reference, "sock-1", 3, "orchestration.stopWorkflow", { threadId: "child-b", subagentId: "node-1" });
  assert.equal((await waitExit("sock-1", 3)).exit._tag, "Failure", "sock-1 stopWorkflow must fail closed during delayed removal");
  assert.deepEqual(host.requests.filter((request) => request.tag === "orchestration.stopWorkflow"), []);

  // Release the delayed removal and confirm post-removal stopWorkflow also stays blocked.
  removalHold.release.resolve();
  await waitEvent((candidate) => {
    if (candidate.id !== "sock-1" || candidate.kind !== "message" || !candidate.frame) return false;
    const parsed = JSON.parse(candidate.frame) as { _tag?: string; requestId?: string };
    return parsed._tag === "Chunk" && parsed.requestId === "1";
  });
  await sendRpc(reference, "sock-2", 4, "orchestration.stopWorkflow", { threadId: "child-b", subagentId: "node-1" });
  assert.equal((await waitExit("sock-2", 4)).exit._tag, "Failure");
  assert.deepEqual(host.requests.filter((request) => request.tag === "orchestration.stopWorkflow"), []);

  // 2. Re-admit child-b, then queue a getThreadFamily shrink on sock-2 whose receive() auth is delayed.
  // A concurrent stopWorkflow on sock-1 must serialize behind familyTail and fail closed with zero sends.
  const shellRes2 = await ipc.http({ reference, id: "shell-2", segments: ["api", "orchestration", "shell"], method: "GET" }) as {
    ok: boolean; data: { body: string };
  };
  assert.equal(shellRes2.ok, true);
  assert.deepEqual(
    (JSON.parse(shellRes2.data.body) as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA, "child-b"],
  );

  const familyHold = { entered: deferred<string | number>() };
  holdFamilyReply = familyHold;
  await sendRpc(reference, "sock-2", 5, "orchestration.getThreadFamily", { threadId: threadA });
  const familyReqId = await familyHold.entered.promise;

  const shrinkHold = { entered: deferred(), release: deferred() };
  authHold = shrinkHold;
  host.sendRaw({
    _tag: "Exit",
    requestId: familyReqId,
    exit: {
      _tag: "Success",
      value: {
        snapshotSequence: 3,
        threads: [
          {
            id: threadA, projectId: "project-a", title: "Root", createdBy: "user", creationSource: "web",
            providerInstanceId: "codex", modelSelection: { instanceId: "codex", model: "gpt-5.4" },
            runtimeMode: "approval-required", interactionMode: "default", branch: null, worktreePath: null,
            activeProviderThreadId: null, latestRunId: null, activeRunId: null, status: "idle",
            latestUserMessageAt: null, hasActionableProposedPlan: false, providerInstanceHistory: [],
            itemCount: 0, visibleItemCount: 0, createdAt: date, updatedAt: date, archivedAt: null,
            settledOverride: null, settledAt: null, lastVisitedAt: date, deletedAt: null,
          },
        ],
      },
    },
  });
  await shrinkHold.entered.promise;

  const stopPromise = sendRpc(reference, "sock-1", 6, "orchestration.stopWorkflow", { threadId: "child-b", subagentId: "node-1" });
  await new Promise((resolve) => setTimeout(resolve, 25));
  assert.deepEqual(
    host.requests.filter((request) => request.tag === "orchestration.stopWorkflow"),
    [],
    "stopWorkflow must not reach the engine while family shrink is delayed on familyTail",
  );
  // Release the delayed getThreadFamily shrink so familyTail drains cleanly into root-only membership.
  shrinkHold.release.resolve();
  assert.equal((await waitExit("sock-2", 5)).exit._tag, "Success");
  await stopPromise;
  assert.equal((await waitExit("sock-1", 6)).exit._tag, "Failure", "sock-1 stopWorkflow must observe shrunk family on familyTail");
  assert.deepEqual(host.requests.filter((request) => request.tag === "orchestration.stopWorkflow"), []);
});

test("queued child stopWorkflow forces bypassCache authorize inside familyTail and blocks engine sends after role downgrade with a warm owner cache", { timeout: 15_000 }, async (t) => {
  let holdFamilyReply: { entered: ReturnType<typeof deferred<string | number>> } | null = null;
  const rootRow = {
    id: threadA, projectId: "project-a", title: "Root", createdBy: "user", creationSource: "web",
    providerInstanceId: "codex", modelSelection: { instanceId: "codex", model: "gpt-5.4" },
    runtimeMode: "approval-required", interactionMode: "default", branch: null, worktreePath: null,
    activeProviderThreadId: null, latestRunId: null, activeRunId: null, status: "idle",
    latestUserMessageAt: null, hasActionableProposedPlan: false, providerInstanceHistory: [],
    itemCount: 0, visibleItemCount: 0, createdAt: date, updatedAt: date, archivedAt: null,
    settledOverride: null, settledAt: null, lastVisitedAt: date, deletedAt: null,
  };
  const childRow = { ...rootRow, id: "child-b", title: "Child B", parentThreadId: threadA };
  const host = await engine(t, {
    onRpc: (request) => {
      if (request.tag === "orchestration.getThreadFamily") {
        if (holdFamilyReply) {
          const active = holdFamilyReply;
          holdFamilyReply = null;
          active.entered.resolve(request.id);
          return undefined;
        }
        return { snapshotSequence: 2, threads: [rootRow, childRow] };
      }
      if (request.tag === "orchestration.stopWorkflow") return null;
      return undefined;
    },
  });

  const cachedOwnerScope: StockBinding = {
    ownerId: "owner", workspaceId: "workspace-a", seatId: "seat-a", projectId: "project-a", threadId: threadA,
    engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "binding-a", epoch: 1,
    role: "owner", canWrite: true, localOwner: true, runtimeCeiling: "approval-required", provider: "codex",
  };
  let liveScope: StockBinding = cachedOwnerScope;
  const context = (): PinnedAccountContext => ({
    userId: "owner", loginId: "login-a", workspaceId: "workspace-a", viewGeneration: 1, isCurrent: () => true,
  });
  const frame = { url: root + "/index.html" };
  const window = { mainFrame: frame, send() {} };
  const sender = { sender: window, senderFrame: frame };
  const events: StockSocketEvent[] = [];
  const listeners = new Set<(_event: unknown, data: unknown) => void>();
  let authHold: { entered: ReturnType<typeof deferred>; release: ReturnType<typeof deferred> } | null = null;
  let bypassCacheCallsAfterDowngrade = 0;
  let downgraded = false;

  const bridge = new StockEngineBridge({
    getWindow: () => window,
    getContext: context,
    getLease: () => host.lease,
    origins: new Set([root]),
    resolveBinding: async (_pinned, thread, _signal, options) => {
      if (authHold && !options?.bypassCache) {
        const active = authHold;
        authHold = null;
        active.entered.resolve();
        await active.release.promise;
      }
      if (thread !== threadA) return null;
      if (options?.bypassCache) {
        if (downgraded) bypassCacheCallsAfterDowngrade++;
        return liveScope;
      }
      // Warm cache continues returning the stale owner binding unless bypassCache is requested.
      return cachedOwnerScope;
    },
    watchBinding: async () => {},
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
    on: (channel, listener) => { assert.equal(channel, DESKTOP_STOCK_EVENT); listeners.add(listener); },
    removeListener: (_channel, listener) => { listeners.delete(listener); },
  });

  const waitEvent = (predicate: (event: StockSocketEvent) => boolean) => {
    const existing = events.find(predicate);
    if (existing) return Promise.resolve(existing);
    const ready = deferred<StockSocketEvent>();
    const remove = ipc.onEvent((value) => {
      const ev = value as StockSocketEvent;
      if (predicate(ev)) { remove(); ready.resolve(ev); }
    });
    return ready.promise;
  };
  const openSock = async (reference: string, socketId: string) => {
    const res = await ipc.open({
      reference, id: socketId, path: "ws", headers: [["authorization", `Bearer commonswarm-managed:${reference}`]],
    }) as { ok: boolean };
    assert.equal(res.ok, true);
    await waitEvent((ev) => ev.id === socketId && ev.kind === "open");
  };
  const sendRpc = (reference: string, socketId: string, reqId: number, tag: string, payload: unknown) =>
    ipc.send({
      reference, id: socketId, frame: JSON.stringify({ _tag: "Request", id: String(reqId), tag, payload }),
    }) as Promise<{ ok: boolean }>;

  const reg = await ipc.register({ threadId: threadA, seatId: "seat-a" }) as { ok: boolean; data: { reference: string } };
  assert.equal(reg.ok, true);
  const reference = reg.data.reference;

  // Admit [threadA, "child-b"] into r.familyThreadIds.
  const shellRes = await ipc.http({ reference, id: "shell-1", segments: ["api", "orchestration", "shell"], method: "GET" }) as {
    ok: boolean; data: { body: string };
  };
  assert.equal(shellRes.ok, true);
  assert.deepEqual(
    (JSON.parse(shellRes.data.body) as { threads: Array<{ id: string }> }).threads.map((row) => row.id),
    [threadA, "child-b"],
  );

  await openSock(reference, "sock-1");
  await openSock(reference, "sock-2");

  // Hold a familyTail getThreadFamily reply (which STILL keeps child-b admitted) inside receive() auth.
  const familyHold = { entered: deferred<string | number>() };
  holdFamilyReply = familyHold;
  assert.equal((await sendRpc(reference, "sock-2", 1, "orchestration.getThreadFamily", { threadId: threadA })).ok, true);
  const familyReqId = await familyHold.entered.promise;

  const receiveHold = { entered: deferred(), release: deferred() };
  authHold = receiveHold;
  host.sendRaw({
    _tag: "Exit",
    requestId: familyReqId,
    exit: { _tag: "Success", value: { snapshotSequence: 3, threads: [rootRow, childRow] } },
  });
  await receiveHold.entered.promise;

  // Queue stopWorkflow while liveScope is still owner (so initial send() write check passes),
  // then downgrade liveScope to viewer while stopWorkflow waits on familyTail (warm cache stays owner).
  const stopPromise = sendRpc(reference, "sock-1", 2, "orchestration.stopWorkflow", { threadId: "child-b", subagentId: "node-1" });
  await new Promise((resolve) => setTimeout(resolve, 25));
  liveScope = { ...cachedOwnerScope, role: "viewer", canWrite: false };
  downgraded = true;

  receiveHold.release.resolve();
  const stopResult = await stopPromise;
  assert.equal(stopResult.ok, false, "in-lane bypassCache authorize must catch role downgrade despite warm owner cache");
  assert.ok(bypassCacheCallsAfterDowngrade >= 1, "in-lane authorize must pass bypassCache=true for writeRpc");
  assert.deepEqual(
    host.requests.filter((request) => request.tag === "orchestration.stopWorkflow"),
    [],
    "zero stopWorkflow requests may reach the engine after role downgrade",
  );
});

const ITEM_10A_CALLS: ReadonlyArray<readonly [string, unknown]> = [
  ["server.getUsageSummary", { sinceDay: "2026-12-01", untilDay: "2026-12-10", timeZone: "UTC" }],
  ["server.getHostResources", {}],
  ["server.getProcessDiagnostics", {}],
  ["server.getProcessResourceHistory", { windowMs: 3_600_000, bucketMs: 60_000 }],
  ["server.getResourceTelemetryHistory", { windowMs: 3_600_000, bucketMs: 60_000 }],
  ["server.getTraceDiagnostics", {}],
  ["server.refreshUsageRates", {}],
  ["server.retryResourceTelemetry", {}],
  ["server.signalProcess", { pid: 4200, startTimeMs: 2000, signal: "SIGINT" }],
  ["server.runStorageCleanup", {}],
  ["server.reclaimDatabaseSpace", {}],
  ["subscribeResourceTelemetry", {}],
  ["server.getDatabaseStorage", {}],
  ["server.getStorageCleanupReport", {}],
];
const ITEM_10A_TAGS = new Set(ITEM_10A_CALLS.map(([tag]) => tag));
const ITEM_10A_LOCAL_OWNER_WRITES_AND_STREAMS = ITEM_10A_CALLS.filter(([tag]) =>
  tag === "server.refreshUsageRates" || tag === "server.retryResourceTelemetry" || tag === "server.signalProcess" ||
  tag === "server.runStorageCleanup" || tag === "server.reclaimDatabaseSpace" || tag === "subscribeResourceTelemetry" ||
  tag === "server.getDatabaseStorage" || tag === "server.getStorageCleanupReport");
const ITEM_10A_ENGINE_SCOPES = [
  "orchestration:read", "orchestration:operate", "settings:write", "diagnostics:read", "environment:maintain",
];

test("a remote stock session never receives diagnostics or maintain scopes and every Item 10A call fails closed with zero engine sends", { timeout: 15_000 }, async (t) => {
  const host = await engine(t, { permissions: ITEM_10A_ENGINE_SCOPES });
  const remote = remoteSession(t, host.lease);
  await remote.register();
  const session = JSON.parse(await remote.http("/api/auth/session")) as { permissions: string[]; scopes: string[] };
  for (const scope of ["diagnostics:read", "environment:maintain", "settings:write"]) {
    assert.equal(session.permissions.includes(scope), false, scope);
    assert.equal(session.scopes.includes(scope), false, scope);
  }
  await remote.open();
  for (const [index, [tag, payload]] of ITEM_10A_CALLS.entries()) {
    const id = 1 + index;
    await remote.rpc(id, tag, payload);
    assert.deepEqual((await remote.reply(id)).exit, genericFailure, tag);
  }
  assert.deepEqual(host.requests.filter((request) => ITEM_10A_TAGS.has(request.tag)), [],
    "no Item 10A call reaches the engine from a relayed session");
});

test("a writable owner that is not the local owner gets no Item 10A scope or call", { timeout: 15_000 }, async (t) => {
  const host = await engine(t, { permissions: ITEM_10A_ENGINE_SCOPES });
  const ui = harness(t, host.lease, undefined, {
    authorizeSettings: async () => ({ allowedProviders: ["codex"] }),
  }, { localOwner: false, allowedProviders: ["codex"] });
  const { reference } = await ui.register();
  const session = await ui.httpJson(reference, "/api/auth/session");
  const permissions = session.permissions as string[];
  assert.equal(permissions.includes("diagnostics:read"), false);
  assert.equal(permissions.includes("environment:maintain"), false);
  await ui.open(reference);
  for (const [index, [tag, payload]] of ITEM_10A_CALLS.entries()) {
    const id = 1 + index;
    await ui.send(reference, id, tag, payload);
    assert.deepEqual((await ui.rpcReply(id)).exit, genericFailure, tag);
  }
  assert.deepEqual(host.requests.filter((request) => ITEM_10A_TAGS.has(request.tag)), []);
});

test("a thread-scoped local owner reads diagnostics with rebuilt input, but maintenance needs provider setup admission", { timeout: 15_000 }, async (t) => {
  const hostResources = { readAt: date, logicalCpuCount: 8, totalMemoryBytes: 17_179_869_184, freeMemoryBytes: 1_073_741_824 };
  const host = await engine(t, {
    permissions: ITEM_10A_ENGINE_SCOPES,
    onRpc: (request) => request.tag === "server.getHostResources" ? hostResources : undefined,
  });
  // No providerSetup port: this is a local owner, but not a Desktop-admitted one.
  const ui = harness(t, host.lease, undefined, {
    authorizeSettings: async () => ({ allowedProviders: ["codex"] }),
  }, { localOwner: true, allowedProviders: ["codex"] });
  const { reference } = await ui.register();
  const permissions = (await ui.httpJson(reference, "/api/auth/session")).permissions as string[];
  assert.equal(permissions.includes("diagnostics:read"), true, "the local owner reads diagnostics");
  assert.equal(permissions.includes("environment:maintain"), false, "maintain needs provider setup admission");
  await ui.open(reference);

  await ui.send(reference, 1, "server.getHostResources", { extra: "dropped" });
  const resources = await ui.rpcReply(1);
  assert.equal(resources.exit._tag, "Success");
  assert.deepEqual(resources.exit.value, hostResources);
  assert.deepEqual(host.requests.find((request) => request.tag === "server.getHostResources")?.payload, {});

  const before = host.requests.length;
  let id = 10;
  for (const payload of [
    { sinceDay: "2026-12-10", untilDay: "2026-12-01", timeZone: "UTC" },
    { sinceDay: "2026-02-30", untilDay: "2026-03-01", timeZone: "UTC" },
    { sinceDay: "2026-12-01", untilDay: "2026-12-10" },
    { sinceDay: "2026-12-01", untilDay: "2026-12-10", timeZone: "UTC", resolution: "minute" },
  ]) {
    await ui.send(reference, ++id, "server.getUsageSummary", payload);
    assert.deepEqual((await ui.rpcReply(id)).exit, genericFailure, JSON.stringify(payload));
  }
  for (const [tag, payload] of ITEM_10A_LOCAL_OWNER_WRITES_AND_STREAMS) {
    await ui.send(reference, ++id, tag, payload);
    assert.deepEqual((await ui.rpcReply(id)).exit, genericFailure, tag);
  }
  assert.equal(host.requests.length, before, "refused calls never reach the engine");
});

test("a non-local-owner config stream drops the usage and host pressure flags and events", { timeout: 15_000 }, async (t) => {
  const host = await engine(t, { permissions: ITEM_10A_ENGINE_SCOPES });
  const ui = harness(t, host.lease, undefined, {
    authorizeSettings: async () => ({ allowedProviders: ["codex"] }),
  }, { localOwner: false, allowedProviders: ["codex"] });
  const { reference } = await ui.register();
  await ui.open(reference);
  await ui.send(reference, 1, "subscribeServerConfig", { usageLimitSources: true, hostPressure: true });
  await host.send("1", [
    { version: 1, type: "usageLimitSourcesUpdated", payload: { sources: [{ id: "hub-1", kind: "cliproxy", label: "Hub", checkedAt: date, accounts: [] }] } },
    { version: 1, type: "hostPressureUpdated", payload: {
      memory: "severe", cpu: "none", io: "none", disk: "none", diskFreeBytes: null, heaviestAgents: [],
    } },
    { version: 1, type: "discoveryUpdated", payload: { availableEditors: ["code"] } },
  ]);
  const chunk = await ui.rpcChunk(1);
  assert.deepEqual(chunk.values, [{ version: 1, type: "discoveryUpdated", payload: { availableEditors: [] } }]);
  assert.deepEqual(host.requests.find((request) => request.tag === "subscribeServerConfig")?.payload, {});
});

test("the local owner writes into, reads, merges back and forks a recorded side chat while forged, subagent, relayed and viewer writes and reads reach nothing", { timeout: 15_000 }, async (t) => {
  const prefix = "thread:project:11111111-1111-4111-8111-111111111111:";
  const sideChat = prefix + "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const newSideChat = prefix + "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const subagent = prefix + "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
  const forged = prefix + "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
  const refusedTarget = prefix + "ffffffff-ffff-4fff-8fff-ffffffffffff";
  const sideLineage = { parentThreadId: threadA, rootThreadId: threadA, relationshipToParent: "fork", sideChat: true };
  const familyRow = (id: string, title: string, lineage: Record<string, unknown> | null) => ({
    ...threadDefaults, id, projectId: "project-a", title, ...(lineage ? { lineage } : {}),
  });
  const familyRows: Array<Record<string, unknown>> = [
    familyRow(threadA, "Authorized root", null),
    familyRow(sideChat, "Side chat", sideLineage),
    familyRow(forged, "Unrecorded side chat", sideLineage),
    familyRow(subagent, "Subagent", { parentThreadId: threadA, rootThreadId: threadA, relationshipToParent: "subagent" }),
  ];
  // A side chat's own rows, beside rows of the bound thread, a subagent and a forged side chat the engine
  // might mix in. Attachment ids carry their thread's segment, as the engine writes them.
  const segmentOf = (threadId: string) => threadId.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/-+/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "").slice(0, 80).replace(/[-_]+$/g, "");
  const attachmentOf = (threadId: string) => `${segmentOf(threadId)}-12345678-1234-1234-1234-123456789abc`;
  const sideRow = (threadId: string, text: string) => ({
    ...creation, id: `${threadId.slice(-4)}-msg`, threadId, text, runId: null, nodeId: null, role: "assistant",
    streaming: false, createdAt: date, updatedAt: date,
    attachments: [{ id: attachmentOf(threadId), type: "image", name: "asset.png", mimeType: "image/png", sizeBytes: 8 }],
  });
  const sideItem = (row: ReturnType<typeof sideRow>, ordinal: number) => ({
    ...row, type: "assistant_message", messageId: row.id, ordinal, status: "completed", title: null,
    startedAt: null, completedAt: date,
  });
  const mixedRows = [
    sideRow(sideChat, "Side chat body"), sideRow(threadA, "Bound thread body"), sideRow(subagent, "Subagent body"),
    sideRow(forged, "Forged side chat body"),
  ];
  const sideProjection = {
    thread: familyRow(sideChat, "Side chat", sideLineage), updatedAt: date, messages: mixedRows,
    turnItems: mixedRows.map((row, position) => sideItem(row, position)),
    visibleTurnItems: mixedRows.map((row, position) => ({
      position, sourceThreadId: row.threadId, visibility: "local", sourceItemId: row.id, item: sideItem(row, position),
    })),
  };
  const sidePath = "/api/orchestration/threads/" + encodeURIComponent(sideChat);
  const host = await engine(t, {
    onHttp: (path) => {
      if (!path.includes(encodeURIComponent(sideChat))) return undefined;
      return path.endsWith("/history")
        ? { items: sideProjection.visibleTurnItems, nextCursor: null, hasMoreHistory: false }
        : { snapshotSequence: 9, projection: sideProjection, hasMoreHistory: true, historyCursor: "side-cursor" };
    },
    onRpc: (request) => {
      if (request.tag === "orchestration.getThreadFamily") return { snapshotSequence: 5, threads: familyRows };
      if (request.tag === "orchestration.getTurnItem") {
        const input = request.payload as { threadId: string; itemId: string };
        // "held-item" gets no answer here; the test sends it after the side chat leaves the list.
        if (input.itemId === "held-item") return undefined;
        // "foreign-item" answers with a bound thread row, which a side chat read must drop.
        const row = input.itemId === "foreign-item" ? mixedRows[1]! : mixedRows[0]!;
        return { item: sideItem(row, 0) };
      }
      return undefined;
    },
  });
  // The broker's record: a fork it accepts adds its target, a refused one adds nothing.
  const recorded = new Set([sideChat]);
  let refuseFork = false;
  const commands: Array<{ scope: StockBinding; command: Record<string, unknown> }> = [];
  const owner = harness(t, host.lease, async (scope, command) => {
    if (command.type === "thread.fork") {
      if (refuseFork) throw new Error("refused by the broker");
      recorded.add(String(command.targetThreadId));
    }
    commands.push({ scope, command });
    return { sequence: commands.length };
  }, { listSideChats: async () => [...recorded] }, { localOwner: true, allowedProviders: ["codex"] });
  const reg = await owner.register();
  await owner.open(reg.reference);
  const familyIds = async (id: number) => {
    await owner.send(reg.reference, id, "orchestration.getThreadFamily", { threadId: threadA });
    const reply = await owner.rpcReply(id);
    assert.equal(reply.exit._tag, "Success");
    return (reply.exit.value as { threads: Array<{ id: string; lineage?: Record<string, unknown> }> }).threads;
  };
  const dispatch = async (id: number, payload: Record<string, unknown>) => {
    await owner.send(reg.reference, id, "orchestration.dispatchCommand", payload);
    return (await owner.rpcReply(id)).exit._tag as string;
  };
  const message = (threadId: string, n: number) => ({
    type: "message.dispatch", commandId: `cmd-msg-${n}`, threadId, messageId: `msg-${n}`, text: "hello side chat",
    attachments: [], dispatchMode: { type: "start_immediately" },
  });

  const family = await familyIds(1);
  assert.deepEqual(family.map((row) => row.id), [threadA, sideChat, subagent]);
  assert.deepEqual(family[1]?.lineage, sideLineage);
  assert.equal(family[2]?.lineage?.relationshipToParent, "subagent");

  // The six side chat writes name the side chat; the bound seat still authorizes them.
  assert.equal(await dispatch(2, message(sideChat, 2)), "Success");
  assert.equal(commands.at(-1)?.command.threadId, sideChat);
  assert.equal(commands.at(-1)?.scope.threadId, threadA);
  assert.equal(await dispatch(3, { type: "run.interrupt", commandId: "cmd-int-3", threadId: sideChat, runId: "run-side-1" }),
    "Success");
  assert.deepEqual(commands.at(-1)?.command, {
    type: "run.interrupt", commandId: "cmd-int-3", threadId: sideChat, runId: "run-side-1", holdQueue: true,
  });
  const writes = commands.length;
  // Any other command into a side chat, any write into a subagent or an unrecorded side chat, stays closed.
  assert.equal(await dispatch(4, { type: "thread.metadata.update", commandId: "cmd-4", threadId: sideChat, title: "x" }),
    "Failure");
  // The composer's mode reaches the side chat clamped to the seat's ceiling, as on the bound thread.
  assert.equal(await dispatch(5, { type: "thread.runtime-mode.set", commandId: "cmd-5", threadId: sideChat,
    runtimeMode: "full-access" }), "Success");
  assert.deepEqual(commands.at(-1)?.command, {
    type: "thread.runtime-mode.set", commandId: "cmd-5", threadId: sideChat, runtimeMode: "approval-required",
  });
  // Delete takes only the plain form or onlyIfUnused: true; any other shape stays closed.
  assert.equal(await dispatch(6, { type: "thread.delete", commandId: "cmd-6", threadId: sideChat, onlyIfUnused: false }),
    "Failure");
  assert.equal(await dispatch(7, message(subagent, 7)), "Failure");
  assert.equal(await dispatch(8, message(forged, 8)), "Failure");
  assert.equal(commands.length, writes + 1);

  // Merge back: a side chat run, only into the bound thread.
  const merge = (n: number, extra: Record<string, unknown> = {}) => ({
    type: "thread.merge_back", commandId: `cmd-merge-${n}`, createdBy: "user", creationSource: "web",
    sourceThreadId: sideChat, targetThreadId: threadA, sourcePoint: { type: "run", runId: "run-side-1" }, ...extra,
  });
  assert.equal(await dispatch(9, merge(9)), "Success");
  assert.deepEqual(commands.at(-1)?.command, merge(9));
  assert.equal(await dispatch(10, merge(10, { sourceThreadId: subagent })), "Failure");
  assert.equal(await dispatch(11, merge(11, { sourceThreadId: forged })), "Failure");
  assert.equal(await dispatch(12, merge(12, { targetThreadId: subagent })), "Failure");
  assert.equal(commands.length, writes + 2);

  // Fork: only from the bound thread; the new side chat is admitted once the broker lists it.
  const forkInput = (n: number, target: string, extra: Record<string, unknown> = {}) => ({
    type: "thread.fork", commandId: `cmd-fork-${n}`, createdBy: "user", creationSource: "web",
    sourceThreadId: threadA, targetThreadId: target, sourcePoint: { type: "latest_stable" }, sideChat: true,
    title: "Side chat", ...extra,
  });
  assert.equal(await dispatch(13, forkInput(13, newSideChat, { sourceThreadId: subagent })), "Failure");
  assert.equal(await dispatch(14, forkInput(14, newSideChat, { sourceThreadId: sideChat })), "Failure");
  assert.equal(await dispatch(15, forkInput(15, newSideChat, { worktreePath: "/tmp/elsewhere" })), "Failure");
  assert.equal(commands.length, writes + 2);
  assert.equal(await dispatch(16, forkInput(16, newSideChat)), "Success");
  assert.deepEqual(commands.at(-1)?.command, forkInput(16, newSideChat));
  familyRows.push(familyRow(newSideChat, "New side chat", sideLineage));
  assert.deepEqual((await familyIds(17)).map((row) => row.id), [threadA, sideChat, subagent, newSideChat]);
  assert.equal(await dispatch(18, message(newSideChat, 18)), "Success");
  assert.equal(commands.at(-1)?.command.threadId, newSideChat);

  // A fork the broker refuses leaves its target outside the family, even when the engine shows it.
  refuseFork = true;
  familyRows.push(familyRow(refusedTarget, "Another binding's side chat", sideLineage));
  assert.equal(await dispatch(19, forkInput(19, refusedTarget)), "Failure");
  assert.equal((await familyIds(20)).some((row) => row.id === refusedTarget), false);
  assert.equal(await dispatch(21, message(refusedTarget, 21)), "Failure");

  // Discarding an empty side chat: only `onlyIfUnused`, only a side chat; the broker checks it never ran.
  const discard = (n: number, threadId: string, extra: Record<string, unknown> = {}) => ({
    type: "thread.delete", commandId: `cmd-delete-${n}`, threadId, onlyIfUnused: true, ...extra,
  });
  assert.equal(await dispatch(22, discard(22, sideChat)), "Success");
  assert.deepEqual(commands.at(-1)?.command, discard(22, sideChat));
  const discards = commands.length;
  assert.equal(await dispatch(23, discard(23, threadA)), "Failure");
  assert.equal(await dispatch(24, discard(24, subagent)), "Failure");
  assert.equal(await dispatch(25, discard(25, forged)), "Failure");
  assert.equal(await dispatch(26, discard(26, sideChat, { onlyIfUnused: false })), "Failure");
  assert.equal(await dispatch(27, discard(27, sideChat, { reason: "user" })), "Failure");
  assert.equal(commands.length, discards);

  // Reads: the side chat's own stream, projection and turn items, keyed on the side chat.
  await owner.send(reg.reference, 28, "orchestration.subscribeThread", { threadId: sideChat, acceptTextDeltas: true });
  const sideEvent = (row: ReturnType<typeof sideRow>, n: number) => ({
    kind: "event", event: { id: `event-${n}`, threadId: row.threadId, runId: null, nodeId: null, driver: null,
      providerInstanceId: null, occurredAt: date, type: "message.updated", payload: row },
  });
  await host.send("28", [
    { kind: "snapshot", projection: sideProjection, historyCursor: "side-stream-cursor", hasMoreHistory: true },
    sideEvent(mixedRows[0]!, 1), sideEvent(mixedRows[1]!, 2), sideEvent(mixedRows[2]!, 3),
    { kind: "event", event: { ...sideEvent(mixedRows[0]!, 4).event, type: "thread.pull-request-synced", payload: familyRow(sideChat, "Side chat", sideLineage) } },
  ]);
  assert.deepEqual(host.requests.findLast((request) => request.tag === "orchestration.subscribeThread")?.payload,
    { threadId: sideChat, acceptTextDeltas: true });
  const streamed = (await owner.rpcChunk(28)).values as Array<Record<string, any>>;
  assert.deepEqual(streamed.map((value) => value.kind), ["snapshot", "event"]);
  assert.equal(streamed[0]!.projection.thread.id, sideChat);
  assert.deepEqual(streamed[0]!.projection.thread.lineage, sideLineage);
  assert.deepEqual(streamed[0]!.projection.messages.map((row: { text: string }) => row.text), ["Side chat body"]);
  assert.deepEqual(streamed[0]!.projection.visibleTurnItems.map((row: { sourceThreadId: string }) => row.sourceThreadId),
    [sideChat]);
  assert.equal(streamed[1]!.event.threadId, sideChat);
  assert.equal(streamed[1]!.event.payload.text, "Side chat body");
  assert.doesNotMatch(JSON.stringify(streamed), /Bound thread body|Subagent body|Forged side chat body/);

  await owner.send(reg.reference, 29, "orchestration.getTurnItem", { threadId: sideChat, itemId: "side-item" });
  const turnItem = await owner.rpcReply(29);
  assert.equal(turnItem.exit._tag, "Success");
  assert.equal(turnItem.exit.value.item.threadId, sideChat);
  await owner.send(reg.reference, 30, "orchestration.getTurnItem", { threadId: sideChat, itemId: "foreign-item" });
  const foreignItem = await owner.rpcReply(30);
  assert.equal(foreignItem.exit._tag, "Success");
  assert.equal(foreignItem.exit.value.item, null);
  // The engine here answers every projection with the bound thread's: a side chat read drops it whole.
  await owner.send(reg.reference, 31, "orchestration.getThreadProjection", { threadId: sideChat });
  assert.equal((await owner.rpcReply(31)).exit._tag, "Failure");

  // A forged side chat, a subagent and a refused fork target stay closed, and never reach the engine.
  const readRequests = host.requests.length;
  let readId = 32;
  for (const threadId of [forged, subagent, refusedTarget]) {
    for (const tag of ["orchestration.subscribeThread", "orchestration.getThreadProjection"]) {
      await owner.send(reg.reference, readId, tag, { threadId });
      assert.equal((await owner.rpcReply(readId)).exit._tag, "Failure", `${tag} ${threadId}`);
      readId++;
    }
  }
  assert.equal(host.requests.length, readRequests);

  // The bounded and history HTTP reads of the side chat, with a cursor bound to the side chat.
  const bounded = await owner.httpJson(reg.reference, sidePath + "/bounded");
  const boundedProjection = bounded.projection as Record<string, any>;
  assert.equal(boundedProjection.thread.id, sideChat);
  assert.deepEqual(boundedProjection.thread.lineage, sideLineage);
  assert.equal(Object.hasOwn(boundedProjection.thread, "pullRequests"), false);
  assert.deepEqual(boundedProjection.messages.map((row: { text: string }) => row.text), ["Side chat body"]);
  assert.deepEqual(boundedProjection.turnItems.map((row: { threadId: string }) => row.threadId), [sideChat]);
  assert.doesNotMatch(JSON.stringify(bounded), /Bound thread body|Subagent body|side-cursor/);
  const sideCursor = String(bounded.historyCursor);
  const history = await owner.httpJson(reg.reference, sidePath + "/history", { query: [["cursor", sideCursor]] });
  assert.deepEqual((history.items as Array<{ sourceThreadId: string }>).map((row) => row.sourceThreadId), [sideChat]);
  // A side chat cursor never pages the bound thread.
  assert.equal((await owner.http(reg.reference, encodedThreadPath + "/history", { query: [["cursor", sideCursor]] })).ok, false);
  const boundBounded = await owner.httpJson(reg.reference, encodedThreadPath + "/bounded");
  assert.equal((boundBounded.projection as Record<string, any>).thread.id, threadA);
  for (const threadId of [forged, subagent, refusedTarget]) {
    const path = "/api/orchestration/threads/" + encodeURIComponent(threadId) + "/bounded";
    assert.equal((await owner.http(reg.reference, path)).ok, false, threadId);
  }

  // The composer's model, interaction mode and visit reach the side chat through the bound thread's sanitizers.
  const model = (n: number, threadId: string, instanceId: string) => ({
    type: "thread.model-selection.set", commandId: `cmd-model-${n}`, threadId, modelSelection: { instanceId, model: "gpt-5.4" },
  });
  assert.equal(await dispatch(38, model(38, sideChat, "codex")), "Success");
  assert.equal(commands.at(-1)?.command.threadId, sideChat);
  assert.equal(await dispatch(39, model(39, sideChat, "claude")), "Failure");
  assert.equal(await dispatch(40, { type: "thread.interaction-mode.set", commandId: "cmd-40", threadId: sideChat,
    interactionMode: "plan" }), "Success");
  assert.equal(await dispatch(41, { type: "thread.visit", commandId: "cmd-41", threadId: sideChat, visitedAt: date }),
    "Success");
  assert.equal(commands.at(-1)?.command.threadId, sideChat);

  // "Add to chat": a side chat chip on a write to the bound thread, stamped with the engine's environment.
  const chip = (threadId: string) => ({
    version: 1, kind: "thread", contextId: stockThreadContextId(threadId), label: "Side chat",
    environmentId: "renderer-environment", threadId, title: "Side chat",
  });
  const chipped = (n: number, threadId: string, named: string) => ({
    ...message(threadId, n), context: { version: 1, records: [chip(named)] },
  });
  assert.equal(await dispatch(45, chipped(45, threadA, sideChat)), "Success");
  assert.deepEqual((commands.at(-1)?.command.context as { records: unknown[] }).records,
    [{ ...chip(sideChat), environmentId: engineEnvironmentId }]);
  const chips = commands.length;
  assert.equal(await dispatch(46, chipped(46, threadA, threadA)), "Failure");
  assert.equal(await dispatch(47, chipped(47, threadA, subagent)), "Failure");
  assert.equal(await dispatch(48, chipped(48, threadA, forged)), "Failure");
  assert.equal(await dispatch(49, chipped(49, threadA, refusedTarget)), "Failure");
  assert.equal(await dispatch(50, chipped(50, sideChat, sideChat)), "Failure");
  assert.equal(commands.length, chips);

  // Attachments the side chat's own reads returned may be sent; one from a forged row inside them never was recorded.
  const withAttachment = (n: number, threadId: string) => ({
    ...message(sideChat, n),
    attachments: [{ id: attachmentOf(threadId), type: "image", name: "asset.png", mimeType: "image/png", sizeBytes: 8 }],
  });
  assert.equal(await dispatch(51, withAttachment(51, forged)), "Failure");
  assert.equal(await dispatch(52, withAttachment(52, subagent)), "Failure");
  assert.equal(await dispatch(53, withAttachment(53, sideChat)), "Success");
  assert.deepEqual((commands.at(-1)?.command.attachments as Array<{ id: string }>).map((entry) => entry.id),
    [attachmentOf(sideChat)]);

  // The pane's Delete button: plain, on a side chat only (the broker checks no run is going).
  const plainDelete = (n: number, threadId: string) => ({ type: "thread.delete", commandId: `cmd-delete-${n}`, threadId });
  assert.equal(await dispatch(54, plainDelete(54, sideChat)), "Success");
  assert.deepEqual(commands.at(-1)?.command, plainDelete(54, sideChat));
  assert.equal(await dispatch(55, plainDelete(55, threadA)), "Failure");
  assert.equal(await dispatch(56, plainDelete(56, subagent)), "Failure");

  // This broker double still lists the side chat at delete. It loses it at the next fork.
  // Request 28 stays open while the broker still lists the side chat.
  const isStream = (event: StockSocketEvent) => event.kind === "message" && JSON.parse(event.frame!).requestId === "28";
  assert.equal(owner.events.filter(isStream).some((event) => JSON.parse(event.frame!)._tag === "Exit"), false);
  // A one-shot side chat read still in flight when the side chat leaves the list gets no answer either.
  await owner.send(reg.reference, 57, "orchestration.getTurnItem", { threadId: sideChat, itemId: "held-item" });
  for (let n = 0; n < 100 && !host.requests.some((request) => String(request.id) === "57"); n++) {
    await new Promise((done) => setTimeout(done, 10));
  }
  assert.ok(host.requests.some((request) => String(request.id) === "57"), "the held read reached the engine");
  recorded.delete(sideChat);
  refuseFork = false;
  const laterSideChat = prefix + "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  assert.equal(await dispatch(58, forkInput(58, laterSideChat)), "Success");
  host.sendRaw({ _tag: "Exit", requestId: "57", exit: { _tag: "Success", value: { item: sideItem(mixedRows[0]!, 0) } } });
  const heldReply = await owner.rpcReply(57);
  assert.equal(heldReply.exit._tag, "Failure");
  assert.doesNotMatch(JSON.stringify(heldReply), /side-item|Side chat body/);
  const ended = JSON.parse(owner.events.filter(isStream).at(-1)!.frame!);
  assert.equal(ended._tag, "Exit");
  assert.equal(ended.exit._tag, "Failure");
  const afterLoss = owner.events.length;
  await host.send("28", [sideEvent({ ...mixedRows[0]!, text: "Side chat body after removal" }, 9)]);
  await owner.send(reg.reference, 59, "orchestration.getThreadFamily", { threadId: threadA });
  await owner.rpcReply(59);
  assert.ok(!owner.events.slice(afterLoss).some(isStream), "late chunks cannot reopen the retired subscription");
  // Listed again, so only the role refuses the sessions below.
  recorded.add(sideChat);

  // A relayed session and a viewer get none of it.
  for (const overrides of [
    { localOwner: false },
    { localOwner: true, role: "viewer" as const, canWrite: false },
  ]) {
    const blocked: Record<string, unknown>[] = [];
    const ui = harness(t, host.lease, async (_scope, command) => {
      blocked.push(command);
      return { sequence: blocked.length };
    }, { listSideChats: async () => [...recorded] }, { allowedProviders: ["codex"], ...overrides });
    const blockedReg = await ui.register();
    await ui.open(blockedReg.reference);
    await ui.send(blockedReg.reference, 1, "orchestration.getThreadFamily", { threadId: threadA });
    const blockedFamily = await ui.rpcReply(1);
    if (blockedFamily.exit._tag === "Success") {
      const ids = (blockedFamily.exit.value as { threads: Array<{ id: string }> }).threads.map((row) => row.id);
      assert.equal(ids.includes(sideChat), false);
    }
    const attempts = [
      forkInput(2, newSideChat),
      message(sideChat, 3),
      merge(4),
    ];
    let id = 2;
    for (const payload of attempts) {
      await ui.send(blockedReg.reference, id, "orchestration.dispatchCommand", payload);
      assert.equal((await ui.rpcReply(id)).exit._tag, "Failure", `${JSON.stringify(overrides)} ${String(payload.type)}`);
      id++;
    }
    assert.equal(blocked.length, 0);
    await ui.send(blockedReg.reference, id, "orchestration.subscribeThread", { threadId: sideChat });
    assert.equal((await ui.rpcReply(id)).exit._tag, "Failure", `${JSON.stringify(overrides)} subscribeThread`);
    assert.equal((await ui.http(blockedReg.reference, sidePath + "/bounded")).ok, false, JSON.stringify(overrides));
  }
});

const previewSide = "thread:project:11111111-1111-4111-8111-111111111111:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const previewChild = "thread:project:11111111-1111-4111-8111-111111111111:cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const previewTab = "tab_1_server";
const previewSnapshot = (threadId: string, tabId = previewTab) => ({
  threadId, tabId, runtime: "server", navStatus: { _tag: "Success", url: "https://example.org/", title: "Example" },
  updatedAt: date, canGoBack: false, canGoForward: false,
});

async function previewDesk(t: TestContext, holdReceipts = false) {
  const sessions = [previewSnapshot(threadA), previewSnapshot(previewChild)];
  const openReplies: ReturnType<typeof previewSnapshot>[] = [];
  const sockets: WebSocket[] = [];
  const urls: URL[] = [];
  const transfers: URL[] = [];
  const tickets: string[] = [];
  const uploads: string[] = [];
  const external: string[] = [];
  const recorded = new Set([previewSide]);
  let settingsLive = true;
  const family = [threadRows[0], ...[previewSide, previewChild].map((id) => ({
    ...threadDefaults, id, projectId: "project-a", title: "Related",
    lineage: { parentThreadId: threadA, rootThreadId: threadA, relationshipToParent: id === previewSide ? "fork" : "subagent",
      ...(id === previewSide ? { sideChat: true } : {}) },
  }))];
  const host = await engine(t, {
    permissions: ["orchestration:read", "orchestration:operate", "preview:operate"],
    onRpc({ tag, payload }) {
      if (tag === "orchestration.getThreadFamily") return { snapshotSequence: 5, threads: family };
      if (tag === "secrets.answerRequest") return {};
      if (tag === "preview.open") return openReplies.shift() ?? previewSnapshot((payload as { threadId: string }).threadId);
      if (tag === "preview.list") return { sessions, revision: 4, serverEpoch: "preview-epoch" };
      return undefined;
    },
    preview: {
      socket(socket, url) { sockets.push(socket); urls.push(url); },
      http(url, req, res) {
        if (url.pathname === "/api/auth/websocket-ticket/media") {
          const ticket = "ticket-canary-" + randomUUID();
          tickets.push(ticket);
          res.end(JSON.stringify({ ticket }));
          return;
        }
        transfers.push(url);
        if (url.pathname.endsWith("/upload")) {
          const parts: Buffer[] = [];
          req.on("data", (chunk) => parts.push(Buffer.from(chunk)));
          req.on("end", () => {
            uploads.push(Buffer.concat(parts).toString());
            res.end(JSON.stringify({ token: tickets.at(-1) }));
          });
          return;
        }
        res.writeHead(200, {
          "content-type": "text/html", "content-disposition": "inline", "set-cookie": cookie, authorization: token,
          "x-engine-url": url.href, "content-security-policy": "default-src *", "content-length": "8",
          "content-range": "bytes 0-7/8", "accept-ranges": "bytes",
        }).end("<b>x</b>");
      },
    },
  });
  const ui = harness(t, host.lease, async (_binding, command) => {
    if (command.type === "thread.delete") recorded.delete(String(command.threadId));
    return { sequence: 1 };
  }, {
    listSideChats: async () => [...recorded],
    authorizeSettings: async () => ({ allowedProviders: ["codex"] }),
    providerSetup: { call: async () => ({}), subscribe: async () => () => {} },
    previewDynamicFloor: () => 32768,
    previewFence: async () => () => { if (!settingsLive) throw new Error("Settings revoked."); },
    openPreviewExternal: async (url) => { external.push(url); },
  }, { localOwner: true }, holdReceipts);
  t.after(() => { for (const socket of sockets) socket.terminate(); });
  const { reference, previewKey: key } = await ui.register();
  assert.ok(key);
  await ui.open(reference);
  let id = 0;
  const rpc = async (method: string, payload: unknown) => {
    const n = ++id;
    await ui.send(reference, n, method, payload);
    return (await ui.rpcReply(n)).exit;
  };
  const subscribe = async (method: string, payload: unknown = {}) => {
    const n = ++id;
    await ui.send(reference, n, method, payload);
    return n;
  };
  const streamEvent = (stream: string, type: string, start = 0) => {
    const matches = (event: StockSocketEvent) => event.kind === "stream" && event.stream === stream && event.type === type;
    const queued = ui.events.slice(start).find(matches);
    if (queued) return Promise.resolve(queued);
    const ready = deferred<StockSocketEvent>();
    const remove = ui.ipc.onStockStream((event) => {
      if (matches(event as StockSocketEvent)) { remove(); ready.resolve(event as StockSocketEvent); }
    });
    return ready.promise;
  };
  const command = (threadId: string, tabId = previewTab) => ({
    reference, key, stream: randomUUID(), kind: "preview", action: "open",
    url: root + "/api/device-hub/scoped/" + key + "/ws?" +
      new URLSearchParams({ threadId, tabId, maxWidth: "900", maxHeight: "700", token: rendererToken, wsTicket: rendererCookie }),
  });
  const open = async (threadId = threadA, tabId = previewTab) => {
    const cmd = command(threadId, tabId);
    const result = await ui.ipc.stockStream(cmd) as { ok: boolean };
    assert.ok(result.ok);
    await streamEvent(cmd.stream, "open");
    return { cmd, socket: sockets.at(-1)! };
  };
  const message = async (stream: string, socket: WebSocket, data: unknown) => {
    const next = streamEvent(stream, "message", ui.events.length);
    socket.send(JSON.stringify(data));
    return JSON.parse((await next).frame!);
  };
  return { ui, host, rpc, subscribe, open, command, streamEvent, message, reference, key, tickets, urls, transfers, uploads, recorded,
    external, sessions, openReplies, revokeSettings: () => { settingsLive = false; } };
}

test("PV1 C3 gates navigation before dispatch and projects only server tabs for the admitted thread", { timeout: 15_000 }, async (t) => {
  const { host, rpc, ui, reference } = await previewDesk(t);
  const session = await ui.httpJson(reference, "/api/auth/session");
  assert.ok((session.permissions as string[]).includes("preview:operate"));
  // Use a port below the dynamic range to isolate the engine-port guard.
  assert.equal(stockPreviewNavigationUrl("http://localhost:8181/", new Set([8181]), 32768), null);
  assert.equal(stockPreviewNavigationUrl("http://localhost:5173/a/../b", new Set([8181]), 32768), "http://localhost:5173/b");
  for (const url of [
    "file:///tmp/report", "javascript:alert(1)", "data:text/html,hi", "app://commonswarm/", "chrome://settings",
    "devtools://test", "blob:https://example.org/id", "view-source:https://example.org/",
    "http://169.254.169.254/", "https://metadata.google." + "internal./", "http://[fe80::1]/", "http://[::ffff:169.254.0.1]/",
    "https://example.org/?wsTicket=x", "https://example.org/?TOKEN=x", "https://example.org/?%61ccess_token=x",
    "http://127.1:" + host.lease.port, "http://[::1]:3774/", "http://[::ffff:127.0.0.1]:50000/",
  ]) assert.equal((await rpc("preview.open", { threadId: threadA, url }))._tag, "Failure", url);
  for (const threadId of ["foreign", previewChild]) assert.equal((await rpc("preview.open", { threadId }))._tag, "Failure");
  for (const method of ["preview.clearProfile", "preview.reportStatus", "preview.reportProfiles", "preview.stopLocalServer"]) {
    assert.equal((await rpc(method, { threadId: threadA }))._tag, "Failure");
  }
  assert.equal(host.requests.length, 0);
  assert.equal((await rpc("preview.open", { threadId: threadA, url: "HTTPS://EXAMPLE.ORG/a/../b" }))._tag, "Success");
  assert.deepEqual(host.requests.at(-1)?.payload,
    { threadId: threadA, url: "https://example.org/b", runtime: "server", profileId: "incognito" });
  assert.equal((await rpc("preview.adjust", { threadId: threadA, tabId: previewTab, clear: "cookies" }))._tag, "Failure");
  assert.equal((await rpc("preview.list", { threadId: threadA })).value.sessions.length, 1);
});

test("PV1 C3 list and open snapshots never admit loopback tabs on the lease port", { timeout: 15_000 }, async (t) => {
  const { host, rpc, ui, command, open, sessions, openReplies } = await previewDesk(t);
  const blocked = ["127.0.0.1", "[::ffff:127.0.0.1]"].map((address, i) => {
    const snapshot = previewSnapshot(threadA, "blocked-" + i);
    snapshot.navStatus.url = `http://${address}:${host.lease.port}/`;
    return snapshot;
  });
  sessions.push(...blocked);
  const list = await rpc("preview.list", { threadId: threadA });
  assert.equal(list._tag, "Success");
  assert.deepEqual(list.value.sessions.map((row: { tabId: string }) => row.tabId), [previewTab]);
  await open();

  // Each open returns one snapshot. Use a fresh control so list admission cannot mask a failed open.
  openReplies.push(...blocked, previewSnapshot(threadA, "open-control"));
  for (const { tabId } of blocked) {
    assert.equal((await rpc("preview.open", { threadId: threadA }))._tag, "Failure");
    assert.equal((await ui.bridge.invoke("stockStream", ui.sender, command(threadA, tabId))).ok, false);
  }
  const opened = await rpc("preview.open", { threadId: threadA });
  assert.equal(opened._tag, "Success");
  assert.equal(opened.value.tabId, "open-control");
  await open(threadA, "open-control");
});

test("PV1 C1 C2 C4 C9 handles, sender checks, rebuilt uploads and private media tickets", { timeout: 15_000 }, async (t) => {
  const { ui, host, rpc, command, open, message, key, tickets, urls, transfers, uploads, streamEvent } = await previewDesk(t);
  await rpc("preview.open", { threadId: threadA });
  const cmd = command(threadA);
  const before = host.calls.length;
  for (const caller of [{ ...ui.sender, sender: { ...ui.window } }, { ...ui.sender, senderFrame: { ...ui.frame } }]) {
    assert.equal((await ui.bridge.invoke("stockStream", caller, cmd)).ok, false);
  }
  const wrong = randomUUID();
  for (const request of [
    { ...cmd, key: wrong, url: cmd.url.replace(key, wrong) },
    { ...cmd, url: cmd.url.replace("/ws?", "/../ws?") }, { ...cmd, url: cmd.url.replace("/ws?", "/%77s?") },
    { ...cmd, url: cmd.url.replace("900", "4097") }, { ...cmd, url: cmd.url.replace("700", "0") },
    { ...cmd, kind: "voice" }, command(threadA, "a".repeat(65)), command(threadA, "bad.tab"),
  ]) {
    const calls = ui.replies.length;
    assert.equal((await ui.ipc.stockStream(request) as { ok: boolean }).ok, false);
    assert.equal(ui.replies.length, calls, "preload must refuse before IPC");
    assert.equal((await ui.bridge.invoke("stockStream", ui.sender, request)).ok, false, "main independently refuses");
  }
  assert.equal(host.calls.length, before);
  const { cmd: { stream }, socket } = await open();
  assert.equal(tickets.length, 1);
  assert.deepEqual(urls[0]!.searchParams.getAll("wsTicket"), tickets);
  assert.equal(urls[0]!.searchParams.has("token"), false);
  const raw = randomUUID();
  const download = await message(stream, socket, { type: "download", id: raw, fileName: "../path/page.html", sizeBytes: 8 });
  assert.notEqual(download.id, raw);
  assert.equal(download.fileName, "page.html");
  const base = root + "/api/preview-stream/scoped/" + key;
  const url = base + "/download/" + download.id;
  const gate = (target: string, webContents: unknown, frame: unknown) => evaluateDesktopBeforeRequest(
    { url: target, method: "GET", resourceType: "xhr", webContents, frame }, { stockBridge: ui.bridge });
  const calls = host.calls.length;
  assert.equal(gate(url, ui.window, ui.frame), "allow-scoped");
  assert.equal(gate(url, { ...ui.window }, ui.frame), "cancel");
  assert.equal(gate(url, ui.window, { ...ui.frame }), "cancel");
  for (const target of [url.replace(key, wrong), base + "/download/" + raw]) {
    assert.equal(gate(target, ui.window, ui.frame), "cancel");
    assert.equal((await ui.bridge.readResource(new Request(target))).status, 404);
  }
  for (const path of ["/./download/", "/%2e/download/", "//download/", "/%64ownload/"]) {
    assert.equal(stockPreviewHttpRequest(base + path + download.id, "GET"), null);
  }
  assert.equal(host.calls.length, calls);
  const response = await ui.bridge.readResource(new Request(url + "?wsTicket=fake&token=forged"));
  assert.equal(await response.text(), "<b>x</b>");
  assert.equal(response.headers.get("content-type"), "application/octet-stream");
  assert.match(response.headers.get("content-disposition")!, /^attachment; filename="page.html"/);
  assert.equal(response.headers.get("content-security-policy"), "sandbox");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  for (const name of ["content-length", "content-range", "accept-ranges"]) assert.ok(response.headers.has(name));
  for (const name of ["authorization", "x-engine-url", "set-cookie"]) assert.equal(response.headers.has(name), false);
  assert.equal(transfers[0]!.searchParams.get("id"), raw);
  assert.equal(transfers[0]!.searchParams.get("wsTicket"), tickets[1]);
  assert.equal(transfers[0]!.searchParams.has("token"), false);
  const chooser = await message(stream, socket, { type: "fileChooser", id: "engine-picker", multiple: false, accept: "" });
  const upload = base + "/upload?" + new URLSearchParams({ threadId: threadA, tabId: previewTab, chooser: chooser.id });
  const form = new FormData();
  form.append("file", new File(["contents"], "folder\\nested/sub/file.txt", { type: "text/html" }));
  const post = (target: string, headers?: Record<string, string>) => ui.bridge.readResource(
    new Request(target, { method: "POST", body: form, headers }));
  assert.equal((await post(upload.replace(previewTab, "another"))).status, 404);
  assert.equal((await post(upload, { "content-length": String(STOCK_PREVIEW_MAX_UPLOAD_BYTES + 1) })).status, 404);
  const uploaded = await post(upload);
  assert.equal(uploaded.headers.get("content-type"), "application/json");
  assert.equal(uploaded.headers.get("x-content-type-options"), "nosniff");
  assert.equal(await uploaded.text(), "{}");
  assert.equal(uploads.length, 1);
  assert.match(uploads[0]!, /filename="file.txt"/);
  assert.match(uploads[0]!, /content-type: application\/octet-stream\r\n/i);
  assert.doesNotMatch(uploads[0]!, /text\/html/i);
  assert.doesNotMatch(uploads[0]!, /folder|nested|sub\//);
  assert.equal(transfers[1]!.searchParams.get("chooser"), "engine-picker");
  assert.equal(tickets.length, 3);
  socket.close(4404, "ws://127.0.0.1/?wsTicket=" + tickets[0]);
  await streamEvent(stream, "close");
  assert.equal((await ui.bridge.readResource(new Request(url))).status, 404);
  const renderer = JSON.stringify([ui.replies, ui.events, [...response.headers]]);
  for (const ticket of tickets) assert.ok(!renderer.includes(ticket));
  assert.doesNotMatch(renderer, /127\.0\.0\.1|engine-picker/);
});

test("PV1 C4 C7 JPEG, input and stream count are enforced by main", { timeout: 15_000 }, async (t) => {
  const { ui, rpc, open, command, message, tickets, urls, streamEvent: waitRaw } = await previewDesk(t);
  await rpc("preview.open", { threadId: threadA });
  const { cmd, socket } = await open();
  const start = ui.events.length;
  socket.send(Buffer.from("not a JPEG"));
  const large = Buffer.alloc(2 * 1024 * 1024 + 1);
  large.set([255, 216]);
  socket.send(large);
  socket.send(Buffer.concat([Buffer.from([255, 216]), Buffer.from(tickets[0]!) ]));
  socket.send(JSON.stringify({ type: "download", id: "hidden", fileName: tickets[0], sizeBytes: 5 }));
  socket.send(JSON.stringify({ type: "clipboard", text: "untrusted" }));
  socket.send(Buffer.from([255, 216, 1]));
  // An ordered text marker after the rejected frames makes a dropped-frame assertion deterministic.
  socket.send(JSON.stringify({ type: "viewport", width: 800, height: 600 }));
  const marker = deferred();
  const remove = ui.ipc.onStockStream((event) => {
    if ((event as StockSocketEvent).frame?.includes("viewport")) marker.resolve();
  });
  await marker.promise;
  remove();
  const delivered = ui.events.slice(start).filter((event) => event.kind === "stream" && event.type === "message");
  assert.equal(delivered.length, 2);
  assert.deepEqual(delivered[0]?.kind === "stream" && delivered[0].binary, new Uint8Array([255, 216, 1]));
  const received: string[] = [];
  socket.on("message", (data) => received.push(data.toString()));
  const send = (input: unknown) => ui.bridge.invoke("stockStream", ui.sender,
    { ...cmd, action: "send", frame: JSON.stringify(input) });
  for (const type of ["navigate", "clipboard", "fileChooser", "dialog", "permission", "devtools", "takeControl", "probe"]) {
    assert.equal((await send({ type, url: "https://example.org/" })).ok, false, type);
  }
  assert.equal((await send({ type: "text", text: "x".repeat(16_384) })).ok, false);
  const next = once(socket, "message");
  assert.equal((await send({ type: "resize", width: 320, height: 240, token: rendererToken })).ok, true);
  await next;
  assert.deepEqual(received, ['{"type":"resize","width":320,"height":240}']);
  await message(cmd.stream, socket, { type: "pointer", phase: "move", x: 1, y: 1, sequence: 1 });
  // C4 bypass preload and present both renderer credentials directly to main.
  const rawOpen = command(threadA);
  assert.equal((await ui.bridge.invoke("stockStream", ui.sender, rawOpen)).ok, true);
  await waitRaw(rawOpen.stream, "open");
  assert.deepEqual(urls[1]!.searchParams.getAll("wsTicket"), [tickets[1]]);
  assert.ok(!urls[1]!.searchParams.has("token"));
  for (let n = 2; n < 4; n++) await open();
  assert.equal((await ui.bridge.invoke("stockStream", ui.sender, command(threadA))).ok, false);
  assert.equal(tickets.length, 4);
  assert.equal(urls.length, 4);
  ui.revoke();
  assert.equal(ui.events.filter((event) => event.kind === "stream" && event.type === "close").length, 4,
    "C6 binding revocation synchronously retires every preview");
});

test("PV1 C7 unacknowledged deliveries count against both byte limits", { timeout: 15_000 }, async (t) => {
  const { rpc, open, streamEvent, ui } = await previewDesk(t, true);
  await rpc("preview.open", { threadId: threadA });
  const jpeg = Buffer.alloc(2 * 1024 * 1024);
  jpeg.set([255, 216]);
  const first = await open();
  const send = async (stream: typeof first) => {
    const delivered = streamEvent(stream.cmd.stream, "message", ui.events.length);
    stream.socket.send(jpeg);
    await delivered;
  };
  await send(first);
  await send(first);
  first.socket.send(jpeg);
  await streamEvent(first.cmd.stream, "close");
  const second = await open(), third = await open(), fourth = await open();
  await send(second);
  await send(second);
  await send(third);
  await send(third);
  fourth.socket.send(jpeg);
  await streamEvent(fourth.cmd.stream, "close");
});

test("PV1 C3 popups are hidden from the tab feed and only a live handle reaches the external gate", { timeout: 15_000 }, async (t) => {
  const { rpc, open, subscribe, host, ui, external, message } = await previewDesk(t);
  await rpc("preview.open", { threadId: threadA });
  const { cmd, socket } = await open();
  const n = await subscribe("subscribePreviewEvents");
  const event = (snapshot: Record<string, unknown>) => ({
    type: "opened", tabId: snapshot.tabId, threadId: snapshot.threadId, createdAt: date,
    serverEpoch: "preview-epoch", revision: 1, snapshot,
  });
  await host.send(String(n), [
    event({ ...previewSnapshot(threadA, "popup_engine_tab"), openerTabId: previewTab }),
    event(previewSnapshot(previewChild)), event(previewSnapshot(threadA)),
  ]);
  assert.equal((await ui.rpcChunk(n)).values.length, 1);
  const popup = await message(cmd.stream, socket, { type: "popup", tabId: "popup_engine_tab" });
  assert.notEqual(popup.tabId, "popup_engine_tab");
  const follow = (handle: string) => ui.bridge.invoke("stockStream", ui.sender, { ...cmd, action: "popup", handle });
  assert.equal((await follow("popup_engine_tab")).ok, false);
  assert.equal(external.length, 0);
  assert.equal((await follow(popup.tabId)).ok, true);
  assert.equal((await follow(popup.tabId)).ok, false);
  assert.deepEqual(external, ["https://example.org/"]);
});

test("PV1 C6 family invalidation and broker list loss close side previews independently of the timer", { timeout: 15_000 }, async (t) => {
  const { rpc, open, subscribe, host, ui, command, tickets } = await previewDesk(t);
  const family = () => rpc("orchestration.getThreadFamily", { threadId: threadA });
  assert.equal((await family()).value.threads.length, 3);
  for (const threadId of [threadA, previewSide]) {
    assert.equal((await rpc("preview.open", { threadId }))._tag, "Success");
  }
  const rooted = await open();
  const first = await open(previewSide);
  // An admitted subagent is in the family but does not inherit side chat authority.
  for (const thread of ["foreign", previewChild]) {
    assert.equal((await rpc("preview.open", { threadId: thread }))._tag, "Failure");
    assert.equal((await ui.bridge.invoke("stockStream", ui.sender, command(thread))).ok, false);
  }
  assert.equal(tickets.length, 2);
  const closed = (stream: string) => ui.events.some((e) => e.kind === "stream" && e.stream === stream && e.type === "close");
  const n = await subscribe("orchestration.subscribeShell");
  await host.send(String(n), [{ kind: "thread.removed", location: "active", threadId: previewSide }]);
  await ui.rpcChunk(n);
  assert.ok(closed(first.cmd.stream));
  assert.ok(!closed(rooted.cmd.stream));
  await family();
  const second = await open(previewSide);
  const deleted = await rpc("orchestration.dispatchCommand", {
    type: "thread.delete", commandId: "cmd-delete-preview", threadId: previewSide,
  });
  assert.equal(deleted._tag, "Success");
  assert.ok(closed(second.cmd.stream), "list refresh and closure precede the delete reply");
  assert.ok(!closed(rooted.cmd.stream));
  const calls = host.requests.length;
  assert.equal((await rpc("preview.list", { threadId: previewSide }))._tag, "Failure");
  assert.equal(host.requests.length, calls);
});

test("PV1 remote lease never admits preview or publishes preview permissions", { timeout: 15_000 }, async (t) => {
  const host = await engine(t, { permissions: ["orchestration:read", "orchestration:operate", "preview:operate"] });
  const remote = remoteSession(t, host.lease);
  await remote.register();
  assert.equal(JSON.parse(await remote.http("/api/auth/session")).permissions.includes("preview:operate"), false);
  await remote.open();
  let id = 0;
  for (const tag of ["preview.open", "preview.list", "subscribePreviewEvents"]) {
    await remote.rpc(++id, tag, tag === "subscribePreviewEvents" ? {} : { threadId: threadA });
    assert.equal((await remote.reply(id)).exit._tag, "Failure");
  }
  assert.equal(host.requests.length, 0);
});

test("PV1 C4 the synchronous owner fence prevents ticket issuance", { timeout: 15_000 }, async (t) => {
  const { rpc, ui, command, revokeSettings, tickets } = await previewDesk(t);
  await rpc("preview.open", { threadId: threadA });
  revokeSettings();
  assert.equal((await ui.bridge.invoke("stockStream", ui.sender, command(threadA))).ok, false);
  assert.deepEqual(tickets, []);
});

test("PV1 C6 a silent settings revocation is caught by the five second re-read", { timeout: 12_000 }, async (t) => {
  const { rpc, open, streamEvent, revokeSettings } = await previewDesk(t);
  await rpc("preview.open", { threadId: threadA });
  const { cmd } = await open();
  revokeSettings();
  await streamEvent(cmd.stream, "close");
});

test("PV1 C6 one authority recheck closes only the revoked quiet main preview with 1008", { timeout: 12_000 }, async (t) => {
  const revoked = await previewDesk(t);
  const control = await previewDesk(t);
  for (const desk of [revoked, control]) await desk.rpc("preview.open", { threadId: threadA });
  t.mock.timers.enable({ apis: ["setInterval"] });
  const { cmd, socket } = await revoked.open();
  const live = await control.open();
  const closed = once(socket, "close");
  const start = revoked.ui.events.length;
  revoked.revokeSettings();
  t.mock.timers.tick(DEVICE_HUB_SETTINGS_RECHECK_MS);
  await new Promise<void>((resolve) => setImmediate(resolve));

  const events = revoked.ui.events.slice(start).filter((e) => e.kind === "stream" && e.stream === cmd.stream);
  assert.deepEqual(events.map((e) => e.kind === "stream" && [e.type, e.code]), [["close", 1008]]);
  await closed;
  assert.equal(live.socket.readyState, live.socket.OPEN);
  const marker = await control.message(live.cmd.stream, live.socket, { type: "viewport", width: 900, height: 700 });
  assert.equal(marker.type, "viewport");
});

test("PV1 C3 injected dynamic ranges fail closed across loopback spellings", () => {
  const blocked = new Set([8181]);
  const check = (port: number, floor: number | null, host = "localhost") =>
    stockPreviewNavigationUrl(`http://${host}:${port}/`, blocked, floor);
  for (const floor of [49152, 32768]) {
    assert.ok(check(5173, floor));
    assert.equal(check(32768, floor), null);
    assert.equal(check(40000, floor), null);
    assert.equal(check(50000, floor), null);
  }
  assert.ok(check(1023, 1024));
  for (const port of [1024, 5173, 65535]) assert.equal(check(port, 1024), null);
  for (const host of [
    "127.0.0.1", "127.1.2.3", "localhost", "localhost.", "foo.localhost", "foo.localhost.",
    "[::1]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "0.0.0.0", "[::]",
  ]) {
    assert.ok(check(5173, 32768, host), host);
    for (const port of [3774, 8181, 32768]) assert.equal(check(port, 32768, host), null, host);
    for (const port of [0, 80, 5173, 65535]) assert.equal(check(port, null, host), null, host);
  }
  assert.ok(check(5173, null, "example.org"));
});

const previewEvent = (type: string, snapshot = previewSnapshot(threadA)) => ({
  type, threadId: snapshot.threadId, tabId: snapshot.tabId, createdAt: date, serverEpoch: "preview-epoch", revision: 1,
  ...(type === "failed" ? { url: snapshot.navStatus.url, title: "Failed", code: -1, description: "Failed" } : { snapshot }),
});

test("PV1 C3 refused preview events retire tab streams and send preview.close without exposing the URL", { timeout: 15_000 }, async (t) => {
  const { rpc, open, subscribe, host, ui, command } = await previewDesk(t);
  const n = await subscribe("subscribePreviewEvents");
  const marker = previewEvent("opened", previewSnapshot(threadA, "safe-tab"));
  let occurrence = 0;
  for (const [type, url] of [
    ["navigated", "http://169.254.169.254/metadata"],
    ["opened", "file:///private/refused"],
    ["failed", "http://localhost:3774/refused"],
    ["resized", "https://metadata.google." + "internal./refused"],
  ] as const) {
    await rpc("preview.open", { threadId: threadA });
    const first = await open(), second = await open();
    const start = ui.events.length;
    const snapshot = previewSnapshot(threadA);
    snapshot.navStatus.url = url;
    await host.send(String(n), [previewEvent(type, snapshot), marker]);
    const chunk = await ui.rpcChunk(n, occurrence++);
    assert.deepEqual(chunk.values.map((row: { tabId: string }) => row.tabId), ["safe-tab"]);
    const events = ui.events.slice(start);
    assert.doesNotMatch(JSON.stringify(events), /169\.254|file:|localhost:3774|metadata\.google/);
    for (const { cmd } of [first, second]) {
      const closed = events.findIndex((e) => e.kind === "stream" && e.stream === cmd.stream && e.type === "close");
      assert.ok(closed >= 0 && closed < events.findIndex((e) => e.kind === "message"), type);
    }
    assert.equal((await ui.bridge.invoke("stockStream", ui.sender, command(threadA))).ok, false);
    // The list request is an ordering barrier on the same engine socket.
    await rpc("preview.list", { threadId: threadA });
    const closes = host.requests.filter((request) => request.tag === "preview.close");
    assert.equal(closes.length, occurrence);
    assert.deepEqual(closes.at(-1)?.payload, { threadId: threadA, tabId: previewTab });
  }
});

test("PV1 C6 a delete interrupts quiet side chat subscriptions before replying", { timeout: 15_000 }, async (t) => {
  const { rpc, subscribe, host, ui } = await previewDesk(t);
  await rpc("orchestration.getThreadFamily", { threadId: threadA });
  const rootId = await subscribe("orchestration.subscribeThread", { threadId: threadA });
  const sideIds = [
    await subscribe("orchestration.subscribeThread", { threadId: previewSide }),
    await subscribe("orchestration.subscribePromptSuggestion", { threadId: previewSide }),
    await subscribe("orchestration.subscribeCommandOutput", { threadId: previewSide, itemId: "side-item" }),
  ];
  await rpc("preview.list", { threadId: threadA });
  for (const id of sideIds) assert.ok(host.requests.some((req) => req.id === String(id)));
  const start = ui.events.length;
  const result = await rpc("orchestration.dispatchCommand", {
    type: "thread.delete", commandId: "cmd-quiet-delete", threadId: previewSide,
  });
  assert.equal(result._tag, "Success");
  const replies = ui.events.slice(start).filter((e) => e.kind === "message").map((e) => JSON.parse(e.frame!));
  assert.equal(replies.at(-1).exit._tag, "Success");
  assert.deepEqual(replies.slice(0, -1).map((e) => [e.requestId, e.exit._tag]), sideIds.map((id) => [String(id), "Failure"]));
  await rpc("preview.list", { threadId: threadA });
  const interrupted = host.acks.filter((ack) => ack._tag === "Interrupt").map((ack) => ack.requestId);
  assert.deepEqual(interrupted, sideIds.map(String));
  assert.ok(!interrupted.includes(String(rootId)));
});

test("PV1 C6 closing the shell socket invalidates side previews without a shell event", { timeout: 15_000 }, async (t) => {
  const { rpc, open, subscribe, ui, reference } = await previewDesk(t);
  await rpc("orchestration.getThreadFamily", { threadId: threadA });
  await subscribe("orchestration.subscribeShell");
  await rpc("preview.open", { threadId: previewSide });
  const { cmd } = await open(previewSide);
  await ui.ipc.close({ reference, id: "socket" });
  assert.ok(ui.events.some((e) => e.kind === "stream" && e.stream === cmd.stream && e.type === "close"));
});

test("PV1 C6 shell ingress fences side streams even when the removed row is outside the family", { timeout: 15_000 }, async (t) => {
  const { rpc, open, subscribe, host, ui, message, key } = await previewDesk(t);
  await rpc("orchestration.getThreadFamily", { threadId: threadA });
  await rpc("preview.open", { threadId: previewSide });
  const { cmd, socket } = await open(previewSide);
  // A side preview's download handle must stop resolving the moment the side chat is fenced.
  const download = await message(cmd.stream, socket, { type: "download", id: "side-doc", fileName: "page", sizeBytes: 8 });
  const sideUrl = root + "/api/preview-stream/scoped/" + key + "/download/" + download.id;
  const gate = () => evaluateDesktopBeforeRequest(
    { url: sideUrl, method: "GET", resourceType: "xhr", webContents: ui.window, frame: ui.frame }, { stockBridge: ui.bridge });
  assert.equal(gate(), "allow-scoped");
  const side = await subscribe("orchestration.subscribeThread", { threadId: previewSide });
  const shell = await subscribe("orchestration.subscribeShell");
  // An unlisted removal bumps the revision but never invokes invalidateFamilyToRoot in receive.
  await host.send(String(shell), [
    { kind: "thread.removed", location: "active", threadId: "unlisted" }, { kind: "synchronized" },
  ]);
  await ui.rpcChunk(shell);
  assert.equal(gate(), "cancel", "a fenced side preview's download handle must not resolve");
  assert.equal((await ui.bridge.readResource(new Request(sideUrl))).status, 404);
  assert.ok(ui.events.some((e) => e.kind === "stream" && e.stream === cmd.stream && e.type === "close"));
  assert.ok(ui.events.some((e) => e.kind === "message" && JSON.parse(e.frame!).requestId === String(side) &&
    JSON.parse(e.frame!).exit?._tag === "Failure"));
  assert.equal((await rpc("preview.list", { threadId: previewSide }))._tag, "Success");
});

test("PV1 C6 a quiet side subscription alone re-reads broker admission", { timeout: 12_000 }, async (t) => {
  const { rpc, subscribe, ui, recorded } = await previewDesk(t);
  await rpc("orchestration.getThreadFamily", { threadId: threadA });
  const id = await subscribe("orchestration.subscribeThread", { threadId: previewSide });
  await rpc("preview.list", { threadId: threadA });
  recorded.clear();
  assert.equal((await ui.rpcReply(id)).exit._tag, "Failure");
});

test("PV1 C4 live transfer and socket tickets are filtered from concurrent events", { timeout: 15_000 }, async (t) => {
  const { rpc, subscribe, open, message, tickets, host, key, ui } = await previewDesk(t);
  await rpc("preview.open", { threadId: threadA });
  const { cmd, socket } = await open();
  const n = await subscribe("subscribePreviewEvents");
  const download = await message(cmd.stream, socket, { type: "download", id: "doc", fileName: "page", sizeBytes: 8 });
  const url = root + "/api/preview-stream/scoped/" + key + "/download/" + download.id;
  const response = await ui.bridge.readResource(new Request(url));
  assert.equal(response.status, 200);
  assert.equal(tickets.length, 2);
  // Keep the response unread so the transfer and socket credentials are both live.
  const echoed = tickets.map((ticket, index) => {
    const snapshot = previewSnapshot(threadA, "echo-" + index);
    snapshot.navStatus.title = "Echo " + ticket;
    return previewEvent("opened", snapshot);
  });
  await host.send(String(n), [...echoed, previewEvent("opened")]);
  assert.equal((await ui.rpcChunk(n)).values.length, 1);
  const start = ui.events.length;
  socket.send(JSON.stringify({ type: "download", id: "echo", fileName: tickets[1], sizeBytes: 8 }));
  const marker = await message(cmd.stream, socket, { type: "viewport", width: 900, height: 700 });
  assert.equal(marker.type, "viewport");
  assert.equal(ui.events.slice(start).filter((e) => e.kind === "stream" && e.type === "message").length, 1);
  for (const ticket of tickets) assert.ok(!JSON.stringify([ui.events, ui.replies]).includes(ticket));
  await ui.ipc.stockStream({ ...cmd, action: "close" });
  await assert.rejects(response.text(), /Resource unavailable\./);
});

test("PV1 C4 ticket registration refuses overflow and releases the download slot on cancellation", { timeout: 15_000 }, async (t) => {
  const { rpc, open, message, transfers, key, ui, command } = await previewDesk(t);
  await rpc("preview.open", { threadId: threadA });
  const { cmd, socket } = await open();
  const download = await message(cmd.stream, socket, { type: "download", id: "cap", fileName: "doc", sizeBytes: 8 });
  const read = () => ui.bridge.readResource(new Request(root + "/api/preview-stream/scoped/" + key + "/download/" + download.id));
  // Two lease secrets, one socket ticket and sixty submitted values leave one slot.
  for (let i = 0; i < 2; i++) {
    const values = Object.fromEntries(Array.from({ length: 30 }, (_, n) => ["field" + n, randomUUID()]));
    assert.equal((await rpc("secrets.answerRequest", {
      threadId: threadA, turnItemId: "item-" + i, answer: { type: "save", values },
    }))._tag, "Success");
  }
  const first = await read();
  assert.equal(first.status, 200);
  assert.equal((await read()).status, 404);
  assert.equal((await ui.bridge.invoke("stockStream", ui.sender, command(threadA))).ok, false);
  assert.equal(transfers.length, 1);
  await first.body!.cancel();
  const retry = await read();
  assert.equal(retry.status, 200);
  await retry.body!.cancel();
});

function streamingUpload(url: string, body: ReadableStream<Uint8Array>) {
  const init = { method: "POST", body, duplex: "half" as const, headers: { "content-type": "multipart/form-data; boundary=part" } };
  return new Request(url, init);
}

test("PV1 C7 two uploads per registration are admitted before reading any further body", { timeout: 15_000 }, async (t) => {
  const { rpc, open, message, key, ui, tickets } = await previewDesk(t);
  await rpc("preview.open", { threadId: threadA });
  const requests: string[] = [];
  for (let n = 0; n < 3; n++) {
    const { cmd, socket } = await open();
    const chooser = await message(cmd.stream, socket, { type: "fileChooser", id: "picker-" + n, multiple: false, accept: "" });
    const url = root + "/api/preview-stream/scoped/" + key + "/upload?" +
      new URLSearchParams({ threadId: threadA, tabId: previewTab, chooser: chooser.id });
    requests.push(url);
  }
  const release = deferred();
  const started = [deferred(), deferred()];
  const held = started.map((ready, i) => ui.bridge.readResource(streamingUpload(requests[i]!, new ReadableStream({
    async pull(controller) {
      ready.resolve();
      await release.promise;
      controller.close();
    },
  }, { highWaterMark: 0 }))));
  await Promise.all(started.map((ready) => ready.promise));
  const third = streamingUpload(requests[2]!, new ReadableStream({
    pull(controller) { controller.close(); },
  }, { highWaterMark: 0 }));
  try {
    assert.equal((await ui.bridge.readResource(third)).status, 404);
    assert.equal(third.bodyUsed, false);
    assert.equal(tickets.length, 3);
  } finally {
    release.resolve();
    await Promise.all(held);
  }
  const form = new FormData();
  form.append("file", new Blob(["ok"]), "retry.txt");
  assert.equal((await ui.bridge.readResource(new Request(requests[2]!, { method: "POST", body: form }))).status, 200);
});

test("PV1 C7 a streaming upload is cancelled at the first byte beyond 25 MiB", async () => {
  let pulls = 0;
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      pulls++;
      if (pulls === 1) controller.enqueue(new Uint8Array(25 * 1024 * 1024));
      else if (pulls === 2) controller.enqueue(new Uint8Array(1));
      else controller.close();
    },
    cancel() { cancelled = true; },
  }, { highWaterMark: 0 });
  const request = streamingUpload(root + "/upload", body);
  assert.equal(request.headers.has("content-length"), false);
  assert.equal(await stockPreviewUploadForm(request), null);
  assert.equal(pulls, 2);
  assert.ok(cancelled);
});

test("PV1 C6 a replacement shell snapshot retires missing side streams", { timeout: 15_000 }, async (t) => {
  const { rpc, open, subscribe, ui, reference } = await previewDesk(t);
  await rpc("orchestration.getThreadFamily", { threadId: threadA });
  await rpc("preview.open", { threadId: previewSide });
  const { cmd } = await open(previewSide);
  const side = await subscribe("orchestration.subscribeThread", { threadId: previewSide });
  await ui.httpJson(reference, "/api/orchestration/shell");
  assert.ok(ui.events.some((e) => e.kind === "stream" && e.stream === cmd.stream && e.type === "close"));
  assert.ok(ui.events.some((e) => e.kind === "message" && JSON.parse(e.frame!).requestId === String(side) &&
    JSON.parse(e.frame!).exit?._tag === "Failure"));
});
