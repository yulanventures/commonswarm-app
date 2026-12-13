import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import test, { type TestContext } from "node:test";

import type { WebSocket, WebSocketServer } from "../apps/desktop/node_modules/@types/ws/index.d.ts";
import { deriveDesktopReadinessProof } from "../../src/host/engine-adapter/embedded-launcher.ts";
import {
  cleanStockValue, scopedRpcInput, scopedThreadSearchResult, scopedThreadShellPage, stockDisposition,
  type StockBinding,
} from "../../src/host/broker/stock-scope.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import { StockEngineBridge, type StockEngineLease, type StockSocketEvent } from "../apps/desktop/src/stock-engine-bridge.ts";
import { createStockPreloadApi } from "../apps/desktop/src/preload.ts";
import { DESKTOP_STOCK_CHANNELS, DESKTOP_STOCK_EVENT } from "../apps/desktop/src/constants.ts";
import {
  OrchestrationV2ArchivedShellSnapshot, OrchestrationV2OlderSettledThreadsPage, OrchestrationV2SearchThreadsResult,
} from "../packages/upstream-orchestration/src/generated/contracts/orchestrationV2.ts";

const require = createRequire(new URL("../apps/desktop/package.json", import.meta.url));
const { WebSocketServer: Server } = require("ws") as { WebSocketServer: typeof WebSocketServer };
const upstreamRequire = createRequire(new URL("../packages/upstream-orchestration/package.json", import.meta.url));
const { decodeUnknownSync } = await import(upstreamRequire.resolve("effect/Schema"));

const token = "thread-search-engine-bearer-canary-unique";
const proofSecret = "thread-search-readiness-canary-unique";
const engineEnvironmentId = "2fe0a0b8-fa1b-4df7-93e7-6c10d01ffc4e";
const root = "app://commonswarm";
const date = "2026-12-08T00:00:00Z";
const settledAt = "2026-12-07T00:00:00Z";
const threadA = "thread:project:11111111-1111-4111-8111-111111111111:22222222-2222-4222-8222-222222222222";
const childThread = "thread:project:11111111-1111-4111-8111-111111111111:44444444-4444-4444-8444-444444444444";
const foreignThread = "thread:project:11111111-1111-4111-8111-111111111111:33333333-3333-4333-8333-333333333333";
const projectA = "project-a";
const foreignProject = "project-b";

const seat: StockBinding = {
  ownerId: "owner", workspaceId: "workspace-a", seatId: "seat-a", projectId: projectA, threadId: threadA,
  engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "binding-a", epoch: 1,
  role: "owner", canWrite: true, runtimeCeiling: "approval-required", provider: "codex",
};
const localOwnerSeat: StockBinding = { ...seat, localOwner: true };
const host: StockBinding = {
  kind: "host", ownerId: "owner", workspaceId: "workspace-a", seatId: "", projectId: "", threadId: "",
  engineId: "local", deviceId: "device-a", deviceGeneration: 1, bindingId: "", epoch: 0,
  role: "owner", canWrite: true, localOwner: true, keyId: "key-1", allowedProviders: ["codex"],
};
const cleanFor = (scope: StockBinding) => (value: unknown) => cleanStockValue(value, scope, (text) => text.includes(token));

const threadRow = (id: string, projectId: string, title: string, extra: Record<string, unknown> = {}) => ({
  id, projectId, title, createdBy: "user", creationSource: "web", providerInstanceId: "codex",
  modelSelection: { instanceId: "codex", model: "gpt-5.4" }, runtimeMode: "approval-required", interactionMode: "default",
  branch: null, worktreePath: null, activeProviderThreadId: null, latestRunId: null, activeRunId: null, status: "idle",
  latestUserMessageAt: null, hasActionableProposedPlan: false, providerInstanceHistory: [], itemCount: 0,
  visibleItemCount: 0, createdAt: date, updatedAt: date, archivedAt: date, settledOverride: "settled", settledAt,
  lastVisitedAt: date, deletedAt: null, ...extra,
});
const ownRow = threadRow(threadA, projectA, "Own archived thread", { tags: ["ship"], group: { id: "grp", name: "Launch" } });
const foreignThreadRow = threadRow(foreignThread, projectA, "Seat C private title");
const foreignProjectRow = threadRow(threadA, foreignProject, "Workspace B private title");
const projects = [
  { id: projectA, title: "Allowed project", defaultModelSelection: null, createdAt: date, updatedAt: date, scripts: [] },
  { id: foreignProject, title: "Workspace B private project", defaultModelSelection: null, createdAt: date, updatedAt: date },
];
const match = (threadId: string, projectId: string, snippet: string, extra: Record<string, unknown> = {}) => ({
  threadId, projectId, source: "assistant", snippet, messageCreatedAt: date, quality: 1, hits: 2, ...extra,
});
const searchReply = {
  matches: [
    match(threadA, projectA, "Own scoped snippet", { messageId: "message-1" }),
    match(foreignThread, projectA, "Seat C private snippet"),
    match(threadA, foreignProject, "Workspace B private snippet"),
    match(threadA, projectA, `leak ${token}`),
    match(threadA, projectA, "Clean snippet with secret messageId", { messageId: `msg-${token}` }),
    match(threadA, projectA, "Clean snippet with exact secret messageId", { messageId: token }),
    match(childThread, projectA, "Child family snippet"),
    match(threadA, projectA, "Bad source", { source: "system" }),
  ],
  snapshotSequence: 187,
  threads: [foreignThreadRow],
};
const noForeign = (data: unknown) =>
  assert.doesNotMatch(JSON.stringify(data), new RegExp(["Seat C", "Workspace B", "33333333-3333", foreignProject, token, "187"].join("|")));

test("thread search, older settled and archived inputs are pinned to the seat project and stripped of compact flags; host scope is refused", () => {
  assert.equal(stockDisposition("rpc", "orchestration.searchThreads"), "scoped_read");
  assert.equal(stockDisposition("rpc", "orchestration.getOlderSettledThreads"), "scoped_read");
  assert.equal(stockDisposition("rpc", "orchestration.getArchivedShellSnapshot"), "scoped_read");
  assert.equal(stockDisposition("rpc", "orchestration.searchThreadStream"), "unavailable");
  assert.equal(stockDisposition("subscription", "orchestration.searchThreadStream"), "unavailable");
  const input = (method: string, raw: unknown, scope: StockBinding = seat) => scopedRpcInput(method, raw, scope, () => false);

  assert.deepEqual(input("orchestration.searchThreads", {
    query: "  deploy  ", limit: 20, titlesOnly: true, projectIds: [foreignProject], environmentLabel: "Laptop",
    olderSettledBefore: date, threadId: foreignThread,
  }), { query: "deploy", projectIds: [projectA], limit: 20, titlesOnly: true });
  assert.deepEqual(input("orchestration.searchThreads", { query: "ok" }), { query: "ok", projectIds: [projectA] });
  for (const bad of [
    { query: "a" }, { query: "  a  " }, { query: "q".repeat(201) }, { query: "bad\u0000q" }, { query: 12 },
    { query: "deploy", limit: 0 }, { query: "deploy", limit: 51 }, { query: "deploy", limit: 1.5 }, { query: "deploy", titlesOnly: "yes" },
  ]) {
    assert.equal(input("orchestration.searchThreads", bad), null, JSON.stringify(bad));
  }

  assert.deepEqual(input("orchestration.getOlderSettledThreads", {
    before: { settledAt, threadId: threadA, extra: 1 }, limit: 25, projectIds: [foreignProject], compactShell: true, compactIds: true,
  }), { before: { settledAt, threadId: threadA }, projectIds: [projectA], limit: 25 });
  assert.deepEqual(input("orchestration.getOlderSettledThreads", { before: { settledAt }, limit: 0 }),
    { before: { settledAt }, projectIds: [projectA], limit: 0 });
  for (const bad of [
    { limit: 10 }, { before: { settledAt: "yesterday" }, limit: 10 }, { before: { settledAt }, limit: 51 },
    { before: { settledAt }, limit: -1 }, { before: { settledAt, threadId: "../x" }, limit: 10 }, { before: settledAt, limit: 10 },
  ]) {
    assert.equal(input("orchestration.getOlderSettledThreads", bad), null, JSON.stringify(bad));
  }

  assert.deepEqual(input("orchestration.getArchivedShellSnapshot", { compactShell: true, compactIds: true }), {});

  for (const [method, raw] of [
    ["orchestration.searchThreads", { query: "deploy" }],
    ["orchestration.getOlderSettledThreads", { before: { settledAt }, limit: 10 }],
    ["orchestration.getArchivedShellSnapshot", {}],
    ["orchestration.getNativeChildWork", { threadId: threadA }],
    ["orchestration.getWorkflowScript", { threadId: threadA, scriptPath: "a.ts" }],
    ["orchestration.stopWorkflow", { threadId: threadA, subagentId: "node-1" }],
    ["orchestration.searchThreadStream", { query: "deploy" }],
  ] as const) {
    assert.equal(input(method, raw, host), null, `host scope must refuse ${method}`);
  }
});

test("thread search output keeps only the seat's own or admitted family threads in its project and cleans snippets", () => {
  const out = scopedThreadSearchResult(searchReply, seat, cleanFor(seat));
  assert(out);
  const decoded = decodeUnknownSync(OrchestrationV2SearchThreadsResult)(out);
  assert.deepEqual(decoded.matches.map((row: { snippet: string }) => row.snippet), ["Own scoped snippet"]);
  assert.deepEqual(Object.keys(out).sort(), ["matches"], "engine threads and snapshotSequence are never forwarded");
  assert.deepEqual((out.matches as Array<Record<string, unknown>>)[0], {
    threadId: threadA, projectId: projectA, source: "assistant", snippet: "Own scoped snippet", messageCreatedAt: date,
    quality: 1, hits: 2, messageId: "message-1",
  });
  noForeign(out);

  const family = scopedThreadSearchResult(searchReply, localOwnerSeat, cleanFor(localOwnerSeat), new Set([threadA, childThread]));
  assert.deepEqual((family?.matches as Array<{ threadId: string }>).map((row) => row.threadId), [threadA, childThread]);
  const remoteFamily = scopedThreadSearchResult(searchReply, seat, cleanFor(seat), new Set([threadA, childThread]));
  assert.deepEqual((remoteFamily?.matches as Array<{ threadId: string }>).map((row) => row.threadId), [threadA],
    "only the local owner reaches family threads");

  const long = scopedThreadSearchResult({ matches: [match(threadA, projectA, "s".repeat(500))] }, seat, cleanFor(seat));
  assert.equal(((long?.matches as Array<{ snippet: string }>)[0]!.snippet).length, 240);
  const straddling = scopedThreadSearchResult(
    { matches: [match(threadA, projectA, `${"s".repeat(235)}${token}`)] }, seat, cleanFor(seat),
  );
  assert.deepEqual(straddling, { matches: [] }, "a secret cut by the 240 limit is still caught");
  const messageId = "message:thread%3Aproject%3A".padEnd(160, "x");
  const encoded = scopedThreadSearchResult({ matches: [
    match(threadA, projectA, "Visible", { messageId }),
    match(threadA, projectA, "Hidden", { messageId: messageId + token + "%3Aend" }),
  ] }, seat, cleanFor(seat));
  assert.deepEqual((encoded?.matches as Array<{ messageId: string }>).map(row => row.messageId), [messageId]);
  const secretMessageId = scopedThreadSearchResult(
    {
      matches: [
        match(threadA, projectA, "Clean snippet", { messageId: `msg-${token}` }),
        match(threadA, projectA, "Clean snippet 2", { messageId: token }),
      ],
    },
    seat,
    cleanFor(seat),
  );
  assert.deepEqual(secretMessageId, { matches: [] }, "syntactically valid messageId containing a registered secret must drop the match");
  decodeUnknownSync(OrchestrationV2SearchThreadsResult)(long);

  assert.deepEqual(scopedThreadSearchResult({ matches: [] }, seat, cleanFor(seat)), { matches: [] });
  assert.equal(scopedThreadSearchResult({ threads: [] }, seat, cleanFor(seat)), null);
  assert.equal(scopedThreadSearchResult(searchReply, host, cleanFor(host)), null);
});

test("archived and older settled pages drop foreign threads and projects, recount from kept rows, and refuse compact replies", () => {
  const ctx = { admittedFamilyIds: new Set([threadA]) };
  const archived = scopedThreadShellPage("archived", {
    schemaVersion: 9, snapshotSequence: 187, projects, threads: [ownRow, foreignThreadRow, foreignProjectRow],
  }, seat, cleanFor(seat), ctx);
  assert(archived);
  const decodedArchived = decodeUnknownSync(OrchestrationV2ArchivedShellSnapshot)(archived);
  assert.deepEqual(decodedArchived.threads.map((row: { id: string }) => row.id), [threadA]);
  assert.deepEqual(decodedArchived.projects.map((row: { id: string }) => row.id), [projectA]);
  assert.deepEqual([...decodedArchived.threads[0].tags], ["ship"]);
  assert.equal(archived.snapshotSequence, 0);
  noForeign(archived);

  const older = scopedThreadShellPage("olderSettled", {
    snapshotSequence: 187, threads: [ownRow, foreignThreadRow, foreignProjectRow],
    counts: [{ projectId: projectA, count: 99 }, { projectId: foreignProject, count: 42 }],
  }, seat, cleanFor(seat), ctx);
  assert(older);
  decodeUnknownSync(OrchestrationV2OlderSettledThreadsPage)(older);
  assert.deepEqual(older.counts, [{ projectId: projectA, count: 1 }], "counts are recounted, never forwarded");
  noForeign(older);

  const countsOnly = scopedThreadShellPage("olderSettled", {
    snapshotSequence: 3, threads: [], counts: [{ projectId: projectA, count: 99 }],
  }, seat, cleanFor(seat), ctx);
  assert.deepEqual(countsOnly, { snapshotSequence: 0, threads: [], counts: [] });

  const onlyForeign = scopedThreadShellPage("archived", {
    schemaVersion: 2, snapshotSequence: 1, projects, threads: [foreignThreadRow],
  }, seat, cleanFor(seat), ctx);
  assert.deepEqual(onlyForeign, { schemaVersion: 2, snapshotSequence: 0, projects: [], threads: [] });

  for (const compact of [
    { schemaVersion: 2, snapshotSequence: 1, projects, threads: [ownRow], compactShell: true },
    { schemaVersion: 2, snapshotSequence: 1, projects, threads: [ownRow], ids: ["x"] },
  ]) {
    assert.equal(scopedThreadShellPage("archived", compact, seat, cleanFor(seat), ctx), null);
  }
  assert.equal(scopedThreadShellPage("archived", { projects, threads: [ownRow] }, host, cleanFor(host)), null);
});

async function startEngine(t: TestContext) {
  const requests: Array<{ id: string; tag: string; payload: unknown }> = [];
  const server = createServer((req, res) => {
    const url = new URL(req.url!, "http://127.0.0.1");
    if (url.pathname.endsWith("/desktop-readiness")) {
      res.end(deriveDesktopReadinessProof(proofSecret, url.searchParams.get("challenge")!));
      return;
    }
    res.setHeader("content-type", "application/json");
    if (url.pathname === "/api/auth/session") {
      res.end(JSON.stringify({ authenticated: true, permissions: ["orchestration:read", "orchestration:operate"] }));
    } else if (url.pathname.endsWith("/environment")) {
      res.end(JSON.stringify({
        environmentId: engineEnvironmentId, orchestrationProtocolVersion: 2, serverVersion: "1.0.0",
        platform: { os: "darwin", arch: "arm64" }, capabilities: {},
      }));
    } else {
      res.statusCode = 404;
      res.end("{}");
    }
  });
  const ws = new Server({ noServer: true });
  let upstream: WebSocket | undefined;
  server.on("upgrade", (req, socket, head) => {
    ws.handleUpgrade(req, socket, head, (connection) => {
      upstream = connection;
      connection.on("message", (bytes) => {
        const request = JSON.parse(bytes.toString());
        if (request._tag !== "Request") return;
        requests.push(request);
        const value = request.tag === "orchestration.searchThreads"
          ? searchReply
          : request.tag === "orchestration.getOlderSettledThreads"
            ? { snapshotSequence: 187, threads: [ownRow, foreignThreadRow, foreignProjectRow], counts: [{ projectId: projectA, count: 99 }] }
            : request.tag === "orchestration.getArchivedShellSnapshot"
              ? { schemaVersion: 2, snapshotSequence: 187, projects, threads: [ownRow, foreignThreadRow, foreignProjectRow] }
              : undefined;
        if (value !== undefined) {
          connection.send(JSON.stringify({ _tag: "Exit", requestId: request.id, exit: { _tag: "Success", value } }));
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
    port: address.port, generation: 1, token, readinessSecret: proofSecret, expiresAt: Date.now() + 600_000, engineEnvironmentId,
  };
  return { lease, requests };
}

test("the bridge forwards scoped search, older settled and archived reads with pinned inputs and filtered replies", { timeout: 15_000 }, async (t) => {
  const engine = await startEngine(t);
  const frame = { url: root + "/index.html" };
  const window = { mainFrame: frame, send() {} };
  const caller = { sender: window, senderFrame: frame };
  const events: StockSocketEvent[] = [];
  const listeners = new Set<(_event: unknown, data: unknown) => void>();
  const context = (): PinnedAccountContext => ({
    userId: "owner", loginId: "login-a", workspaceId: "workspace-a", viewGeneration: 1, isCurrent: () => true,
  });
  const bridge = new StockEngineBridge({
    getWindow: () => window, getContext: context, getLease: () => engine.lease, origins: new Set([root]),
    resolveBinding: async (_ctx, thread) => (thread === threadA ? { ...seat, role: "viewer", canWrite: false } : null),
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
      return bridge.invoke(pair[0] as keyof typeof DESKTOP_STOCK_CHANNELS, caller, payload);
    },
    on: (channel, listener) => { assert.equal(channel, DESKTOP_STOCK_EVENT); listeners.add(listener); },
    removeListener: (_channel, listener) => { listeners.delete(listener); },
  });
  const reply = async (id: string) => {
    const deadline = Date.now() + 5_000;
    for (;;) {
      const found = events.find((event) => event.kind === "message" && JSON.parse(event.frame!).requestId === id);
      if (found) return JSON.parse(found.frame!) as { _tag: string; exit: { _tag: string; value?: any } };
      if (Date.now() > deadline) assert.fail(`timed out waiting for ${id}`);
      await new Promise((done) => setTimeout(done, 5));
    }
  };
  const reg = await ipc.register({ threadId: threadA, seatId: "seat-a" }) as { ok: boolean; data: { reference: string } };
  assert.equal(reg.ok, true);
  const reference = reg.data.reference;
  assert.equal((await ipc.open({ reference, id: "socket", path: "ws", headers: [] }) as { ok: boolean }).ok, true);
  const openDeadline = Date.now() + 5_000;
  while (!events.some((event) => event.id === "socket" && event.kind === "open")) {
    if (Date.now() > openDeadline) assert.fail("timed out waiting for socket open");
    await new Promise((done) => setTimeout(done, 5));
  }
  const send = (id: string, tag: string, payload: unknown) =>
    ipc.send({ reference, id: "socket", frame: JSON.stringify({ _tag: "Request", id, tag, payload, headers: [] }) });

  await send("1", "orchestration.searchThreads", { query: "snippet", projectIds: [foreignProject], environmentLabel: "Laptop" });
  const search = await reply("1");
  assert.equal(search.exit._tag, "Success");
  decodeUnknownSync(OrchestrationV2SearchThreadsResult)(search.exit.value);
  assert.deepEqual(search.exit.value.matches.map((row: { snippet: string }) => row.snippet), ["Own scoped snippet"]);

  await send("2", "orchestration.getOlderSettledThreads", {
    before: { settledAt: date }, limit: 10, projectIds: [foreignProject], compactShell: true, compactIds: true,
  });
  const older = await reply("2");
  assert.equal(older.exit._tag, "Success");
  decodeUnknownSync(OrchestrationV2OlderSettledThreadsPage)(older.exit.value);
  assert.deepEqual(older.exit.value.counts, [{ projectId: projectA, count: 1 }]);

  await send("3", "orchestration.getArchivedShellSnapshot", { compactShell: true, compactIds: true });
  const archived = await reply("3");
  assert.equal(archived.exit._tag, "Success");
  decodeUnknownSync(OrchestrationV2ArchivedShellSnapshot)(archived.exit.value);
  assert.deepEqual(archived.exit.value.threads.map((row: { id: string }) => row.id), [threadA]);

  await send("4", "orchestration.searchThreads", { query: "x" });
  assert.equal((await reply("4")).exit._tag, "Failure");
  await send("5", "orchestration.searchThreadStream", { query: "snippet" });
  assert.equal((await reply("5")).exit._tag, "Failure");

  assert.deepEqual(engine.requests.map((request) => [request.tag, request.payload]), [
    ["orchestration.searchThreads", { query: "snippet", projectIds: [projectA] }],
    ["orchestration.getOlderSettledThreads", { before: { settledAt: date }, projectIds: [projectA], limit: 10 }],
    ["orchestration.getArchivedShellSnapshot", {}],
  ]);
  noForeign(events.filter((event) => event.kind === "message").map((event) => event.frame));
});
