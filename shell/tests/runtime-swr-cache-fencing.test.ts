/**
 * Runtime and Cloud Transport single-flight, fenced SWR cache, 1-RTT bootstrap,
 * and bounded parallel batch security-fencing regression suite.
 */
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";

import {
  CloudAuthExpiredError,
  CloudTransportAdapter,
  type RealtimeChannelPort,
} from "../packages/cloud-transport/src/index.ts";
import type {
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  GoTrueAuthPort,
  PinnedAccountContext,
  ShellSessionTokens,
  SubscriptionHandle,
  TransportReadRequest,
} from "../packages/contracts/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  StaleContextError,
  WorkspaceController,
  createInProcessLockPort,
} from "../packages/runtime/src/index.ts";

const API_URL = "https://api.commonswarm.com";
const CALLBACK_URL = "https://commonswarm.com/app";

const USER_1 = "11111111-1111-4111-8111-111111111111";
const threadAgent = {
  principal_id: "e8888888-8888-4888-8888-888888888888", name: "Reviewer", owner_user_id: USER_1,
  is_thread_agent: true, transport: "local", model: null, turn_only: false, revoked_at: null,
};
const USER_2 = "22222222-2222-4222-8222-222222222222";
const WS_A = "33333333-3333-4333-8333-333333333331";
const WS_B = "33333333-3333-4333-8333-333333333332";
const CH_A1 = "44444444-4444-4444-8444-444444444401";
const CH_A2 = "44444444-4444-4444-8444-444444444402";
const CH_B1 = "44444444-4444-4444-8444-444444444403";
const FILE_BRAIN_A = "55555555-5555-4555-8555-555555555501";
const FILE_ATT_A = "55555555-5555-4555-8555-555555555502";
const TODO_A1 = "66666666-6666-4666-8666-666666666601";

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });

function createTrackedStorage() {
  const map = new Map<string, string>();
  return {
    map,
    getItem(key: string): string | null {
      return map.has(key) ? map.get(key)! : null;
    },
    setItem(key: string, value: string): void {
      map.set(key, value);
    },
    removeItem(key: string): void {
      map.delete(key);
    },
  };
}

function createMockGoTrue(): GoTrueAuthPort {
  let seq = 0;
  return {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      return `${API_URL}/auth/v1/authorize?provider=${provider}&redirect_to=${encodeURIComponent(redirectTo)}&code_challenge=${codeChallenge}&state=${state}`;
    },
    async exchangePkceCode(input) {
      seq += 1;
      const code = typeof input === "string" ? input : input.code;
      const userId = code.includes("user2") ? USER_2 : USER_1;
      const tokens: ShellSessionTokens = {
        accessToken: fakeJwt({ sub: userId, session_id: `sess-${seq}` }),
        refreshToken: `ref-${seq}-secret-token`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: {
          id: userId,
          email: userId === USER_2 ? "other@example.test" : "owner@example.test",
          displayName: userId === USER_2 ? "Other Member" : "The Owner",
        },
      };
      return tokens;
    },
    async verifyUser(accessToken) {
      const payload = JSON.parse(Buffer.from(accessToken.split(".")[1]!, "base64url").toString("utf8")) as { sub: string };
      return {
        id: payload.sub,
        email: payload.sub === USER_2 ? "other@example.test" : "owner@example.test",
        displayName: payload.sub === USER_2 ? "Other Member" : "The Owner",
      };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: fakeJwt({ sub: USER_1, session_id: "sess-refreshed" }),
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_1, email: "owner@example.test", displayName: "The Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
}

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makePinned(overrides: Partial<PinnedAccountContext> & { isCurrent?: (ws?: string | null) => boolean } = {}): PinnedAccountContext {
  const loginId = overrides.loginId ?? "login-1";
  const userId = overrides.userId ?? USER_1;
  const viewGeneration = overrides.viewGeneration ?? 1;
  return {
    loginId,
    userId,
    viewGeneration,
    isCurrent: overrides.isCurrent ?? (() => true),
  };
}

function createFakeCloud(options: {
  readonly supportBootstrap?: boolean;
  readonly bootstrapErrorCode?: string;
} = {}) {
  const supportBootstrap = options.supportBootstrap !== false;
  const bootstrapErrorCode = options.bootstrapErrorCode ?? "invalid_request";
  const counts: Record<string, number> = {};
  const bump = (key: string) => {
    counts[key] = (counts[key] ?? 0) + 1;
  };
  let authExpiredCallback: ((reason: string) => void) | null = null;
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

  const makeConvMsg = (wsId: string, convId: string, label: string) => ({
    id: `${convId.slice(0, 8)}-0000-4000-8000-000000000001`,
    workspace_id: wsId,
    conversation_id: convId,
    kind: "note",
    body: `Secret message for ${label}`,
    from_kind: "user",
    from: USER_1,
    thread_root_id: null,
    created_at: "2026-12-10T10:00:00.000Z",
    attachments: [
      {
        file_id: FILE_ATT_A,
        version_n: 1,
        name: "notes.txt",
        content_type: "text/plain",
        size_bytes: 12,
        download_url: "https://api.commonswarm.com/storage/v1/object/sign/secret-signed-url",
      },
    ],
  });

  const fetcher: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    const path = url.pathname;
    const body = typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : null;
    const auth = new Headers(init?.headers).get("authorization") ?? "";
    const jwtSub = auth.startsWith("Bearer ")
      ? (JSON.parse(Buffer.from(auth.slice(7).split(".")[1]!, "base64url").toString("utf8")) as { sub?: string }).sub ?? USER_1
      : USER_1;

    if (path === "/rest/v1/workspaces") {
      bump("workspaces");
      if (jwtSub === USER_2) {
        return json([{ workspace_id: WS_B, name: "User2 Workspace", role: "owner", org_id: "org-2", archived_at: null }]);
      }
      return json([
        { workspace_id: WS_A, name: "Workspace A", role: "owner", org_id: "org-1", archived_at: null },
        { workspace_id: WS_B, name: "Workspace B", role: "owner", org_id: "org-1", archived_at: null },
      ]);
    }
    if (path === "/rest/v1/member_profiles") {
      bump("members");
      return json([
        {
          user_id: jwtSub,
          display_name: jwtSub === USER_2 ? "Other Member" : "The Owner",
          email: "u@example.test",
          role: "owner",
          revoked_at: null,
        },
        {
          user_id: "11111111-1111-4111-8111-111111111199",
          display_name: null,
          email: "fallback-only-secret@example.test",
          role: "member",
          revoked_at: null,
        },
      ]);
    }
    if (path === "/rest/v1/agent_principals") {
      bump("roster");
      return json(url.searchParams.get("workspace_id")?.includes(WS_A) ? [threadAgent] : []);
    }
    if (path === "/rest/v1/files") {
      bump("files");
      const wsFilter = url.searchParams.get("workspace_id") ?? "";
      if (wsFilter.includes(WS_A)) {
        return json([
          {
            file_id: FILE_BRAIN_A,
            name: "brain--runbook.md",
            content_type: "text/markdown",
            size_bytes: 24,
            sha256: "abc",
            current_version: 1,
            uploaded_by: USER_1,
            created_at: "2026-12-10T10:00:00.000Z",
            download_url: "https://api.commonswarm.com/storage/v1/object/sign/should-never-persist",
          },
        ]);
      }
      return json([]);
    }
    if (path === "/rest/v1/rpc/home_overview") {
      bump("home_overview");
      const nowIso = new Date().toISOString();
      return json({
        viewer_user_id: jwtSub,
        generated_at: nowIso,
        workspaces: [
          { workspace_id: WS_A, people: [], needs_you: { asks: [], assigned: [], waiting: [] } },
          { workspace_id: WS_B, people: [], needs_you: { asks: [], assigned: [], waiting: [] } },
        ],
      });
    }
    if (path === "/rest/v1/rpc/decision_queue") {
      bump("decision_queue");
      const wsId = String(body?.p_workspace_id ?? WS_A).toLowerCase();
      if (wsId === WS_A) {
        return json({
          workspace_id: WS_A,
          generated_at: "2026-12-10T10:00:00.000Z",
          total: 1,
          truncated: false,
          asks: [
            {
              signal_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
              from: { kind: "user", id: USER_1, name: "The Owner" },
              body: "PRIVATE_ASK_PROMPT_SECRET https://api.commonswarm.com/storage/v1/object/sign/ask-secret",
              created_at: "2026-12-10T10:00:00.000Z",
              until: "2026-12-11T10:00:00.000Z",
              conversation_id: CH_A1,
              conversation_kind: "general",
              reraised: null,
            },
          ],
        });
      }
      return json({ workspace_id: wsId, generated_at: "2026-12-10T10:00:00.000Z", total: 0, truncated: false, asks: [] });
    }
    if (path === "/rest/v1/rpc/waiting_todos_page") {
      bump("waiting_todos");
      const wsId = String(body?.p_workspace_id ?? WS_A).toLowerCase();
      if (wsId === WS_A) {
        return json({
          workspace_id: WS_A,
          generated_at: "2026-12-10T10:00:00.000Z",
          total: 1,
          truncated: false,
          todos: [
            {
              todo_id: TODO_A1,
              title: "PRIVATE_WAITING_TODO_SECRET",
              state: "open",
              due_on: null,
              reason: "assigned",
              agent_id: null,
              state_at: "2026-12-10T10:00:00.000Z",
              placement: "workspace",
              channel_id: null,
              notes_preview: "PRIVATE_WAITING_TODO_NOTES_SECRET",
            },
          ],
        });
      }
      return json({ workspace_id: wsId, generated_at: "2026-12-10T10:00:00.000Z", total: 0, truncated: false, todos: [] });
    }
    if (path === "/rest/v1/rpc/ask_choices") {
      bump("ask_choices");
      return json({ asks: [] });
    }
    if (path === "/rest/v1/rpc/memory_search") {
      bump("memory_search");
      const wsId = String(body?.p_workspace_id ?? WS_A).toLowerCase();
      return json({
        workspace_id: wsId,
        untrusted_content: true,
        memories:
          wsId === WS_A
            ? [
                {
                  memory_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1",
                  subject: "PRIVATE_BRAIN_SUBJECT_SECRET",
                  kind: "decision",
                  statement: "PRIVATE_BRAIN_MEMORY_SECRET https://api.commonswarm.com/storage/v1/object/sign/brain-secret",
                  evidence: ["PRIVATE_BRAIN_EVIDENCE_SECRET"],
                  revision: 1,
                  author_kind: "user",
                  author_id: USER_1,
                  created_at: "2026-12-10T10:00:00.000Z",
                  updated_at: "2026-12-10T10:00:00.000Z",
                },
              ]
            : [],
      });
    }
    if (path === "/functions/v1/read") {
      const resource = String(body?.resource ?? "");
      bump(`read:${resource}`);
      if (resource === "workspace_bootstrap") {
        if (!supportBootstrap) {
          return json({ error: bootstrapErrorCode, message: "Unsupported read resource." }, 400);
        }
        const wsList =
          jwtSub === USER_2
            ? [{ workspace_id: WS_B, name: "User2 Workspace", role: "owner", org_id: "org-2", archived_at: null }]
            : [
                { workspace_id: WS_A, name: "Workspace A", role: "owner", org_id: "org-1", archived_at: null },
                { workspace_id: WS_B, name: "Workspace B", role: "owner", org_id: "org-1", archived_at: null },
              ];
        const targetWs =
          jwtSub === USER_2
            ? WS_B
            : typeof body?.workspace_id === "string" && body.workspace_id.toLowerCase() === WS_B
              ? WS_B
              : WS_A;
        const convs =
          targetWs === WS_B
            ? [{ conversation_id: CH_B1, kind: "general", slug: "general", joined: true, unread_count: 0 }]
            : [
                { conversation_id: CH_A1, kind: "general", slug: "general", joined: true, unread_count: 0 },
                { conversation_id: CH_A2, kind: "public_channel", slug: "engineering", joined: true, unread_count: 0 },
                {
                  conversation_id: "44444444-4444-4444-8444-444444444499",
                  kind: "group_dm",
                  title: "Signed URL secret https://api.commonswarm.com/storage/v1/object/sign/dm-title-secret",
                  joined: true,
                  unread_count: 0,
                  participants: [
                    { kind: "user", id: USER_1, display_name: "The Owner" },
                    { kind: "user", id: "11111111-1111-4111-8111-111111111199", display_name: "fallback-only-secret@example.test" },
                  ],
                },
              ];
        const initialConv = convs[0]!.conversation_id;
        const msg = makeConvMsg(targetWs, initialConv, targetWs === WS_B ? "WS_B_SECRET" : "WS_A_SECRET");
        return json({
          workspaces: wsList,
          workspace_id: targetWs,
          conversations: convs,
          initial_conversation_id: initialConv,
          messages: [msg],
          next_after: { created_at: msg.created_at, id: msg.id },
          next_before: null,
          members: [
            { user_id: jwtSub, display_name: "The Owner", email: "o@example.test", role: "owner", revoked_at: null },
            {
              user_id: "11111111-1111-4111-8111-111111111199",
              display_name: null,
              email: "fallback-only-secret@example.test",
              role: "member",
              revoked_at: null,
            },
          ],
          agents: targetWs === WS_A ? [threadAgent] : [],
        });
      }
      if (resource === "conversations") {
        const wsId = String(body?.workspace_id ?? WS_A).toLowerCase();
        const convs =
          wsId === WS_B
            ? [{ conversation_id: CH_B1, kind: "general", slug: "general", joined: true, unread_count: 0 }]
            : [
                { conversation_id: CH_A1, kind: "general", slug: "general", joined: true, unread_count: 0 },
                { conversation_id: CH_A2, kind: "public_channel", slug: "engineering", joined: true, unread_count: 0 },
                {
                  conversation_id: "44444444-4444-4444-8444-444444444499",
                  kind: "group_dm",
                  title: "Signed URL secret https://api.commonswarm.com/storage/v1/object/sign/dm-title-secret",
                  joined: true,
                  unread_count: 0,
                  participants: [
                    { kind: "user", id: USER_1, display_name: "The Owner" },
                    { kind: "user", id: "11111111-1111-4111-8111-111111111199", display_name: "fallback-only-secret@example.test" },
                  ],
                },
              ];
        return json({ conversations: convs });
      }
      if (resource === "conversation_history") {
        const wsId = String(body?.workspace_id ?? WS_A).toLowerCase();
        const convId = String(body?.conversation_id ?? CH_A1).toLowerCase();
        const hasAfter = Boolean(body?.after_created_at || body?.after_id);
        const msg = makeConvMsg(wsId, convId, convId === CH_B1 ? "WS_B_SECRET" : convId === CH_A2 ? "WS_A_ENG" : "WS_A_GENERAL");
        return json({
          messages: hasAfter ? [] : [msg],
          next_after: { created_at: msg.created_at, id: msg.id },
          next_before: null,
        });
      }
      if (resource === "household") {
        const tool = String(body?.tool ?? "");
        bump(`household:${tool}`);
        if (tool === "todo_list") {
          const wsId = String(body?.workspace_id ?? WS_A).toLowerCase();
          return json({
            todos:
              wsId === WS_A
                ? [
                    {
                      todo_id: TODO_A1,
                      title: "Workspace A Task",
                      state: "open",
                      kind: "task",
                      version: 1,
                      created_at: "2026-12-10T10:00:00.000Z",
                      updated_at: "2026-12-10T10:00:00.000Z",
                    },
                  ]
                : [],
          });
        }
        if (tool === "todo_read") {
          return json({
            todo: {
              todo_id: TODO_A1,
              title: "Workspace A Task",
              notes: "Detailed notes for WS A",
              state: "open",
              kind: "task",
              version: 1,
              created_at: "2026-12-10T10:00:00.000Z",
              updated_at: "2026-12-10T10:00:00.000Z",
            },
            comments: [],
          });
        }
        return json({ todos: [] });
      }
      return json({});
    }
    if (path === "/functions/v1/command") {
      const cmd = (body?.command ?? {}) as Record<string, unknown>;
      const kind = String(cmd.kind ?? "");
      bump(`command:${kind}`);
      if (kind === "file_download_url") {
        const fileId = String(cmd.file_id ?? "");
        const content = fileId === FILE_BRAIN_A ? "# Runbook\n\nWorkspace A runbook" : `blob-${fileId}`;
        return json({
          status: "accepted",
          download_mode: "encrypted_v2_decrypted",
          download_path: null,
          content_type: fileId === FILE_BRAIN_A ? "text/markdown" : "application/octet-stream",
          content_b64: Buffer.from(content, "utf8").toString("base64"),
          content_warning: "Untrusted file content.",
        });
      }
      return json({ status: "accepted" });
    }
    return json({ error: "not_found" }, 404);
  };

  const realtime: RealtimeChannelPort = {
    async subscribeWorkspace(input) {
      authExpiredCallback = input.onAuthExpired;
      return { unsubscribe() {} };
    },
    async disconnect() {},
  };

  return {
    fetcher,
    realtime,
    counts,
    triggerAuthExpired(reason = "token_revoked") {
      authExpiredCallback?.(reason);
    },
  };
}

test("ShellConnectionManager keys single-flight and readCached by full scope and fences against stale in-flight completions after command, disconnect, auth_expired, and scope transitions", async () => {
  let nowMs = 1_000;
  let readCalls = 0;
  let onAuthExpiredHook: ((reason: string) => void) | null = null;
  const activeSignals: AbortSignal[] = [];
  let nextReadHandler:
    | ((pinned: PinnedAccountContext, req: TransportReadRequest, signal?: AbortSignal) => Promise<Record<string, unknown>>)
    | null = null;

  const transport: EnvironmentTransportPort = {
    getCapabilities(): EnvironmentCapabilities {
      return { kind: "cloud", realtime: true, uploads: true, localDaemon: false };
    },
    async connect() {},
    async disconnect() {},
    async subscribeWorkspaceSignals(_pinned, _ws, callbacks): Promise<SubscriptionHandle> {
      onAuthExpiredHook = callbacks.onAuthExpired;
      return { unsubscribe() {} };
    },
    async read<T>(pinned: PinnedAccountContext, req: TransportReadRequest, signal?: AbortSignal): Promise<T> {
      readCalls += 1;
      if (signal) activeSignals.push(signal);
      if (nextReadHandler) {
        return (await nextReadHandler(pinned, req, signal)) as T;
      }
      return { seq: readCalls, resource: req.resource, ws: req.workspaceId ?? null } as T;
    },
    async command<T>(): Promise<T> {
      return { status: "accepted" } as T;
    },
  };

  const conn = new ShellConnectionManager({ transport, now: () => nowMs });
  const pinnedA1 = makePinned({ loginId: "login-1", userId: USER_1, viewGeneration: 1 });

  // 1. Canonical payload keying + single-flight coalescing.
  const gate1 = createDeferred<Record<string, unknown>>();
  nextReadHandler = async () => gate1.promise;
  const p1 = conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { b: 2, a: 1 } }, 5_000);
  const p2 = conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { a: 1, b: 2 } }, 5_000);
  assert.equal(readCalls, 1, "Equivalent canonical payloads must coalesce into one single-flight read");
  gate1.resolve({ version: "v1" });
  assert.deepEqual(await Promise.all([p1, p2]), [{ version: "v1" }, { version: "v1" }]);

  // Fresh cache hit within TTL.
  nextReadHandler = null;
  const hit = await conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { a: 1, b: 2 } }, 5_000);
  assert.deepEqual(hit, { version: "v1" });
  assert.equal(readCalls, 1);

  // TTL expiry misses cache.
  nowMs += 6_000;
  const refreshed = await conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { a: 1, b: 2 } }, 5_000);
  assert.equal(readCalls, 2);
  assert.equal(refreshed.seq, 2);

  // 2. Older in-flight read completing AFTER command() must NOT populate cache or be joined by post-command read.
  const preCmdGate = createDeferred<Record<string, unknown>>();
  const postCmdGate = createDeferred<Record<string, unknown>>();
  let callIndex = 0;
  nextReadHandler = async () => {
    callIndex += 1;
    return callIndex === 1 ? preCmdGate.promise : postCmdGate.promise;
  };
  const preCmdRead = conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { tag: "race" } }, 10_000);
  await conn.command(pinnedA1, { commandId: randomUUID(), workspaceId: WS_A, command: { kind: "noop" } });
  const postCmdRead = conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { tag: "race" } }, 10_000);
  assert.equal(callIndex, 2, "Post-command read must never coalesce onto pre-command in-flight read");

  // Resolve pre-command read first; it MUST reject with StaleContextError and NOT populate cachedReads.
  preCmdGate.resolve({ stale: true });
  await assert.rejects(preCmdRead, StaleContextError);
  // Resolve post-command read second; it populates cachedReads with fresh data.
  postCmdGate.resolve({ stale: false, fresh: true });
  assert.deepEqual(await postCmdRead, { stale: false, fresh: true });
  const afterBoth = await conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { tag: "race" } }, 10_000);
  assert.deepEqual(afterBoth, { stale: false, fresh: true });

  // Also prove an old pre-command read resolving LAST rejects with StaleContextError and never populates cache.
  const preCmdLate = createDeferred<Record<string, unknown>>();
  nextReadHandler = async () => preCmdLate.promise;
  const lateReadPromise = conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { tag: "late" } }, 10_000);
  await conn.command(pinnedA1, { commandId: randomUUID(), workspaceId: WS_A, command: { kind: "noop" } });
  preCmdLate.resolve({ staleLate: true });
  await assert.rejects(lateReadPromise, StaleContextError);
  const callsBeforeVerify = readCalls;
  nextReadHandler = null;
  const verifiedFresh = await conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { tag: "late" } }, 10_000);
  assert.equal(readCalls, callsBeforeVerify + 1, "Pre-command in-flight read completing after command() must never populate cache");
  assert.equal(verifiedFresh.staleLate, undefined);

  // Uncoalesced read (home_overview) resolving after command() MUST also reject with StaleContextError.
  const uncoalescedPreCmdGate = createDeferred<Record<string, unknown>>();
  nextReadHandler = async () => uncoalescedPreCmdGate.promise;
  const uncoalescedPreCmd = conn.read(pinnedA1, { resource: "home_overview", workspaceId: WS_A });
  await conn.command(pinnedA1, { commandId: randomUUID(), workspaceId: WS_A, command: { kind: "noop" } });
  uncoalescedPreCmdGate.resolve({ staleOverview: true });
  await assert.rejects(uncoalescedPreCmd, StaleContextError);

  // Pre-reconnect read completing after connectWorkspace() (even for the same workspace) MUST reject with StaleContextError.
  const preReconnectGate = createDeferred<Record<string, unknown>>();
  nextReadHandler = async () => preReconnectGate.promise;
  const preReconnectRead = conn.read(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { tag: "reconnect" } });
  await conn.connectWorkspace(pinnedA1, WS_A, () => {});
  preReconnectGate.resolve({ staleBeforeReconnect: true });
  await assert.rejects(preReconnectRead, StaleContextError);

  // Outer post-await staleness check in readCached: invalidation between inner read() resolving
  // and readCached resuming MUST reject with StaleContextError for both maxAgeMs=0 and maxAgeMs>0.
  for (const maxAgeMs of [0, 10_000]) {
    const outerRaceGate = createDeferred<Record<string, unknown>>();
    nextReadHandler = async () => outerRaceGate.promise;
    const req = { resource: "files", workspaceId: WS_A, payload: { outerRace: maxAgeMs } };
    const firstCaller = conn.read(pinnedA1, req);
    const invalidator = firstCaller.then(() => {
      conn.invalidateReadCache(false);
    });
    const racingReadCached = conn.readCached(pinnedA1, req, maxAgeMs);
    outerRaceGate.resolve({ staleOuterRace: true, maxAgeMs });
    await invalidator;
    await assert.rejects(
      racingReadCached,
      StaleContextError,
      `readCached(maxAgeMs=${maxAgeMs}) must reject at outer post-await boundary when invalidated before resuming`,
    );
  }

  // 3. disconnect() aborts in-flight read synchronously and discards result even if transport ignores AbortSignal.
  const ignoreAbortGate = createDeferred<Record<string, unknown>>();
  let capturedSignal: AbortSignal | undefined;
  nextReadHandler = async (_p, _r, sig) => {
    capturedSignal = sig;
    return ignoreAbortGate.promise;
  };
  const inFlightBeforeDisconnect = conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { tag: "disc" } }, 10_000);
  await conn.disconnect("manual");
  assert.equal(capturedSignal?.aborted, true, "disconnect() must synchronously abort in-flight read signal");
  ignoreAbortGate.resolve({ leaked: true });
  await assert.rejects(inFlightBeforeDisconnect, StaleContextError);

  // 4. auth_expired clears cached reads and aborts in-flight reads.
  nextReadHandler = null;
  await conn.connectWorkspace(pinnedA1, WS_A, () => {});
  const authGate = createDeferred<Record<string, unknown>>();
  let authReadSignal: AbortSignal | undefined;
  nextReadHandler = async (_p, _r, sig) => {
    authReadSignal = sig;
    return authGate.promise;
  };
  const inFlightBeforeAuth = conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { tag: "auth" } }, 10_000);
  assert.ok(onAuthExpiredHook, "Expected realtime onAuthExpired callback");
  onAuthExpiredHook!("revoked");
  assert.equal(authReadSignal?.aborted, true, "auth_expired must abort in-flight read synchronously");
  authGate.resolve({ leakedAfterAuth: true });
  await assert.rejects(inFlightBeforeAuth, StaleContextError);

  // 5. Workspace switch, viewGeneration bump, and account switch abort prior scope reads and never share cache.
  nextReadHandler = null;
  await conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A }, 10_000);
  const wsGate = createDeferred<Record<string, unknown>>();
  let wsASignal: AbortSignal | undefined;
  nextReadHandler = async (_p, req, sig) => {
    if (req.workspaceId === WS_A) {
      wsASignal = sig;
      return wsGate.promise;
    }
    return { ws: req.workspaceId };
  };
  const wsARead = conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_A, payload: { page: 1 } }, 10_000);
  const wsBResult = await conn.readCached(pinnedA1, { resource: "files", workspaceId: WS_B, payload: { page: 1 } }, 10_000);
  assert.deepEqual(wsBResult, { ws: WS_B });
  assert.equal(wsASignal?.aborted, true, "Workspace switch must abort prior workspace in-flight reads");
  wsGate.resolve({ ws: WS_A });
  await assert.rejects(wsARead, StaleContextError);

  // viewGeneration bump must never hit previous viewGeneration cache and aborts old in-flight reads.
  nextReadHandler = null;
  const callsBeforeViewBump = readCalls;
  const pinnedA2 = makePinned({ loginId: "login-1", userId: USER_1, viewGeneration: 2 });
  await conn.readCached(pinnedA2, { resource: "files", workspaceId: WS_B, payload: { page: 1 } }, 10_000);
  assert.equal(readCalls, callsBeforeViewBump + 1, "viewGeneration bump must invalidate previous cached read");

  // Account switch must never hit previous account cache.
  const callsBeforeAcctSwitch = readCalls;
  const pinnedUser2 = makePinned({ loginId: "login-2", userId: USER_2, viewGeneration: 2 });
  await conn.readCached(pinnedUser2, { resource: "files", workspaceId: WS_B, payload: { page: 1 } }, 10_000);
  assert.equal(readCalls, callsBeforeAcctSwitch + 1, "Account switch must invalidate previous cached read");

  // 6. Independent caller abort on coalesced read only aborts underlying transport when last waiter aborts.
  const multiGate = createDeferred<Record<string, unknown>>();
  let sharedSignal: AbortSignal | undefined;
  nextReadHandler = async (_p, _r, sig) => {
    sharedSignal = sig;
    return multiGate.promise;
  };
  const abort1 = new AbortController();
  const abort2 = new AbortController();
  const r1 = conn.read(pinnedUser2, { resource: "files", workspaceId: WS_B, payload: { shared: 1 } }, abort1.signal);
  const r2 = conn.read(pinnedUser2, { resource: "files", workspaceId: WS_B, payload: { shared: 1 } }, abort2.signal);
  abort1.abort(new Error("caller1_cancelled"));
  await assert.rejects(r1, /caller1_cancelled/);
  assert.equal(sharedSignal?.aborted, false, "Aborting one waiter must not cancel shared read for remaining waiters");
  multiGate.resolve({ ok: true });
  assert.deepEqual(await r2, { ok: true });

  // 7. CloudAuthExpiredError thrown by a transport read propagates cleanly while wiping cached reads and aborting sibling reads.
  nextReadHandler = null;
  await conn.readCached(pinnedUser2, { resource: "files", workspaceId: WS_B, payload: { authCheck: 1 } }, 10_000);
  const siblingGate = createDeferred<Record<string, unknown>>();
  let siblingSignal: AbortSignal | undefined;
  nextReadHandler = async (_p, req, sig) => {
    if (req.resource === "members") {
      siblingSignal = sig;
      return siblingGate.promise;
    }
    throw new CloudAuthExpiredError("401 expired");
  };
  const siblingRead = conn.read(pinnedUser2, { resource: "members", workspaceId: WS_B });
  await assert.rejects(
    conn.read(pinnedUser2, { resource: "roster", workspaceId: WS_B }),
    (err: unknown) => err instanceof CloudAuthExpiredError,
  );
  assert.equal(siblingSignal?.aborted, true, "CloudAuthExpiredError must abort sibling in-flight reads");
  assert.equal(conn.getStatus(), "auth_expired");
  siblingGate.resolve({ leaked: true });
  await assert.rejects(siblingRead, StaleContextError);
  const callsBeforePostAuth = readCalls;
  nextReadHandler = null;
  await conn.readCached(pinnedUser2, { resource: "files", workspaceId: WS_B, payload: { authCheck: 1 } }, 10_000);
  assert.equal(readCalls, callsBeforePostAuth + 1, "CloudAuthExpiredError must clear cachedReads synchronously");
});

test("ShellConnectionManager ignores delayed Account A auth_expired errors after switching to Account B", async () => {
  let activeLoginId = "login-A";
  let activeUserId = USER_1;
  let activeWorkspaceId = WS_A;
  let readCalls = 0;

  let subAUnsubscribed = false;
  let subBUnsubscribed = false;
  let subAOnAuthExpired: ((reason: string) => void) | null = null;

  const accountACoalescedReadGate = createDeferred<Record<string, unknown>>();
  const accountAUncoalescedReadGate = createDeferred<Record<string, unknown>>();
  const accountACommandGate = createDeferred<Record<string, unknown>>();

  const transport: EnvironmentTransportPort = {
    getCapabilities(): EnvironmentCapabilities {
      return { kind: "cloud", realtime: true, uploads: true, localDaemon: false };
    },
    async connect() {},
    async disconnect() {},
    async subscribeWorkspaceSignals(pinned, _ws, callbacks): Promise<SubscriptionHandle> {
      if (pinned.loginId === "login-A") {
        subAOnAuthExpired = callbacks.onAuthExpired;
        return {
          unsubscribe() {
            subAUnsubscribed = true;
          },
        };
      }
      return {
        unsubscribe() {
          subBUnsubscribed = true;
        },
      };
    },
    async read<T>(pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> {
      readCalls += 1;
      if (pinned.loginId === "login-A") {
        if (req.resource === "home_overview") {
          return (await accountAUncoalescedReadGate.promise) as T;
        }
        return (await accountACoalescedReadGate.promise) as T;
      }
      return { account: pinned.loginId, resource: req.resource, seq: readCalls } as T;
    },
    async command<T>(pinned: PinnedAccountContext): Promise<T> {
      if (pinned.loginId === "login-A") {
        return (await accountACommandGate.promise) as T;
      }
      return { status: "accepted" } as T;
    },
  };

  const conn = new ShellConnectionManager({ transport });
  const observedStatuses: string[] = [];
  conn.onStatusChange((ev) => {
    observedStatuses.push(ev.status);
  });

  const pinnedA = makePinned({
    loginId: "login-A",
    userId: USER_1,
    viewGeneration: 1,
    isCurrent: (ws) =>
      activeLoginId === "login-A" &&
      activeUserId === USER_1 &&
      (!ws || ws.toLowerCase() === activeWorkspaceId.toLowerCase()),
  });
  const pinnedB = makePinned({
    loginId: "login-B",
    userId: USER_2,
    viewGeneration: 2,
    isCurrent: (ws) =>
      activeLoginId === "login-B" &&
      activeUserId === USER_2 &&
      (!ws || ws.toLowerCase() === activeWorkspaceId.toLowerCase()),
  });

  // Connect Account A and launch in-flight coalesced read, uncoalesced read, and command.
  await conn.connectWorkspace(pinnedA, WS_A, () => {});
  const pendingCoalescedA = conn.read(pinnedA, { resource: "files", workspaceId: WS_A });
  const pendingUncoalescedA = conn.read(pinnedA, { resource: "home_overview", workspaceId: WS_A });
  const pendingCommandA = conn.command(pinnedA, {
    commandId: randomUUID(),
    workspaceId: WS_A,
    command: { kind: "noop" },
  });

  // Switch active context to Account B, connect Account B, and warm Account B's readCached entry.
  activeLoginId = "login-B";
  activeUserId = USER_2;
  activeWorkspaceId = WS_B;
  await conn.connectWorkspace(pinnedB, WS_B, () => {});
  assert.equal(subAUnsubscribed, true, "Switching to Account B must unsubscribe Account A");
  assert.equal(conn.getStatus(), "connected");

  const warmB1 = await conn.readCached(pinnedB, { resource: "files", workspaceId: WS_B, payload: { b: 1 } }, 60_000);
  const readsAfterWarmB = readCalls;
  assert.equal(warmB1.account, "login-B");
  observedStatuses.length = 0;

  // Deliver delayed CloudAuthExpiredError from Account A across coalesced read, uncoalesced read, command, and realtime.
  accountACoalescedReadGate.reject(new CloudAuthExpiredError("account_a_coalesced_expired"));
  accountAUncoalescedReadGate.reject(new CloudAuthExpiredError("account_a_uncoalesced_expired"));
  accountACommandGate.reject(new CloudAuthExpiredError("account_a_command_expired"));
  subAOnAuthExpired?.("account_a_realtime_expired");

  await assert.rejects(pendingCoalescedA, StaleContextError);
  await assert.rejects(pendingUncoalescedA, StaleContextError);
  await assert.rejects(pendingCommandA, StaleContextError);

  // Account B's connection status, live subscription, and warm read cache MUST stay 100% intact.
  assert.equal(conn.getStatus(), "connected", "Delayed Account A auth_expired must never poison Account B status");
  assert.equal(subBUnsubscribed, false, "Delayed Account A auth_expired must never tear down Account B subscription");
  assert.ok(
    !observedStatuses.includes("auth_expired"),
    `Delayed Account A auth_expired must never emit auth_expired while Account B is active: ${JSON.stringify(observedStatuses)}`,
  );
  const warmB2 = await conn.readCached(pinnedB, { resource: "files", workspaceId: WS_B, payload: { b: 1 } }, 60_000);
  assert.deepEqual(warmB2, warmB1);
  assert.equal(readCalls, readsAfterWarmB, "Delayed Account A auth_expired must never purge Account B read cache");
});

test("WorkspaceController bootstrapInitialWorkspace uses 1-RTT bootstrap, falls back on HTTP 400 with zero errors, sanitizes SWR, and validates ownership", async () => {
  const storage = createTrackedStorage();
  const cloud = createFakeCloud({ supportBootstrap: true });
  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: createMockGoTrue(),
    storage,
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [CALLBACK_URL],
  });
  const { attempt } = accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: CALLBACK_URL });
  const { account: acc1 } = await accounts.completeOAuthCallback({
    rawCallbackUrl: `${CALLBACK_URL}?code=user1&state=${attempt.state}`,
    replaceUrl: () => {},
  });

  const transport = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
    fetcher: cloud.fetcher,
    realtime: cloud.realtime,
  });
  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection, storage });

  await controller.bootstrapInitialWorkspace();
  assert.equal(cloud.counts["read:workspace_bootstrap"], 1);
  assert.equal(cloud.counts["workspaces"] ?? 0, 0, "1-RTT bootstrap must avoid separate workspaces read");
  assert.equal(cloud.counts["read:conversations"] ?? 0, 0, "1-RTT bootstrap must avoid separate conversations read");
  assert.equal(cloud.counts["read:conversation_history"] ?? 0, 0, "1-RTT bootstrap must hydrate initial feed without extra history RTT");
  assert.equal(controller.getState().activeWorkspaceId, WS_A);
  assert.equal(controller.getState().signals.length, 1);
  assert.match(controller.getState().signals[0]!.body, /WS_A_SECRET/);
  assert.equal(controller.getState().waitingAsks.length, 1);
  assert.equal(controller.getState().waitingTodos.length, 1);

  // Also load Brain memories in WS_A, then switch away so saveCurrentWorkspaceSnapshot persists WS_A
  // while signals, Brain memories, Brain topics, waiting asks/todos, todos, and files are ALL loaded in memory.
  await controller.refreshBrainMemories();
  assert.equal(controller.getState().brainMemories.length, 1);
  await controller.selectWorkspace(WS_B);
  await controller.selectWorkspace(WS_A);

  // Inspect ALL persisted SWR entries: strictly closed metadata-only schema, ZERO free-text content or URLs.
  const swrKeyA = `cs:swr:v1:${acc1.loginId}:${USER_1}:${WS_A.toLowerCase()}`;
  const rawSwr = storage.getItem(swrKeyA);
  assert.ok(rawSwr, "Expected persisted SWR metadata snapshot");
  const allSwrText = [...storage.map.entries()]
    .filter(([k]) => k.startsWith("cs:swr:v1:"))
    .map(([, v]) => v)
    .join("\n");
  for (const forbidden of [
    "secret-token",
    "should-never-persist",
    "secret-signed-url",
    "WS_A_SECRET",
    "WS_B_SECRET",
    "Secret message for",
    "PRIVATE_BRAIN_SUBJECT_SECRET",
    "PRIVATE_BRAIN_MEMORY_SECRET",
    "PRIVATE_BRAIN_EVIDENCE_SECRET",
    "brain--runbook.md",
    "PRIVATE_ASK_PROMPT_SECRET",
    "PRIVATE_WAITING_TODO_SECRET",
    "PRIVATE_WAITING_TODO_NOTES_SECRET",
    "Workspace A Task",
    "o@example.test",
    "u@example.test",
    "fallback-only-secret@example.test",
    "dm-title-secret",
    "Signed URL secret",
  ]) {
    assert.ok(!allSwrText.includes(forbidden), `Persisted SWR must never contain free-text/private value: ${forbidden}`);
  }
  const parsedSwr = JSON.parse(rawSwr) as Record<string, unknown>;
  assert.deepEqual(
    Object.keys(parsedSwr).sort(),
    [
      "activeFeed",
      "agentNames",
      "channels",
      "conversations",
      "loginId",
      "members",
      "roster",
      "savedAtMs",
      "schemaVersion",
      "userId",
      "waitingAsksTotal",
      "waitingTodosTotal",
      "workspaceId",
    ],
    "Persisted SWR must use exact closed metadata-only schema",
  );
  assert.equal(parsedSwr.schemaVersion, 3);
  const persistedMembers = parsedSwr.members as Array<Record<string, unknown>>;
  assert.equal(persistedMembers.length, 2);
  for (const m of persistedMembers) {
    assert.deepEqual(Object.keys(m).sort(), ["revokedAt", "role", "userId"]);
  }
  const persistedAgents = parsedSwr.roster as Array<Record<string, unknown>>;
  assert.equal(persistedAgents[0]?.isThreadAgent, true);
  assert.deepEqual(Object.keys(persistedAgents[0]!).sort(),
    ["isThreadAgent", "model", "name", "ownerUserId", "principalId", "transport", "turnOnly"]);
  const persistedConversations = parsedSwr.conversations as Array<Record<string, unknown>>;
  assert.equal(persistedConversations.length, 1);
  assert.deepEqual(Object.keys(persistedConversations[0]!).sort(), [
    "conversationId",
    "kind",
    "lastActivityAt",
    "peerAgentId",
    "peerUserId",
    "readThroughAt",
    "readThroughId",
    "soleActiveAgentId",
    "unreadCount",
  ]);
  assert.equal(parsedSwr.waitingAsksTotal, 1);
  assert.equal(parsedSwr.waitingTodosTotal, 1);
  assert.equal(parsedSwr.activeSignals, undefined);
  assert.equal(parsedSwr.brainMemories, undefined);
  assert.equal(parsedSwr.brainTopics, undefined);
  assert.equal(parsedSwr.waitingAsks, undefined);
  assert.equal(parsedSwr.waitingTodos, undefined);
  assert.equal(parsedSwr.files, undefined);
  assert.equal(parsedSwr.todos, undefined);
  assert.equal(parsedSwr.overview, undefined);
  assert.equal(parsedSwr.h0Credentials, undefined);

  // Returning restart with same storage restores structural metadata synchronously (with zero persisted message/Brain/waiting bodies)
  // before network finishes, then revalidates full authoritative content over the network.
  const accounts2 = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: createMockGoTrue(),
    storage,
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [CALLBACK_URL],
  });
  await accounts2.restorePersistedAccount();
  const transport2 = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    getAccessToken: (pinned, signal) => accounts2.getValidAccessToken(pinned, { signal }),
    fetcher: cloud.fetcher,
    realtime: cloud.realtime,
  });
  const controller2 = new WorkspaceController({
    accounts: accounts2,
    connection: new ShellConnectionManager({ transport: transport2 }),
    storage,
  });
  let sawSyncMetadataSwr = false;
  let sawAnySyncSignalBody = false;
  const unsubSync = controller2.subscribe(() => {
    const st = controller2.getState();
    if (st.listsLoaded && st.channels.length === 2 && st.activeFeed !== null) {
      sawSyncMetadataSwr = true;
      if (st.signals.length > 0 || st.brainMemories.length > 0 || st.waitingAsks.length > 0 || st.waitingTodos.length > 0) {
        sawAnySyncSignalBody = true;
      }
    }
  });
  const bootPromise = controller2.bootstrapInitialWorkspace({ preferredWorkspaceId: WS_A });
  assert.equal(controller2.getState().roster[0]?.isThreadAgent, true);
  assert.equal(sawSyncMetadataSwr, true, "Returning restart must restore persisted SWR metadata synchronously");
  assert.equal(sawAnySyncSignalBody, false, "Cold SWR restore must never hydrate persisted free-text message/Brain/waiting bodies");
  unsubSync();
  await bootPromise;
  assert.equal(controller2.getState().signals.length, 1, "Authoritative network revalidation must populate live signals");

  // Tampered persisted SWR (mismatched userId, extra root key, legacy v2 schema, or extra nested member/conversation/channel keys) MUST be rejected and deleted.
  const tamperedPayloads: Array<{ readonly label: string; readonly payload: Record<string, unknown> }> = [
    { label: "mismatched userId", payload: { ...parsedSwr, userId: USER_2 } },
    { label: "extra free-text root key", payload: { ...parsedSwr, activeSignals: [{ body: "injected" }] } },
    { label: "agent thread flag must be a boolean",
      payload: { ...parsedSwr, roster: [{ ...persistedAgents[0], isThreadAgent: "true" }] } },
    { label: "agent private thread is not cacheable",
      payload: { ...parsedSwr, roster: [{ ...persistedAgents[0], threadId: "personal" }] } },
    { label: "legacy v2 schema", payload: { ...parsedSwr, schemaVersion: 2 } },
    {
      label: "extra nested member displayName",
      payload: {
        ...parsedSwr,
        members: [
          {
            ...((parsedSwr.members as Record<string, unknown>[])[0] ?? {}),
            displayName: "leaked@example.test",
          },
        ],
      },
    },
    {
      label: "extra nested conversation title",
      payload: {
        ...parsedSwr,
        conversations: [
          {
            ...((parsedSwr.conversations as Record<string, unknown>[])[0] ?? {}),
            title: "https://api.commonswarm.com/storage/v1/object/sign/leaked",
          },
        ],
      },
    },
    {
      label: "extra nested channel key",
      payload: {
        ...parsedSwr,
        channels: [
          {
            ...((parsedSwr.channels as Record<string, unknown>[])[0] ?? {}),
            injectedBody: "should_reject",
          },
        ],
      },
    },
  ];
  for (const { label, payload } of tamperedPayloads) {
    storage.setItem(swrKeyA, JSON.stringify(payload));
    const controllerTampered = new WorkspaceController({
      accounts: accounts2,
      connection: new ShellConnectionManager({ transport: transport2 }),
      storage,
    });
    let sawTamperedHydration = false;
    controllerTampered.subscribe(() => {
      if (controllerTampered.getState().listsLoaded && controllerTampered.getState().channels.length > 0) {
        sawTamperedHydration = true;
      }
    });
    const tamperedPromise = controllerTampered.bootstrapInitialWorkspace({ preferredWorkspaceId: WS_A });
    assert.equal(sawTamperedHydration, false, `Tampered SWR (${label}) must never hydrate synchronously`);
    assert.equal(storage.getItem(swrKeyA), null, `Tampered SWR (${label}) must be deleted on validation failure`);
    await tamperedPromise;
  }

  // Fallback path against older deployed Edge function returning HTTP 400 invalid_request with ZERO user-visible errors.
  const oldCloud = createFakeCloud({ supportBootstrap: false, bootstrapErrorCode: "invalid_request" });
  const oldTransport = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
    fetcher: oldCloud.fetcher,
    realtime: oldCloud.realtime,
  });
  const oldController = new WorkspaceController({
    accounts,
    connection: new ShellConnectionManager({ transport: oldTransport }),
  });
  const seenErrors: (string | null)[] = [];
  oldController.subscribe(() => {
    seenErrors.push(oldController.getState().error);
  });
  await oldController.bootstrapInitialWorkspace();
  assert.equal(oldCloud.counts["read:workspace_bootstrap"], 1);
  assert.equal(oldCloud.counts["workspaces"], 1);
  assert.equal(oldCloud.counts["read:conversations"], 1);
  assert.equal(oldController.getState().signals.length, 1);
  assert.ok(seenErrors.every((e) => e === null), `HTTP 400 fallback must produce zero user-visible errors, got: ${JSON.stringify(seenErrors)}`);
});

test("WorkspaceController wipes ALL persisted SWR on sign-out, sign-out-all, account switch, and auth_expired", async () => {
  const swrKeysIn = (storage: ReturnType<typeof createTrackedStorage>) =>
    [...storage.map.keys()].filter((k) => k.startsWith("cs:swr:v1:"));

  // A. Account switch wipes ALL persisted SWR entries.
  {
    const storage = createTrackedStorage();
    const cloud = createFakeCloud({ supportBootstrap: true });
    const accounts = new ShellAccountManager({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      goTrue: createMockGoTrue(),
      storage,
      locks: createInProcessLockPort(),
      registeredCallbackUrls: [CALLBACK_URL],
    });
    const { attempt: a1 } = accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: CALLBACK_URL });
    const { account: acc1 } = await accounts.completeOAuthCallback({
      rawCallbackUrl: `${CALLBACK_URL}?code=user1&state=${a1.state}`,
      replaceUrl: () => {},
    });
    const transport = new CloudTransportAdapter({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
      fetcher: cloud.fetcher,
      realtime: cloud.realtime,
    });
    const controller = new WorkspaceController({
      accounts,
      connection: new ShellConnectionManager({ transport }),
      storage,
    });
    await controller.bootstrapInitialWorkspace();
    assert.ok(swrKeysIn(storage).length > 0, "Expected SWR keys after bootstrap");

    // Add second account (switches active account from user1 -> user2).
    const { attempt: a2 } = accounts.beginOAuthSignIn({ provider: "github", purpose: "add-account", callbackUrl: CALLBACK_URL });
    await accounts.completeOAuthCallback({
      rawCallbackUrl: `${CALLBACK_URL}?code=user2&state=${a2.state}`,
      replaceUrl: () => {},
    });
    assert.deepEqual(swrKeysIn(storage), [], "Account switch must wipe ALL persisted SWR entries");
    assert.equal(controller.getState().signals.length, 0);

    // Bootstrap user2, then switchAccount back to acc1 -> must wipe ALL persisted SWR entries again.
    await controller.bootstrapInitialWorkspace();
    assert.ok(swrKeysIn(storage).length > 0);
    await accounts.switchAccount(acc1.loginId);
    assert.deepEqual(swrKeysIn(storage), [], "switchAccount must wipe ALL persisted SWR entries");

    // Bootstrap acc1 again, then signOutAll -> must wipe ALL persisted SWR entries.
    await controller.bootstrapInitialWorkspace();
    assert.ok(swrKeysIn(storage).length > 0);
    await accounts.signOutAll();
    assert.deepEqual(swrKeysIn(storage), [], "signOutAll must wipe ALL persisted SWR entries");
  }

  // B. Single signOut (both active and inactive) wipes ALL persisted SWR entries.
  {
    const storage = createTrackedStorage();
    const cloud = createFakeCloud({ supportBootstrap: true });
    const accounts = new ShellAccountManager({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      goTrue: createMockGoTrue(),
      storage,
      locks: createInProcessLockPort(),
      registeredCallbackUrls: [CALLBACK_URL],
    });
    const { attempt: a1 } = accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: CALLBACK_URL });
    const { account: acc1 } = await accounts.completeOAuthCallback({
      rawCallbackUrl: `${CALLBACK_URL}?code=user1&state=${a1.state}`,
      replaceUrl: () => {},
    });
    const { attempt: a2 } = accounts.beginOAuthSignIn({ provider: "github", purpose: "add-account", callbackUrl: CALLBACK_URL });
    const { account: acc2 } = await accounts.completeOAuthCallback({
      rawCallbackUrl: `${CALLBACK_URL}?code=user2&state=${a2.state}`,
      replaceUrl: () => {},
    });
    const transport = new CloudTransportAdapter({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
      fetcher: cloud.fetcher,
      realtime: cloud.realtime,
    });
    const controller = new WorkspaceController({
      accounts,
      connection: new ShellConnectionManager({ transport }),
      storage,
    });
    await controller.bootstrapInitialWorkspace();
    assert.ok(swrKeysIn(storage).length > 0);

    // Sign out inactive account acc1 while acc2 is active -> wipes ALL persisted SWR.
    await accounts.signOut(acc1.loginId);
    assert.deepEqual(swrKeysIn(storage), [], "Signing out an inactive account must wipe ALL persisted SWR entries");

    // Re-hydrate acc2 and sign out active account acc2 -> wipes ALL persisted SWR.
    await controller.selectWorkspace(WS_B);
    assert.ok(swrKeysIn(storage).length > 0);
    await accounts.signOut(acc2.loginId);
    assert.deepEqual(swrKeysIn(storage), [], "Signing out the active account must wipe ALL persisted SWR entries");
  }

  // C. auth_expired (connection status + noteSessionExpired) wipes ALL persisted SWR entries.
  {
    const storage = createTrackedStorage();
    const cloud = createFakeCloud({ supportBootstrap: true });
    const accounts = new ShellAccountManager({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      goTrue: createMockGoTrue(),
      storage,
      locks: createInProcessLockPort(),
      registeredCallbackUrls: [CALLBACK_URL],
    });
    const { attempt } = accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: CALLBACK_URL });
    await accounts.completeOAuthCallback({
      rawCallbackUrl: `${CALLBACK_URL}?code=user1&state=${attempt.state}`,
      replaceUrl: () => {},
    });
    const transport = new CloudTransportAdapter({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
      fetcher: cloud.fetcher,
      realtime: cloud.realtime,
    });
    const controller = new WorkspaceController({
      accounts,
      connection: new ShellConnectionManager({ transport }),
      storage,
    });
    await controller.bootstrapInitialWorkspace();
    assert.ok(swrKeysIn(storage).length > 0);

    cloud.triggerAuthExpired("session_revoked");
    assert.deepEqual(swrKeysIn(storage), [], "Realtime auth_expired must wipe ALL persisted SWR entries");
    assert.equal(controller.getState().authRecoveryRequired, true);

    // Re-hydrate after recovery and verify noteSessionExpired() also wipes ALL persisted SWR entries.
    await controller.bootstrapInitialWorkspace();
    assert.ok(swrKeysIn(storage).length > 0);
    controller.noteSessionExpired();
    assert.deepEqual(swrKeysIn(storage), [], "noteSessionExpired must wipe ALL persisted SWR entries");
    assert.equal(controller.getState().authRecoveryRequired, true);
  }
});

test("WorkspaceController in-memory LRU caches stay workspace-scoped, clear on switch/sign-out, and call URL.revokeObjectURL on eviction and clear", async () => {
  const storage = createTrackedStorage();
  const cloud = createFakeCloud({ supportBootstrap: true });
  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    goTrue: createMockGoTrue(),
    storage,
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [CALLBACK_URL],
  });
  const { attempt } = accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: CALLBACK_URL });
  const { account: acc1 } = await accounts.completeOAuthCallback({
    rawCallbackUrl: `${CALLBACK_URL}?code=user1&state=${attempt.state}`,
    replaceUrl: () => {},
  });
  const transport = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
    fetcher: cloud.fetcher,
    realtime: cloud.realtime,
  });
  const controller = new WorkspaceController({
    accounts,
    connection: new ShellConnectionManager({ transport }),
    storage,
  });

  await controller.bootstrapInitialWorkspace();

  // Warm feedCache, brainPageCache, todoDetailCache, and attachmentBlobCache in WS_A.
  await controller.prefetchFeed({ kind: "channel", channelId: CH_A2 });
  const historyBeforeSwitch = cloud.counts["read:conversation_history"] ?? 0;
  await controller.selectFeed({ kind: "channel", channelId: CH_A2 });
  assert.equal(cloud.counts["read:conversation_history"] ?? 0, historyBeforeSwitch, "Prefetched feed must render instantaneously from feedCache");

  await controller.openBrainTopic({ fileId: FILE_BRAIN_A });
  const downloadsAfterBrain1 = cloud.counts["command:file_download_url"] ?? 0;
  await controller.openBrainTopic({ fileId: FILE_BRAIN_A });
  assert.equal(cloud.counts["command:file_download_url"] ?? 0, downloadsAfterBrain1, "Repeated Brain page open must hit brainPageCache");

  await controller.readTodoDetail(TODO_A1);
  const todoReadsAfter1 = cloud.counts["household:todo_read"] ?? 0;
  await controller.readTodoDetail(TODO_A1);
  assert.equal(cloud.counts["household:todo_read"] ?? 0, todoReadsAfter1, "Repeated Todo detail open must hit todoDetailCache");

  // Intercept URL.revokeObjectURL to verify revocation on LRU eviction and workspace switch.
  const revokedUrls: string[] = [];
  const origRevoke = URL.revokeObjectURL;
  URL.revokeObjectURL = (url: string) => {
    revokedUrls.push(url);
  };
  try {
    await controller.loadAttachmentBlob({ fileId: FILE_ATT_A, versionN: 1 });
    const downloadsAfterAtt1 = cloud.counts["command:file_download_url"] ?? 0;
    await controller.loadAttachmentBlob({ fileId: FILE_ATT_A, versionN: 1 });
    assert.equal(cloud.counts["command:file_download_url"] ?? 0, downloadsAfterAtt1, "Repeated attachment blob read must hit attachmentBlobCache");
    controller.registerAttachmentObjectUrl(FILE_ATT_A, 1, "blob:https://commonswarm.com/att-ws-a-1");

    // Fill past MAX_CACHED_ATTACHMENT_BLOBS (16) to force LRU eviction of oldest entry.
    for (let i = 1; i <= 17; i += 1) {
      const fid = `77777777-7777-4777-8777-${String(i).padStart(12, "0")}`;
      await controller.loadAttachmentBlob({ fileId: fid, versionN: 1 });
      controller.registerAttachmentObjectUrl(fid, 1, `blob:https://commonswarm.com/evict-${i}`);
    }
    assert.ok(
      revokedUrls.includes("blob:https://commonswarm.com/att-ws-a-1"),
      "LRU eviction from attachmentBlobCache must call URL.revokeObjectURL",
    );

    // Workspace switch A -> B must synchronously clear all local caches and revoke all remaining blob URLs.
    const revokedBeforeSwitch = revokedUrls.length;
    await controller.selectWorkspace(WS_B);
    assert.ok(
      revokedUrls.length > revokedBeforeSwitch,
      "Workspace switch must call URL.revokeObjectURL for every cached attachment blob URL",
    );
    assert.ok(revokedUrls.includes("blob:https://commonswarm.com/evict-17"));
    assert.ok(controller.getState().signals.every((s) => !s.body.includes("WS_A_SECRET")));

    // Sign-out clears everything cleanly.
    await accounts.signOut(acc1.loginId);
    assert.equal(controller.getState().channels.length, 0);
  } finally {
    URL.revokeObjectURL = origRevoke;
  }
});

test("CloudTransportAdapter bounds parallel ask_choices and signal_reactions batch concurrency and honors AbortSignal", async () => {
  const signalIds = Array.from(
    { length: 450 },
    (_, i) => `88888888-8888-4888-8888-${String(i + 1).padStart(12, "0")}`,
  );
  let active = 0;
  let peak = 0;
  let fetchCalls = 0;

  const fetcher: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    fetchCalls += 1;
    active += 1;
    if (active > peak) peak = active;
    try {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(resolve, 15);
        init?.signal?.addEventListener(
          "abort",
          () => {
            clearTimeout(timer);
            reject(init.signal?.reason ?? new Error("Aborted"));
          },
          { once: true },
        );
      });
      if (url.pathname === "/rest/v1/rpc/ask_choices") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { p_signal_ids?: string[] };
        const ids = body.p_signal_ids ?? [];
        return new Response(
          JSON.stringify({
            asks: ids.map((id) => ({
              signal_id: id,
              multi: false,
              options: [
                { id: "yes", label: "Yes" },
                { id: "no", label: "No" },
              ],
              answer: null,
            })),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.pathname === "/rest/v1/signal_reactions") {
        const filter = url.searchParams.get("signal_id") ?? "";
        const match = /^in\.\(([^)]+)\)$/.exec(filter);
        const ids = match ? match[1]!.split(",") : [];
        return new Response(
          JSON.stringify(
            ids.map((id, idx) => ({
              reaction_id: `99999999-9999-4999-8999-${String(idx + 1).padStart(12, "0")}`,
              signal_id: id,
              kind: "user",
              id: USER_1,
              emoji: "thumbs_up",
              created_at: "2026-12-10T10:00:00.000Z",
            })),
          ),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
    } finally {
      active -= 1;
    }
  };

  const adapter = new CloudTransportAdapter({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    getAccessToken: async () => fakeJwt({ sub: USER_1 }),
    fetcher,
  });
  const pinned = makePinned();

  // 1. ask_choices: 9 chunks of 50 -> parallelized (>1) and bounded (<=4), exact order preserved.
  active = 0;
  peak = 0;
  fetchCalls = 0;
  const askRes = await adapter.read<{ asks: Array<{ signalId: string }> }>(pinned, {
    resource: "ask_choices",
    workspaceId: WS_A,
    payload: { signalIds },
  });
  assert.equal(fetchCalls, 9);
  assert.ok(peak > 1 && peak <= 4, `Expected ask_choices concurrency in 2..4, got ${peak}`);
  assert.equal(askRes.asks.length, 450);
  assert.equal(askRes.asks[0]!.signalId, signalIds[0]);
  assert.equal(askRes.asks[449]!.signalId, signalIds[449]);

  // 2. signal_reactions: 9 chunks of 50 -> parallelized (>1) and bounded (<=4), exact order preserved.
  active = 0;
  peak = 0;
  fetchCalls = 0;
  const reactRes = await adapter.read<{ reactions: Array<{ signal_id: string }>; truncated: boolean }>(pinned, {
    resource: "signal_reactions",
    workspaceId: WS_A,
    payload: { signalIds },
  });
  assert.equal(fetchCalls, 9);
  assert.ok(peak > 1 && peak <= 4, `Expected signal_reactions concurrency in 2..4, got ${peak}`);
  assert.equal(reactRes.reactions.length, 450);
  assert.equal(reactRes.reactions[0]!.signal_id, signalIds[0]);
  assert.equal(reactRes.reactions[449]!.signal_id, signalIds[449]);

  // 3. Pre-aborted signal makes zero network requests.
  fetchCalls = 0;
  const preAborted = new AbortController();
  preAborted.abort(new Error("already_aborted"));
  await assert.rejects(
    adapter.read(pinned, { resource: "ask_choices", workspaceId: WS_A, payload: { signalIds } }, preAborted.signal),
    /already_aborted/,
  );
  assert.equal(fetchCalls, 0);

  // 4. Mid-flight AbortSignal cancels in-flight batches and prevents queued batches from starting.
  fetchCalls = 0;
  const midAbort = new AbortController();
  setTimeout(() => midAbort.abort(new Error("mid_flight_abort")), 5);
  await assert.rejects(
    adapter.read(pinned, { resource: "signal_reactions", workspaceId: WS_A, payload: { signalIds } }, midAbort.signal),
    /mid_flight_abort/,
  );
  assert.ok(fetchCalls <= 4, `Mid-flight abort must stop queued batches from launching (launched ${fetchCalls})`);
});

test("ShellConnectionManager.read bypassSingleFlight skips active single-flight coalescing and aborts cleanly on scope switch", async () => {
  const gates: Array<{ resolve: (v: Record<string, unknown>) => void; signal?: AbortSignal }> = [];
  const transport = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: false,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    read: async (_pinned: PinnedAccountContext, _req: unknown, signal?: AbortSignal) =>
      new Promise<Record<string, unknown>>((resolve, reject) => {
        if (signal?.aborted) {
          reject(signal.reason ?? new Error("Aborted"));
          return;
        }
        const entry = { resolve, signal };
        gates.push(entry);
        signal?.addEventListener("abort", () => reject(signal.reason ?? new Error("Aborted")), { once: true });
      }),
    command: async () => ({}),
    subscribeWorkspaceSignals: async () => ({ unsubscribe: () => {} }),
  };

  const conn = new ShellConnectionManager({ transport: transport as never });
  let activeWs = WS_A;
  const pinnedA: PinnedAccountContext = {
    loginId: "login-bypass",
    userId: USER_1,
    workspaceId: WS_A,
    viewGeneration: 1,
    isCurrent: (ws?: string | null) => ws === undefined || ws === activeWs,
  };

  // Start a coalesced read, then an overlapping bypassSingleFlight read on the exact same resource.
  const sharedRead = conn.read(pinnedA, { resource: "members", workspaceId: WS_A });
  const joinedRead = conn.read(pinnedA, { resource: "members", workspaceId: WS_A });
  assert.equal(gates.length, 1, "Default concurrent reads coalesce into one transport call");

  const bypassRead = conn.read(pinnedA, { resource: "members", workspaceId: WS_A }, undefined, {
    bypassSingleFlight: true,
  });
  assert.equal(gates.length, 2, "bypassSingleFlight: true must issue an independent fresh transport call");

  gates[1]!.resolve({ members: [{ user_id: USER_1, role: "owner" }], fresh: true });
  const freshRes = await bypassRead;
  assert.equal(freshRes.fresh, true);
  gates[0]!.resolve({ members: [{ user_id: USER_1, role: "owner" }], fresh: false });
  const [r1, r2] = await Promise.all([sharedRead, joinedRead]);
  assert.equal(r1.fresh, false);
  assert.equal(r2.fresh, false);

  // Verify an in-flight bypassSingleFlight read aborts and rejects with StaleContextError on workspace switch.
  const bypassToAbort = conn.read(pinnedA, { resource: "members", workspaceId: WS_A }, undefined, {
    bypassSingleFlight: true,
  });
  assert.equal(gates.length, 3);
  activeWs = WS_B;
  const pinnedB: PinnedAccountContext = {
    loginId: "login-bypass",
    userId: USER_1,
    workspaceId: WS_B,
    viewGeneration: 2,
    isCurrent: (ws?: string | null) => ws === undefined || ws === activeWs,
  };
  const wsBRead = conn.read(pinnedB, { resource: "members", workspaceId: WS_B });
  assert.equal(gates[2]!.signal?.aborted, true, "Scope switch must abort in-flight bypassSingleFlight read");
  await assert.rejects(bypassToAbort, (err: unknown) => err instanceof StaleContextError);
  gates[3]!.resolve({ members: [] });
  await wsBRead;
});
