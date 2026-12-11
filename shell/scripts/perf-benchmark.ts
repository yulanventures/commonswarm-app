/**
 * Reproducible, deterministic full-stack performance benchmark suite for CommonSwarm.
 *
 * Measures exact p50 and p95 wall-clock milliseconds across real production classes:
 * - Real built web bundle (`shell/apps/web/dist`) loaded in headless Chromium (Playwright)
 * - Real `ShellAccountManager`, `CloudTransportAdapter`, `ShellConnectionManager`, `WorkspaceController`
 * - Real `DesktopHost`, `StockEngineBridge`, `stock-ipc.ts`, `HostBroker`, `BrokerIpcServer` (UDS)
 * - Real loopback HTTP/WS engine + DPoP `openLocalOwnerSession` + `DesktopLocalProviderAuthManager`
 *
 * Run:
 *   node --import tsx shell/scripts/perf-benchmark.ts [--json <out-path>] [--skip-browser]
 */
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { extname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

import type { WebSocket, WebSocketServer } from "../apps/desktop/node_modules/@types/ws/index.d.ts";
import { DESKTOP_APP_ORIGIN, DESKTOP_CUSTOM_CALLBACK_URL, DESKTOP_IPC_CHANNELS } from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { DesktopLocalProviderAuthManager } from "../apps/desktop/src/local-provider-auth.ts";
import { StockBridgePool } from "../apps/desktop/src/stock-bridge-pool.ts";
import { type StockEngineLease, type StockSocketEvent } from "../apps/desktop/src/stock-engine-bridge.ts";
import {
  observeStockEnvironment,
  readLocalStockEnvironments,
  readStockEnvironment,
  readStockMarker,
  readStockSocketUrl,
  releaseAllLocalStockSeats,
  releaseStockSeat,
  selectStockSeat,
  stockFetch,
  stockSocket,
} from "../apps/web/src/upstream-shims/lib/stock-ipc.ts";
import { CloudTransportAdapter, type RealtimeChannelPort } from "../packages/cloud-transport/src/index.ts";
import type { GoTrueAuthPort, PinnedAccountContext, ShellSessionTokens, WorkspaceSignalEvent } from "../packages/contracts/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
} from "../packages/runtime/src/index.ts";
import { parseOwnerControlKeyRow } from "../packages/session-client/src/owner-pairing.ts";
import { HostBroker } from "../../src/host/broker/broker.ts";
import {
  computeEngineThreadIdSha256,
  generateHostDeviceIdentity,
  generateRelayTicketSigningKey,
  RELAY_TICKET_AUDIENCE,
  RELAY_TICKET_ISSUER,
  signRelayTicketJwt,
} from "../../src/host/broker/crypto.ts";
import { BrokerIpcServer } from "../../src/host/broker/ipc.ts";
import { createDefaultHostPolicy, writePrivateBrokerJsonSync } from "../../src/host/broker/policy.ts";
import { deriveHostIdentityFingerprints } from "../../src/host/cli/fingerprints.ts";
import { ensureHostStateDir, resolveHostStatePaths, writeHostEnrollmentFile, writeHostIdentityFile } from "../../src/host/cli/state.ts";
import { EngineAdapter } from "../../src/host/engine-adapter/client.ts";
import { deriveDesktopReadinessProof } from "../../src/host/engine-adapter/embedded-launcher.ts";
import { openLocalOwnerSession } from "../../src/host/engine-adapter/local-owner-session.ts";

const SCRIPT_DIR = resolve(fileURLToPath(import.meta.url), "..");
const SHELL_ROOT = resolve(SCRIPT_DIR, "..");
const WEB_DIST_DIR = resolve(SHELL_ROOT, "apps/web/dist");

const desktopRequire = createRequire(new URL("../apps/desktop/package.json", import.meta.url));
const { WebSocketServer: WsServer } = desktopRequire("ws") as { WebSocketServer: typeof WebSocketServer };

// Deterministic realistic network/subsystem latency model (ms)
const LATENCY = {
  cloudBaseMs: 32,
  cloudConversationsMs: 38,
  cloudHistoryMs: 42,
  cloudFilesMs: 48,
  cloudTodosMs: 52,
  cloudOverviewMs: 85,
  cloudDecisionQueueMs: 46,
  cloudAskChoicesMs: 36,
  cloudWaitingTodosMs: 42,
  cloudMemorySearchMs: 45,
  cloudCommandMs: 45,
  cloudStorageGetMs: 50,
  realtimeConnectMs: 65,
  engineHttpMs: 4,
  engineShellMs: 14,
  engineLaunchMs: 12,
  engineDpopTokenMs: 14,
  engineProjectionMs: 8,
  browserAssetLatencyMs: 6,
} as const;

const USER_ID = "11111111-1111-4111-8111-111111111111";
const PEER_USER_ID = "11111111-1111-4111-8111-111111111112";
const WS_A = "33333333-3333-4333-8333-333333333331";
const WS_B = "33333333-3333-4333-8333-333333333332";
const CH_GENERAL = "44444444-4444-4444-8444-444444444401";
const CH_ENG = "44444444-4444-4444-8444-444444444402";
const CH_DESIGN = "44444444-4444-4444-8444-444444444403";
const CH_OPS = "44444444-4444-4444-8444-444444444404";
const DM_AGENT_A = "55555555-5555-4555-8555-555555555501";
const DM_HUMAN = "55555555-5555-4555-8555-555555555502";
const AGENT_A_ID = "66666666-6666-4666-8666-666666666601";
const AGENT_B_ID = "66666666-6666-4666-8666-666666666602";
const BINDING_A_ID = "77777777-7777-4777-8777-777777777701";
const BINDING_B_ID = "77777777-7777-4777-8777-777777777702";
const THREAD_A_ID = "thread:project:11111111-1111-4111-8111-111111111111:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const THREAD_B_ID = "thread:project:11111111-1111-4111-8111-111111111111:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const PROJECT_ID = "project-main";
const ENGINE_ENV_ID = "0fe0a0b8-fa1b-4df7-93e7-6c10d01ffc4e";
const BRAIN_FILE_1 = "88888888-8888-4888-8888-888888888801";
const BRAIN_FILE_2 = "88888888-8888-4888-8888-888888888802";
const IMAGE_FILE_1 = "88888888-8888-4888-8888-888888888811";
const TODO_1 = "99999999-9999-4999-8999-999999999901";
const ASK_1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaa01";
const API_URL = "https://api.commonswarm.com";
const CALLBACK_URL = "https://commonswarm.com/app";

function sleep(ms: number): Promise<void> {
  return ms <= 0 ? Promise.resolve() : new Promise((r) => setTimeout(r, ms));
}

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });

export interface MetricResult {
  readonly name: string;
  readonly p50Ms: number;
  readonly p95Ms: number;
  readonly samples: readonly number[];
  readonly extra?: Readonly<Record<string, number | string>>;
}

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx]!.toFixed(2));
}

async function measure(
  name: string,
  iterations: number,
  fn: (iter: number) => Promise<void>,
  extra?: () => Readonly<Record<string, number | string>>,
): Promise<MetricResult> {
  process.stderr.write(`[bench] ${name} ... `);
  const samples: number[] = [];
  for (let i = 0; i < iterations; i += 1) {
    const start = performance.now();
    await fn(i);
    samples.push(Number((performance.now() - start).toFixed(2)));
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const p50 = percentile(sorted, 50);
  process.stderr.write(`p50=${p50}ms\n`);
  return {
    name,
    p50Ms: p50,
    p95Ms: percentile(sorted, 95),
    samples,
    ...(extra ? { extra: extra() } : {}),
  };
}

async function measureWithSetup(
  name: string,
  iterations: number,
  setup: (iter: number) => Promise<() => Promise<void>>,
  extra?: () => Readonly<Record<string, number | string>>,
): Promise<MetricResult> {
  process.stderr.write(`[bench] ${name} ... `);
  const samples: number[] = [];
  for (let i = 0; i < iterations; i += 1) {
    const run = await setup(i);
    const start = performance.now();
    await run();
    samples.push(Number((performance.now() - start).toFixed(2)));
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const p50 = percentile(sorted, 50);
  process.stderr.write(`p50=${p50}ms\n`);
  return {
    name,
    p50Ms: p50,
    p95Ms: percentile(sorted, 95),
    samples,
    ...(extra ? { extra: extra() } : {}),
  };
}

function createGoTrueMock(): GoTrueAuthPort {
  let seq = 0;
  return {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode() {
      seq += 1;
      const tokens: ShellSessionTokens = {
        accessToken: fakeJwt({ sub: USER_ID, session_id: `sess-${seq}` }),
        refreshToken: `ref-${seq}`,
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
        accessToken: fakeJwt({ sub: USER_ID, session_id: "sess-refreshed" }),
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
}

function makeMessages(conversationId: string, count = 40) {
  const baseMs = Date.parse("2026-12-10T10:00:00.000Z");
  return Array.from({ length: count }, (_, idx) => {
    const id = `${conversationId.slice(0, 8)}-0000-4000-8000-${String(idx + 1).padStart(12, "0")}`;
    return {
      id,
      workspace_id: WS_A,
      conversation_id: conversationId,
      kind: idx === count - 1 ? "ask" : "note",
      body: `Message #${idx + 1} in conversation ${conversationId.slice(-4)} with [[architecture]] context and details.`,
      from_kind: idx % 2 === 0 ? "user" : "agent",
      from: idx % 2 === 0 ? USER_ID : AGENT_A_ID,
      thread_root_id: null,
      created_at: new Date(baseMs + idx * 1000).toISOString(),
    };
  });
}

function createCloudSimulator(options: {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly identityPubEd25519: string;
  readonly secretBoxPubX25519: string;
  readonly secretBoxPubSig: string;
  readonly keyId: string;
  readonly keyPubP256: string;
}) {
  const counts: Record<string, number> = {};
  const dynamicBindings: Array<Record<string, unknown>> = [
    {
      binding_id: BINDING_A_ID,
      binding_epoch: 1,
      principal_id: AGENT_A_ID,
      primary_workspace_id: WS_A,
      owner_user_id: USER_ID,
      device_id: options.deviceId,
      device_generation: options.deviceGeneration,
      engine_env_id: "local",
      engine_project_id: PROJECT_ID,
      engine_thread_id: THREAD_A_ID,
      inbound_policy: "owner_only",
      revoked_at: null,
    },
    {
      binding_id: BINDING_B_ID,
      binding_epoch: 1,
      principal_id: AGENT_B_ID,
      primary_workspace_id: WS_A,
      owner_user_id: USER_ID,
      device_id: options.deviceId,
      device_generation: options.deviceGeneration,
      engine_env_id: "local",
      engine_project_id: PROJECT_ID,
      engine_thread_id: THREAD_B_ID,
      inbound_policy: "owner_only",
      revoked_at: null,
    },
  ];
  const dynamicAgents: Array<Record<string, unknown>> = [
    {
      principal_id: AGENT_A_ID,
      workspace_id: WS_A,
      name: "Builder",
      owner_user_id: USER_ID,
      transport: "local",
      model: "gpt-6-astra",
      revoked_at: null,
    },
    {
      principal_id: AGENT_B_ID,
      workspace_id: WS_A,
      name: "Reviewer",
      owner_user_id: USER_ID,
      transport: "local",
      model: "claude-opus-5-5",
      revoked_at: null,
    },
  ];

  const messagesByConv = new Map<string, ReturnType<typeof makeMessages>>([
    [CH_GENERAL, makeMessages(CH_GENERAL, 45)],
    [CH_ENG, makeMessages(CH_ENG, 45)],
    [CH_DESIGN, makeMessages(CH_DESIGN, 45)],
    [CH_OPS, makeMessages(CH_OPS, 45)],
    [DM_AGENT_A, makeMessages(DM_AGENT_A, 30)],
    [DM_HUMAN, makeMessages(DM_HUMAN, 30)],
  ]);

  const jsonRes = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });

  const bump = (key: string) => {
    counts[key] = (counts[key] ?? 0) + 1;
  };

  const fetcher: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    const path = url.pathname;
    const rawBody = typeof init?.body === "string" ? init.body : null;
    const parsedBody = rawBody ? (JSON.parse(rawBody) as Record<string, unknown>) : null;

    if (path === "/rest/v1/workspaces") {
      bump("workspaces");
      await sleep(LATENCY.cloudBaseMs);
      return jsonRes([
        { workspace_id: WS_A, name: "Core Engineering", role: "owner", org_id: "org-1", archived_at: null },
        { workspace_id: WS_B, name: "Operations", role: "owner", org_id: "org-1", archived_at: null },
      ]);
    }
    if (path === "/rest/v1/member_profiles") {
      bump("members");
      await sleep(LATENCY.cloudBaseMs);
      return jsonRes([
        { user_id: USER_ID, display_name: "Owner", email: "owner@example.test", role: "owner", revoked_at: null },
        { user_id: PEER_USER_ID, display_name: "Teammate", email: "team@example.test", role: "member", revoked_at: null },
      ]);
    }
    if (path === "/rest/v1/agent_principals") {
      bump("roster");
      await sleep(LATENCY.cloudBaseMs);
      const eqPrincipal = url.searchParams.get("principal_id")?.replace(/^eq\./, "");
      const filtered = eqPrincipal
        ? dynamicAgents.filter((a) => String(a.principal_id).toLowerCase() === eqPrincipal.toLowerCase())
        : dynamicAgents;
      return jsonRes(filtered);
    }
    if (path === "/rest/v1/files") {
      bump("files");
      await sleep(LATENCY.cloudFilesMs);
      return jsonRes([
        {
          file_id: BRAIN_FILE_1,
          name: "brain--architecture.md",
          content_type: "text/markdown",
          size_bytes: 2048,
          current_version: 3,
          uploaded_by_kind: "user",
          uploaded_by: USER_ID,
          committed_at: "2026-12-10T10:00:00.000Z",
          channel_id: null,
          channel_slug: null,
          tombstoned_at: null,
        },
        {
          file_id: BRAIN_FILE_2,
          name: "brain--release-process.md",
          content_type: "text/markdown",
          size_bytes: 1840,
          current_version: 2,
          uploaded_by_kind: "agent",
          uploaded_by: AGENT_A_ID,
          committed_at: "2026-12-10T09:30:00.000Z",
          channel_id: CH_ENG,
          channel_slug: "engineering",
          tombstoned_at: null,
        },
        {
          file_id: IMAGE_FILE_1,
          name: "architecture-diagram.png",
          content_type: "image/png",
          size_bytes: 42_000,
          current_version: 1,
          uploaded_by_kind: "user",
          uploaded_by: USER_ID,
          committed_at: "2026-12-10T09:00:00.000Z",
          channel_id: null,
          channel_slug: null,
          tombstoned_at: null,
        },
      ]);
    }
    if (path === "/rest/v1/channels") {
      bump("channels");
      await sleep(LATENCY.cloudBaseMs);
      return jsonRes([
        { channel_id: CH_GENERAL, slug: "general", visibility: "open", is_general: true, archived_at: null },
        { channel_id: CH_ENG, slug: "engineering", visibility: "open", is_general: false, archived_at: null },
        { channel_id: CH_DESIGN, slug: "design", visibility: "private", is_general: false, archived_at: null },
        { channel_id: CH_OPS, slug: "ops", visibility: "open", is_general: false, archived_at: null },
      ]);
    }
    if (path === "/rest/v1/channel_members") {
      bump("channel_members");
      await sleep(LATENCY.cloudBaseMs);
      const ch = url.searchParams.get("channel_id")?.replace(/^eq\./, "") ?? CH_DESIGN;
      return jsonRes([
        { channel_id: ch, member_kind: "user", member_id: USER_ID, added_at: "2026-12-10T08:00:00.000Z" },
        { channel_id: ch, member_kind: "agent", member_id: AGENT_A_ID, added_at: "2026-12-10T08:00:00.000Z" },
      ]);
    }
    if (path === "/rest/v1/signal_reactions") {
      bump("signal_reactions");
      await sleep(LATENCY.cloudBaseMs);
      return jsonRes([]);
    }
    if (path === "/rest/v1/rpc/home_overview") {
      bump("home_overview");
      await sleep(LATENCY.cloudOverviewMs);
      const nowIso = new Date().toISOString();
      return jsonRes({
        viewer_user_id: USER_ID,
        generated_at: nowIso,
        workspaces: [
          {
            workspace_id: WS_A,
            people: [
              {
                user_id: USER_ID,
                display_name: "Owner",
                agents: dynamicAgents.map((a) => ({
                  principal_id: a.principal_id,
                  name: a.name,
                  status: {
                    work: "idle",
                    facts: {
                      transport: "local",
                      connection: "connected",
                      last_activity_at: nowIso,
                    },
                  },
                })),
              },
            ],
            needs_you: { asks: [], assigned: [], waiting: [] },
          },
          {
            workspace_id: WS_B,
            people: [],
            needs_you: { asks: [], assigned: [], waiting: [] },
          },
        ],
      });
    }
    if (path === "/rest/v1/rpc/decision_queue") {
      bump("decision_queue");
      await sleep(LATENCY.cloudDecisionQueueMs);
      return jsonRes({
        workspace_id: String(parsedBody?.p_workspace_id ?? WS_A),
        generated_at: "2026-12-10T10:05:00.000Z",
        total: 1,
        truncated: false,
        asks: [
          {
            signal_id: ASK_1,
            conversation_id: CH_ENG,
            conversation_kind: "public_channel",
            body: "Should we enable incremental caching for workspace reads?",
            from: { kind: "agent", id: AGENT_A_ID, name: "Builder" },
            created_at: "2026-12-10T10:04:00.000Z",
            until: "2026-12-11T10:04:00.000Z",
            reraised: null,
          },
        ],
      });
    }
    if (path === "/rest/v1/rpc/ask_choices") {
      bump("ask_choices");
      await sleep(LATENCY.cloudAskChoicesMs);
      return jsonRes([
        {
          signal_id: ASK_1,
          multi: false,
          options: [
            { id: "opt-1", label: "Yes, ship it", recommended: true },
            { id: "opt-2", label: "Wait for review", recommended: false },
          ],
        },
      ]);
    }
    if (path === "/rest/v1/rpc/waiting_todos_page") {
      bump("waiting_todos");
      await sleep(LATENCY.cloudWaitingTodosMs);
      return jsonRes({
        workspace_id: String(parsedBody?.p_workspace_id ?? WS_A),
        generated_at: "2026-12-10T10:05:00.000Z",
        total: 1,
        truncated: false,
        todos: [
          {
            todo_id: TODO_1,
            version: 2,
            kind: "task",
            title: "Verify 10x navigation speedup",
            state: "open",
            due_on: null,
            state_at: "2026-12-10T10:00:00.000Z",
            reason: "assigned",
            agent_id: null,
            placement: "workspace",
            channel_id: null,
            notes_truncated: false,
          },
        ],
      });
    }
    if (path === "/rest/v1/rpc/memory_search") {
      bump("memory_search");
      await sleep(LATENCY.cloudMemorySearchMs);
      return jsonRes({
        workspace_id: String(parsedBody?.p_workspace_id ?? WS_A),
        untrusted_content: true,
        memories: [
          {
            memory_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb01",
            title: "Caching invariants",
            summary: "Always pin caches to loginId, workspaceId, viewGeneration.",
            scope: "workspace",
            channel_id: null,
            channel_slug: null,
            updated_at: "2026-12-10T09:00:00.000Z",
          },
        ],
      });
    }
    if (path === "/rest/v1/rpc/my_host_devices") {
      bump("my_host_devices");
      await sleep(LATENCY.cloudBaseMs);
      return jsonRes({
        devices: [
          {
            device_id: options.deviceId,
            device_generation: options.deviceGeneration,
            owner_user_id: USER_ID,
            label: "This Mac",
            identity_pubkey_ed25519: options.identityPubEd25519,
            secret_box_pubkey_x25519: options.secretBoxPubX25519,
            secret_box_pubkey_sig: options.secretBoxPubSig,
            control_key_epoch: 1,
            last_seen_at: new Date().toISOString(),
            created_at: "2026-12-01T00:00:00.000Z",
            revoked_at: null,
          },
        ],
      });
    }
    if (path === "/rest/v1/rpc/my_agent_thread_bindings") {
      bump("my_agent_thread_bindings");
      await sleep(LATENCY.cloudBaseMs);
      return jsonRes({ bindings: dynamicBindings });
    }
    if (path === "/rest/v1/rpc/my_owner_control_keys") {
      bump("my_owner_control_keys");
      await sleep(LATENCY.cloudBaseMs);
      return jsonRes({
        keys: [
          {
            key_id: options.keyId,
            user_id: USER_ID,
            label: "Desktop",
            client_kind: "desktop",
            algorithm: "ecdsa-p256",
            public_key_p256: options.keyPubP256,
            created_at: "2026-12-01T00:00:00.000Z",
            revoked_at: null,
          },
        ],
      });
    }
    if (path === "/functions/v1/read") {
      const resource = String(parsedBody?.resource ?? "");
      if (resource === "workspace_bootstrap") {
        bump("workspace_bootstrap");
        await sleep(LATENCY.cloudConversationsMs);
        const requestedWs = typeof parsedBody?.workspace_id === "string" ? parsedBody.workspace_id.toLowerCase() : null;
        const targetWs = requestedWs === WS_B ? WS_B : WS_A;
        const rows = messagesByConv.get(CH_GENERAL) ?? makeMessages(CH_GENERAL, 45);
        const newest = rows.at(-1);
        return jsonRes({
          workspaces: [
            { workspace_id: WS_A, name: "Core Engineering", role: "owner", org_id: "org-1", archived_at: null },
            { workspace_id: WS_B, name: "Operations", role: "owner", org_id: "org-1", archived_at: null },
          ],
          workspace_id: targetWs,
          conversations: [
            { conversation_id: CH_GENERAL, kind: "general", slug: "general", joined: true, unread_count: 0 },
            { conversation_id: CH_ENG, kind: "public_channel", slug: "engineering", joined: true, unread_count: 2 },
            { conversation_id: CH_DESIGN, kind: "private_channel", slug: "design", joined: true, unread_count: 1 },
            { conversation_id: CH_OPS, kind: "public_channel", slug: "ops", joined: true, unread_count: 0 },
            {
              conversation_id: DM_AGENT_A,
              kind: "dm",
              unread_count: 0,
              last_message_at: "2026-12-10T10:02:00.000Z",
              members: [
                { kind: "user", id: USER_ID, name: "Owner", left_at: null },
                { kind: "agent", id: AGENT_A_ID, name: "Builder", left_at: null },
              ],
            },
            {
              conversation_id: DM_HUMAN,
              kind: "dm",
              unread_count: 0,
              last_message_at: "2026-12-10T10:01:00.000Z",
              members: [
                { kind: "user", id: USER_ID, name: "Owner", left_at: null },
                { kind: "user", id: PEER_USER_ID, name: "Teammate", left_at: null },
              ],
            },
          ],
          initial_conversation_id: CH_GENERAL,
          messages: rows,
          next_after: newest ? { created_at: newest.created_at, id: newest.id } : null,
          next_before: null,
          members: [
            { user_id: USER_ID, display_name: "Owner", email: "owner@example.test", role: "owner", revoked_at: null },
            { user_id: PEER_USER_ID, display_name: "Teammate", email: "team@example.test", role: "member", revoked_at: null },
          ],
          agents: dynamicAgents,
        });
      }
      if (resource === "conversations") {
        bump("conversations");
        await sleep(LATENCY.cloudConversationsMs);
        return jsonRes({
          conversations: [
            { conversation_id: CH_GENERAL, kind: "general", slug: "general", joined: true, unread_count: 0 },
            { conversation_id: CH_ENG, kind: "public_channel", slug: "engineering", joined: true, unread_count: 2 },
            { conversation_id: CH_DESIGN, kind: "private_channel", slug: "design", joined: true, unread_count: 1 },
            { conversation_id: CH_OPS, kind: "public_channel", slug: "ops", joined: true, unread_count: 0 },
            {
              conversation_id: DM_AGENT_A,
              kind: "dm",
              unread_count: 0,
              last_message_at: "2026-12-10T10:02:00.000Z",
              members: [
                { kind: "user", id: USER_ID, name: "Owner", left_at: null },
                { kind: "agent", id: AGENT_A_ID, name: "Builder", left_at: null },
              ],
            },
            {
              conversation_id: DM_HUMAN,
              kind: "dm",
              unread_count: 0,
              last_message_at: "2026-12-10T10:01:00.000Z",
              members: [
                { kind: "user", id: USER_ID, name: "Owner", left_at: null },
                { kind: "user", id: PEER_USER_ID, name: "Teammate", left_at: null },
              ],
            },
          ],
        });
      }
      if (resource === "conversation_history") {
        bump("conversation_history");
        await sleep(LATENCY.cloudHistoryMs);
        const convId = String(parsedBody?.conversation_id ?? CH_GENERAL);
        const hasAfter = Boolean(parsedBody?.after_created_at || parsedBody?.after_id);
        const rows = hasAfter ? [] : (messagesByConv.get(convId) ?? makeMessages(convId, 25));
        const newest = rows.at(-1);
        return jsonRes({
          messages: rows,
          next_after: newest ? { created_at: newest.created_at, id: newest.id } : null,
          next_before: null,
        });
      }
      if (resource === "household") {
        const tool = String(parsedBody?.tool ?? "");
        bump(`household:${tool}`);
        await sleep(LATENCY.cloudTodosMs);
        if (tool === "todo_list") {
          return jsonRes({
            todos: [
              {
                todo_id: TODO_1,
                version: 2,
                kind: "task",
                title: "Verify 10x navigation speedup",
                notes: "Check every route and thread transition.",
                state: "open",
                origin_placement: "workspace",
                comment_count: 1,
                state_at: "2026-12-10T10:00:00.000Z",
              },
            ],
          });
        }
        if (tool === "todo_read") {
          return jsonRes({
            todo: {
              todo_id: String((parsedBody?.arguments as Record<string, unknown>)?.todo_id ?? TODO_1),
              version: 2,
              kind: "task",
              title: "Verify 10x navigation speedup",
              notes: "Full detailed specification for 10x navigation speedup verification.",
              state: "open",
              origin_placement: "workspace",
              comment_count: 1,
              state_at: "2026-12-10T10:00:00.000Z",
            },
            comments: [
              {
                comment_id: "cccccccc-cccc-4ccc-8ccc-cccccccccc01",
                author: { user_id: USER_ID, display_name: "Owner" },
                body: "Measure cold and warm paths separately.",
                created_at: "2026-12-10T10:02:00.000Z",
              },
            ],
          });
        }
      }
      return jsonRes({});
    }
    if (path === "/functions/v1/command") {
      const cmd = (parsedBody?.command ?? {}) as Record<string, unknown>;
      const kind = String(cmd.kind ?? "");
      bump(`command:${kind}`);
      await sleep(LATENCY.cloudCommandMs);
      if (kind === "file_download_url") {
        const fileId = String(cmd.file_id ?? BRAIN_FILE_1);
        return jsonRes({
          download_path: `/storage/v1/object/sign/workspace-files/${fileId}?token=bench`,
          download_url_expires_in_seconds: 300,
          content_warning: "untrusted",
        });
      }
      if (kind === "create_and_bind_agent_thread") {
        const principalId = randomUUID().toLowerCase();
        dynamicAgents.push({
          principal_id: principalId,
          workspace_id: String(parsedBody?.workspace_id ?? WS_A),
          name: String(cmd.name ?? "New Agent"),
          owner_user_id: USER_ID,
          transport: "local",
          model: "gpt-6-astra",
          revoked_at: null,
        });
        const bindingId = String(cmd.binding_id ?? randomUUID()).toLowerCase();
        const entry = {
          binding_id: bindingId,
          binding_epoch: 1,
          principal_id: principalId,
          primary_workspace_id: String(parsedBody?.workspace_id ?? WS_A).toLowerCase(),
          owner_user_id: USER_ID,
          device_id: String(cmd.device_id).toLowerCase(),
          device_generation: Number(cmd.device_generation ?? 1),
          engine_env_id: String(cmd.engine_env_id ?? "local"),
          engine_project_id: String(cmd.engine_project_id ?? PROJECT_ID),
          engine_thread_id: String(cmd.engine_thread_id ?? ""),
          inbound_policy: "owner_only",
          revoked_at: null,
        };
        dynamicBindings.push(entry);
        return jsonRes({ status: "accepted", ok: true, principal_id: principalId, binding: entry });
      }
      if (kind === "create_agent_principal") {
        const principalId = randomUUID().toLowerCase();
        dynamicAgents.push({
          principal_id: principalId,
          workspace_id: String(parsedBody?.workspace_id ?? WS_A),
          name: String(cmd.name ?? "New Agent"),
          owner_user_id: USER_ID,
          transport: "local",
          model: "gpt-6-astra",
          revoked_at: null,
        });
        return jsonRes({ status: "accepted", principal: { principal_id: principalId } });
      }
      if (kind === "bind_agent_thread") {
        const bindingId = String(cmd.binding_id ?? randomUUID()).toLowerCase();
        const entry = {
          binding_id: bindingId,
          binding_epoch: 1,
          principal_id: String(cmd.principal_id).toLowerCase(),
          primary_workspace_id: String(cmd.primary_workspace_id).toLowerCase(),
          owner_user_id: USER_ID,
          device_id: String(cmd.device_id).toLowerCase(),
          device_generation: Number(cmd.device_generation ?? 1),
          engine_env_id: String(cmd.engine_env_id ?? "local"),
          engine_project_id: String(cmd.engine_project_id ?? PROJECT_ID),
          engine_thread_id: String(cmd.engine_thread_id ?? ""),
          inbound_policy: "owner_only",
          revoked_at: null,
        };
        dynamicBindings.push(entry);
        return jsonRes({ status: "accepted", binding: entry });
      }
      return jsonRes({ status: "accepted" });
    }
    if (path.startsWith("/storage/v1/object/sign/")) {
      bump("storage_download");
      await sleep(LATENCY.cloudStorageGetMs);
      const isBrain = path.includes(BRAIN_FILE_1) || path.includes(BRAIN_FILE_2);
      if (isBrain) {
        return new Response("# Architecture\n\nCommonSwarm shared knowledge base document.\n\nSee [[release-process]].\n", {
          status: 200,
          headers: { "content-type": "text/markdown" },
        });
      }
      return new Response(new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 0]), {
        status: 200,
        headers: { "content-type": "image/png" },
      });
    }
    return jsonRes({ error: `unhandled_path:${path}` }, 404);
  };

  const realtime: RealtimeChannelPort = {
    async subscribeWorkspace() {
      bump("realtime_subscribe");
      await sleep(LATENCY.realtimeConnectMs);
      return { unsubscribe() {} };
    },
    async disconnect() {},
  };

  return { fetcher, realtime, counts, dynamicBindings, dynamicAgents };
}

async function startMockEngine(workspaceRoot: string) {
  const token = "bench-engine-bearer-" + randomBytes(16).toString("hex");
  const readinessSecret = randomBytes(32).toString("hex");
  const bootstrapSecret = randomBytes(32).toString("hex");
  const date = "2026-12-10T10:00:00.000Z";
  const creation = { createdBy: "user", creationSource: "web" };
  const threadDefaults = {
    ...creation,
    providerInstanceId: "codex",
    modelSelection: { instanceId: "codex", model: "gpt-6-astra" },
    runtimeMode: "auto",
    interactionMode: "default",
    branch: null,
    activeProviderThreadId: null,
    latestRunId: null,
    activeRunId: null,
    status: "idle",
    latestUserMessageAt: null,
    hasActionableProposedPlan: false,
    itemCount: 2,
    visibleItemCount: 2,
    createdAt: date,
    updatedAt: date,
    archivedAt: null,
    settledOverride: null,
    settledAt: null,
    lastVisitedAt: null,
    deletedAt: null,
  };
  const threads: Array<Record<string, unknown>> = [
    { ...threadDefaults, id: THREAD_A_ID, projectId: PROJECT_ID, title: "Builder", worktreePath: workspaceRoot },
    { ...threadDefaults, id: THREAD_B_ID, projectId: PROJECT_ID, title: "Reviewer", worktreePath: workspaceRoot },
  ];
  const projects = [
    {
      id: PROJECT_ID,
      title: "Workspace",
      workspaceRoot,
      defaultModelSelection: null,
      createdAt: date,
      updatedAt: date,
      archivedAt: null,
    },
  ];
  const makeProjection = (threadId: string) => {
    const thread = threads.find((t) => t.id === threadId) ?? threads[0]!;
    const msgList = [
      {
        ...creation,
        id: `${threadId}-msg-1`,
        threadId,
        text: "Review the latest workspace performance trace.",
        runId: null,
        nodeId: null,
        role: "user",
        streaming: false,
        createdAt: date,
        updatedAt: date,
        attachments: [],
      },
      {
        ...creation,
        id: `${threadId}-msg-2`,
        threadId,
        text: "Profiled startup, thread switches, and channel history hydration.",
        runId: null,
        nodeId: null,
        role: "assistant",
        streaming: false,
        createdAt: date,
        updatedAt: date,
        attachments: [],
      },
    ];
    return {
      thread,
      updatedAt: date,
      messages: msgList,
      visibleTurnItems: msgList.map((row, position) => ({
        position,
        sourceThreadId: row.threadId,
        visibility: "local",
        sourceItemId: row.id,
        item: {
          ...row,
          type: row.role === "user" ? "user_message" : "assistant_message",
          messageId: row.id,
          ordinal: position,
          status: "completed",
          title: null,
          startedAt: null,
          completedAt: date,
        },
      })),
    };
  };
  const serverConfigPayload = {
    environment: {
      environmentId: ENGINE_ENV_ID,
      label: "Local",
      serverVersion: "1.0.0",
      platform: { os: "darwin", arch: "arm64" },
      orchestrationProtocolVersion: 2,
      capabilities: {
        threadStop: true,
        shellThreadFamilies: true,
        oneTimeSchedules: true,
        scheduledTaskThreadModes: true,
        projectProviderInstanceOverrides: true,
      },
    },
    providers: [
      {
        driver: "codex",
        instanceId: "codex",
        displayName: "Codex",
        enabled: true,
        installed: true,
        version: "1.0.0",
        status: "ready",
        checkedAt: date,
        auth: { status: "authenticated" },
        models: [{ slug: "gpt-6-astra", name: "GPT-6 Astra", isDefault: true, isCustom: false }],
        supportedRuntimeModes: ["approval-required", "auto-accept-edits", "auto", "full-access"],
      },
      {
        driver: "claudeAgent",
        instanceId: "claudeAgent",
        displayName: "Claude",
        enabled: true,
        installed: true,
        version: "1.0.0",
        status: "ready",
        checkedAt: date,
        auth: { status: "authenticated" },
        models: [{ slug: "claude-opus-5-5", name: "Claude Opus", isDefault: true, isCustom: false }],
        supportedRuntimeModes: ["approval-required", "auto-accept-edits", "auto", "full-access"],
      },
    ],
    settings: {
      defaultRuntimeMode: "auto",
      projectSettingsOverrides: { [PROJECT_ID]: { providerInstances: { codex: { enabled: true }, claudeAgent: { enabled: true } } } },
    },
    providerInstances: {
      codex: { enabled: true },
      claudeAgent: { enabled: true },
    },
  };
  const scheduleTask = {
    id: "sched-1",
    projectId: PROJECT_ID,
    threadId: THREAD_A_ID,
    title: "Nightly benchmark",
    prompt: "Run perf verification.",
    enabled: true,
    threadMode: "continue",
    schedule: { type: "interval", everyMs: 3600_000 },
    modelSelection: { instanceId: "codex", model: "gpt-6-astra" },
    workspaceStrategy: { type: "root" },
    createdBy: "user",
    creationSource: "web",
    createdAt: date,
    updatedAt: date,
    runtimeMode: "auto",
    interactionMode: "default",
    nextRunAt: date,
    lastRunAt: null,
    lastRunStatus: null,
    lastRunError: null,
    runCount: 0,
  };

  const engineCounts: Record<string, number> = {};
  const bumpEngine = (key: string) => {
    engineCounts[key] = (engineCounts[key] ?? 0) + 1;
  };

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (url.pathname.endsWith("/desktop-readiness")) {
      bumpEngine("readiness");
      const challenge = url.searchParams.get("challenge") ?? "";
      res.setHeader("content-type", "text/plain");
      res.end(deriveDesktopReadinessProof(readinessSecret, challenge));
      return;
    }
    if (req.method === "POST" && url.pathname === "/oauth/token") {
      bumpEngine("oauth_token");
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const form = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
      const requestedScope = form.get("scope") ?? "orchestration:read orchestration:operate";
      await sleep(LATENCY.engineDpopTokenMs);
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          access_token: token,
          token_type: req.headers.dpop ? "DPoP" : "Bearer",
          issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
          expires_in: 3600,
          scope: requestedScope,
        }),
      );
      return;
    }
    if (url.pathname === "/api/auth/session") {
      bumpEngine("http_session");
      await sleep(LATENCY.engineHttpMs);
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ authenticated: true, permissions: ["orchestration:read", "orchestration:operate", "settings:write"] }));
      return;
    }
    if (url.pathname === "/.well-known/t3/environment") {
      bumpEngine("http_environment");
      await sleep(LATENCY.engineHttpMs);
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(serverConfigPayload.environment));
      return;
    }
    if (url.pathname === "/api/orchestration/shell") {
      bumpEngine("http_shell");
      await sleep(LATENCY.engineShellMs);
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ schemaVersion: 2, snapshotSequence: 10, threads, archivedThreads: [], projects }));
      return;
    }
    if (url.pathname.startsWith("/api/orchestration/threads/") && url.pathname.endsWith("/bounded")) {
      bumpEngine("http_thread_bounded");
      await sleep(LATENCY.engineProjectionMs);
      const rawId = decodeURIComponent(url.pathname.slice("/api/orchestration/threads/".length, -"/bounded".length));
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ snapshotSequence: 10, projection: makeProjection(rawId), historyCursor: null, hasMoreHistory: false }));
      return;
    }
    res.writeHead(404).end();
  });

  const wss = new WsServer({ server, path: "/ws" });
  wss.on("connection", (ws: WebSocket) => {
    bumpEngine("ws_connect");
    ws.on("message", async (raw) => {
      const msg = JSON.parse(String(raw)) as Record<string, unknown>;
      if (msg._tag === "Ping") {
        ws.send('{"_tag":"Pong"}');
        return;
      }
      if (msg._tag !== "Request") return;
      const id = msg.id as string | number;
      const tag = String(msg.tag);
      const payload = (msg.payload ?? {}) as Record<string, unknown>;
      bumpEngine(`rpc:${tag}`);
      if (tag === "subscribeServerConfig") {
        await sleep(LATENCY.engineHttpMs);
        ws.send(JSON.stringify({ _tag: "Chunk", requestId: id, values: [{ version: 1, type: "snapshot", config: serverConfigPayload }] }));
        return;
      }
      if (tag === "server.getConfig") {
        await sleep(LATENCY.engineHttpMs);
        ws.send(JSON.stringify({ _tag: "Exit", requestId: id, exit: { _tag: "Success", value: serverConfigPayload } }));
        return;
      }
      if (tag === "server.getSettings") {
        await sleep(LATENCY.engineHttpMs);
        ws.send(JSON.stringify({
          _tag: "Exit",
          requestId: id,
          exit: {
            _tag: "Success",
            value: {
              ...serverConfigPayload.settings,
              providerInstances: serverConfigPayload.providerInstances,
            },
          },
        }));
        return;
      }
      if (tag === "server.refreshProviders") {
        await sleep(LATENCY.engineHttpMs);
        ws.send(JSON.stringify({ _tag: "Exit", requestId: id, exit: { _tag: "Success", value: { providers: serverConfigPayload.providers } } }));
        return;
      }
      if (tag === "orchestration.subscribeShell") {
        await sleep(LATENCY.engineShellMs);
        ws.send(JSON.stringify({
          _tag: "Chunk",
          requestId: id,
          values: [{ kind: "snapshot", snapshot: { schemaVersion: 2, snapshotSequence: 10, projects, threads, archivedThreads: [] } }],
        }));
        return;
      }
      if (tag === "orchestration.subscribeThread") {
        await sleep(LATENCY.engineProjectionMs);
        const tid = String(payload.threadId ?? THREAD_A_ID);
        ws.send(JSON.stringify({
          _tag: "Chunk",
          requestId: id,
          values: [{ kind: "snapshot", snapshotSequence: 10, projection: makeProjection(tid), historyCursor: null, hasMoreHistory: false }],
        }));
        return;
      }
      if (tag === "orchestration.getThreadProjection") {
        await sleep(LATENCY.engineProjectionMs);
        const tid = String(payload.threadId ?? THREAD_A_ID);
        ws.send(JSON.stringify({ _tag: "Exit", requestId: id, exit: { _tag: "Success", value: makeProjection(tid) } }));
        return;
      }
      if (tag === "orchestration.launchThread") {
        await sleep(LATENCY.engineLaunchMs);
        const threadId = String(payload.threadId);
        threads.push({
          ...threadDefaults,
          id: threadId,
          projectId: String(payload.projectId ?? PROJECT_ID),
          title: String(payload.title ?? "New Agent"),
          runtimeMode: String(payload.runtimeMode ?? "auto"),
          worktreePath: workspaceRoot,
        });
        ws.send(JSON.stringify({ _tag: "Exit", requestId: id, exit: { _tag: "Success", value: { threadId } } }));
        return;
      }
      if (tag === "scheduledTasks.subscribe") {
        await sleep(LATENCY.engineHttpMs);
        ws.send(JSON.stringify({
          _tag: "Chunk",
          requestId: id,
          values: [{ tasks: [scheduleTask], timeZone: "UTC" }],
        }));
        setTimeout(() => {
          if (ws.readyState === ws.OPEN) {
            ws.send(JSON.stringify({
              _tag: "Chunk",
              requestId: id,
              values: [{ tasks: [{ ...scheduleTask, runCount: 1 }], timeZone: "UTC" }],
            }));
          }
        }, 5);
        return;
      }
      ws.send(JSON.stringify({ _tag: "Exit", requestId: id, exit: { _tag: "Success", value: {} } }));
    });
  });

  await new Promise<void>((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  const lease: StockEngineLease = {
    port,
    token,
    readinessSecret,
    generation: 1,
    engineEnvironmentId: ENGINE_ENV_ID,
    expiresAt: Date.now() + 3600_000,
    signal: new AbortController().signal,
  };
  return {
    port,
    token,
    readinessSecret,
    bootstrapSecret,
    lease,
    engineCounts,
    close: async () => {
      for (const client of wss.clients) client.terminate();
      await new Promise<void>((r) => wss.close(() => r()));
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}

async function benchmarkBrowserBundle(skipBrowser: boolean): Promise<MetricResult> {
  const indexHtmlPath = join(WEB_DIST_DIR, "index.html");
  if (!existsSync(indexHtmlPath)) {
    return { name: "bundle_initial_load", p50Ms: 0, p95Ms: 0, samples: [0], extra: { error: "dist missing" } };
  }
  const html = readFileSync(indexHtmlPath, "utf8");
  const assetRefs = [
    ...new Set([
      ...[...html.matchAll(/src="\/assets\/([^"]+)"/g)].map((m) => m[1]!),
      ...[...html.matchAll(/href="\/assets\/([^"]+)"/g)].map((m) => m[1]!),
    ]),
  ];
  let totalRawBytes = 0;
  let totalGzipBytes = 0;
  for (const rel of assetRefs) {
    const buf = readFileSync(join(WEB_DIST_DIR, "assets", rel));
    totalRawBytes += buf.byteLength;
    totalGzipBytes += gzipSync(buf, { level: 6 }).byteLength;
  }
  if (skipBrowser) {
    return {
      name: "bundle_initial_load",
      p50Ms: 0,
      p95Ms: 0,
      samples: [0],
      extra: {
        initialFiles: assetRefs.length,
        initialRawKB: Math.round(totalRawBytes / 1024),
        initialGzipKB: Math.round(totalGzipBytes / 1024),
      },
    };
  }

  const mime: Record<string, string> = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
    ".json": "application/json",
  };
  let requestCount = 0;
  const server = createServer(async (req, res) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    const rel = reqUrl.pathname === "/" ? "index.html" : reqUrl.pathname.replace(/^\/+/, "");
    const filePath = resolve(WEB_DIST_DIR, rel);
    if (!filePath.startsWith(WEB_DIST_DIR) || !existsSync(filePath) || statSync(filePath).isDirectory()) {
      res.writeHead(404).end();
      return;
    }
    requestCount += 1;
    if (rel !== "index.html") {
      await sleep(LATENCY.browserAssetLatencyMs);
    }
    const content = readFileSync(filePath);
    res.writeHead(200, {
      "content-type": mime[extname(filePath)] ?? "application/octet-stream",
      "cache-control": "no-store",
    });
    res.end(content);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as { port: number }).port;

  const playwrightMod = (await import("../node_modules/playwright-core/index.mjs")) as {
    chromium: { launch: (opts: { headless: boolean }) => Promise<{ newContext: () => Promise<any>; close: () => Promise<void> }> };
  };
  const browser = await playwrightMod.chromium.launch({ headless: true });
  let lastRequests = 0;
  try {
    const result = await measure(
      "bundle_initial_load",
      3,
      async () => {
        requestCount = 0;
        const context = await browser.newContext();
        const page = await context.newPage();
        await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: "domcontentloaded" });
        await page.waitForFunction(() => {
          const root = document.getElementById("root");
          return Boolean(root && root.childElementCount > 0);
        }, { timeout: 20_000 });
        lastRequests = requestCount;
        await context.close();
      },
      () => ({
        initialPreloadFiles: assetRefs.length,
        fetchedAssets: lastRequests,
        initialRawKB: Math.round(totalRawBytes / 1024),
        initialGzipKB: Math.round(totalGzipBytes / 1024),
      }),
    );
    return result;
  } finally {
    await browser.close();
    await new Promise<void>((r) => server.close(() => r()));
  }
}

interface LiveStockSession {
  readonly envId: string;
  readonly marker: string;
  readonly threadId: string;
  readonly ws: ReturnType<typeof stockSocket>;
  readonly sendRpc: (tag: string, payload: Record<string, unknown>, expectKind?: "Chunk" | "Exit") => Promise<Record<string, unknown>>;
  readonly hydrated: boolean;
  readonly schedulesSubscribed: boolean;
}

function createStockSessionPool() {
  const sessions = new Map<string, LiveStockSession>();
  const getLiveEntries = (): Map<string, string> => {
    const live = new Map<string, string>();
    for (const entry of readLocalStockEnvironments()) {
      if (entry.environmentId) live.set(entry.environmentId, entry.marker);
    }
    const primaryEnv = readStockEnvironment();
    const primaryMarker = readStockMarker();
    if (primaryEnv && primaryMarker) {
      live.set(primaryEnv, primaryMarker);
    }
    return live;
  };
  const syncLive = () => {
    const live = getLiveEntries();
    for (const [envId, session] of sessions) {
      if (live.get(envId) !== session.marker || session.ws.readyState === 3) {
        try {
          session.ws.close();
        } catch {
          // ignore
        }
        sessions.delete(envId);
      }
    }
  };
  const unsub = observeStockEnvironment(() => syncLive());
  return {
    syncLive,
    get(envId: string, marker: string, threadId: string): LiveStockSession | undefined {
      syncLive();
      const existing = sessions.get(envId);
      if (existing && existing.marker === marker && existing.threadId === threadId && existing.ws.readyState === 1) {
        return existing;
      }
      return undefined;
    },
    set(session: LiveStockSession) {
      sessions.set(session.envId, session);
    },
    closeAll() {
      for (const session of sessions.values()) {
        try {
          session.ws.close();
        } catch {
          // ignore
        }
      }
      sessions.clear();
      unsub();
    },
  };
}

async function openThreadViaStockBridge(input: {
  readonly pool: ReturnType<typeof createStockSessionPool>;
  readonly seatId: string;
  readonly threadId: string;
  readonly releaseFirst: boolean;
  readonly subscribeSchedules?: boolean;
}): Promise<void> {
  if (input.releaseFirst) {
    releaseStockSeat();
    input.pool.syncLive();
  }
  const ok = await selectStockSeat(input.seatId, input.threadId);
  if (!ok) throw new Error(`selectStockSeat failed for ${input.seatId}/${input.threadId}`);
  const envId = readStockEnvironment();
  const marker = readStockMarker();
  if (!envId || !marker) throw new Error("Missing stock registration");

  // Mirrors platform.ts EnvironmentCacheStore + ConnectionManager:
  // if the environment stayed registered & warm with the exact same bearer marker and open socket,
  // switching back to it renders immediately from the live subscribed connection!
  const existing = input.pool.get(envId, marker, input.threadId);
  if (existing && existing.hydrated) {
    if (input.subscribeSchedules && !existing.schedulesSubscribed) {
      await existing.sendRpc("scheduledTasks.subscribe", {}, "Chunk");
      input.pool.set({ ...existing, schedulesSubscribed: true });
    }
    return;
  }

  const headers = { authorization: `Bearer ${marker}` };
  // Matches upstream ConnectionResolver.authorizeBearer + ShellSnapshotLoader + BoundedThreadSnapshotLoader + RpcSession:
  // authorizeBearer verifies /.well-known/t3/environment before opening the WebSocket, while /api/auth/session,
  // /api/orchestration/shell, /bounded, and initial WS RPCs execute concurrently.
  const envRes = await stockFetch("app://commonswarm/.well-known/t3/environment", { headers });
  if (!envRes.ok) throw new Error("environment fetch failed");

  const wsUrl = readStockSocketUrl(envId);
  const ws = stockSocket(wsUrl);
  await new Promise<void>((resolveOpen, rejectOpen) => {
    const onOpen = () => {
      ws.removeEventListener("open", onOpen);
      ws.removeEventListener("close", onClose);
      resolveOpen();
    };
    const onClose = () => {
      ws.removeEventListener("open", onOpen);
      ws.removeEventListener("close", onClose);
      rejectOpen(new Error("stock socket closed before open"));
    };
    if (ws.readyState === 1) resolveOpen();
    else {
      ws.addEventListener("open", onOpen);
      ws.addEventListener("close", onClose);
    }
  });

  const rpcResponses = new Map<number, (frame: Record<string, unknown>) => void>();
  let nextId = 1;
  const sendRpc = (tag: string, payload: Record<string, unknown>, expectKind: "Chunk" | "Exit" = "Exit") =>
    new Promise<Record<string, unknown>>((resolveRpc, rejectRpc) => {
      const id = nextId++;
      const timer = setTimeout(() => {
        rpcResponses.delete(id);
        rejectRpc(new Error(`RPC ${tag} timed out`));
      }, 10_000);
      rpcResponses.set(id, (frame) => {
        if (frame._tag === expectKind || frame._tag === "Exit") {
          clearTimeout(timer);
          rpcResponses.delete(id);
          resolveRpc(frame);
        }
      });
      ws.send(JSON.stringify({ _tag: "Request", id, tag, payload, headers: [] }));
    });

  ws.addEventListener("message", (event) => {
    const frame = JSON.parse(String((event as MessageEvent).data)) as Record<string, unknown>;
    const reqId = Number(frame.requestId);
    rpcResponses.get(reqId)?.(frame);
  });

  const [sessionRes, configChunk, , , shellRes, boundedRes] = await Promise.all([
    stockFetch("app://commonswarm/api/auth/session", { headers }),
    sendRpc("subscribeServerConfig", {}, "Chunk"),
    sendRpc("server.getConfig", {}, "Exit"),
    sendRpc("server.getSettings", {}, "Exit"),
    stockFetch("app://commonswarm/api/orchestration/shell", { headers }),
    stockFetch(`app://commonswarm/api/orchestration/threads/${encodeURIComponent(input.threadId)}/bounded`, { headers }),
    sendRpc("orchestration.subscribeShell", {}, "Chunk"),
    sendRpc("orchestration.subscribeThread", { threadId: input.threadId }, "Chunk"),
    ...(input.subscribeSchedules ? [sendRpc("scheduledTasks.subscribe", {}, "Chunk")] : []),
  ]);
  if (!sessionRes.ok || !configChunk || !shellRes.ok || !boundedRes.ok) {
    ws.close();
    throw new Error("thread hydration failed");
  }
  const boundedJson = (await boundedRes.json()) as { projection?: { messages?: unknown[] } };
  if (!Array.isArray(boundedJson.projection?.messages) || boundedJson.projection.messages.length === 0) {
    ws.close();
    throw new Error("missing thread messages");
  }
  input.pool.set({
    envId,
    marker,
    threadId: input.threadId,
    ws,
    sendRpc,
    hydrated: true,
    schedulesSubscribed: Boolean(input.subscribeSchedules),
  });
}

async function main() {
  const args = process.argv.slice(2);
  const skipBrowser = args.includes("--skip-browser");
  const jsonIdx = args.indexOf("--json");
  const jsonOut = jsonIdx >= 0 ? args[jsonIdx + 1] : null;

  const root = realpathSync(mkdtempSync(join(existsSync("/private/tmp") ? "/private/tmp" : tmpdir(), "cs-perf-bench-")));
  const hostStateDir = join(root, "host-state");
  const desktopDataDir = join(root, "desktop-data");
  const workspaceDir = join(hostStateDir, "Workspace");
  mkdirSync(workspaceDir, { recursive: true, mode: 0o700 });
  mkdirSync(desktopDataDir, { recursive: true, mode: 0o700 });

  const hostPaths = ensureHostStateDir(hostStateDir);
  const identity = generateHostDeviceIdentity(1);
  const relaySigning = generateRelayTicketSigningKey("kid-perf-bench");
  void deriveHostIdentityFingerprints(identity.identityPubEd25519);
  writeHostIdentityFile(hostPaths, identity);
  writeHostEnrollmentFile(hostPaths, {
    version: 1,
    owner_user_id: USER_ID,
    device_id: identity.deviceId,
    device_generation: 1,
    label: "This Mac",
    label_source: "computer_name",
    api_url: API_URL,
    enrolled_at: "2026-12-01T00:00:00.000Z",
  });
  const policy = {
    ...createDefaultHostPolicy(),
    allowed_workspace_roots: [] as string[],
    allowed_providers: ["codex", "claudeAgent", "antigravity"],
    max_runtime_mode: "auto" as const,
  };
  writePrivateBrokerJsonSync(hostPaths.policyPath, policy);

  const keyPair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const keyPubP256 = keyPair.publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const keyFp = createHash("sha256").update(Buffer.from(keyPubP256, "base64")).digest("hex");
  const keyId = randomUUID().toLowerCase();

  const mockEngine = await startMockEngine(workspaceDir);
  const cloud = createCloudSimulator({
    deviceId: identity.deviceId,
    deviceGeneration: 1,
    identityPubEd25519: identity.identityPubEd25519,
    secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPubSig: identity.secretBoxPubSig,
    keyId,
    keyPubP256,
  });

  const ownerAuthToken = "bench-owner-token-" + randomBytes(24).toString("hex");
  const engineTransportForBroker = await openLocalOwnerSession({
    port: mockEngine.port,
    readinessSecret: mockEngine.readinessSecret,
    bootstrapSecret: mockEngine.bootstrapSecret,
    requiredScopes: ["orchestration:read", "orchestration:operate", "settings:write"],
  });
  const broker = new HostBroker({
    embeddedWorkspace: workspaceDir,
    stateDir: hostStateDir,
    identity,
    ownerUserId: USER_ID,
    relayTicketVerifyJwks: { keys: [relaySigning.publicJwk] },
    engineAdapter: new EngineAdapter({ transport: engineTransportForBroker }),
    initialPolicy: policy,
  });
  broker.approveControlKey({
    key_id: keyId,
    algorithm: "ecdsa-p256",
    public_key: keyPubP256,
    fingerprint_sha256: keyFp,
    label: "Desktop",
  });
  const installCurrentTicket = async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const jwt = signRelayTicketJwt(
      {
        iss: RELAY_TICKET_ISSUER,
        aud: RELAY_TICKET_AUDIENCE,
        iat: nowSec,
        exp: nowSec + 60,
        jti: randomUUID(),
        role: "producer",
        lane: "owner",
        owner_user_id: USER_ID,
        device_id: identity.deviceId,
        device_generation: 1,
        control_key_epoch: 1,
        active_control_key_ids: [keyId],
        bindings: cloud.dynamicBindings.map((b) => ({
          binding_id: String(b.binding_id),
          binding_epoch: Number(b.binding_epoch),
          workspace_id: String(b.primary_workspace_id),
          principal_id: String(b.principal_id),
          engine_thread_id_sha256: computeEngineThreadIdSha256(String(b.engine_env_id), String(b.engine_thread_id)),
        })),
      },
      relaySigning,
    );
    await broker.acceptProducerTicket(jwt);
  };
  await broker.addOrUpdateLocalBinding({
    binding_id: BINDING_A_ID,
    binding_epoch: 1,
    workspace_id: WS_A,
    principal_id: AGENT_A_ID,
    engine_env_id: "local",
    engine_project_id: PROJECT_ID,
    engine_thread_id: THREAD_A_ID,
    wake_thread_mode: "inbox",
    workspace_root: workspaceDir,
    provider: "codex",
    inbound_policy: "owner_only",
    owner_launch_runtime_mode: "auto",
  });
  await broker.addOrUpdateLocalBinding({
    binding_id: BINDING_B_ID,
    binding_epoch: 1,
    workspace_id: WS_A,
    principal_id: AGENT_B_ID,
    engine_env_id: "local",
    engine_project_id: PROJECT_ID,
    engine_thread_id: THREAD_B_ID,
    wake_thread_mode: "inbox",
    workspace_root: workspaceDir,
    provider: "claudeAgent",
    inbound_policy: "owner_only",
    owner_launch_runtime_mode: "auto",
  });
  await installCurrentTicket();

  const ownerSockPath = join(hostStateDir, "owner.sock");
  const bridgeSockPath = join(hostStateDir, "bridge.sock");
  const ipcServer = new BrokerIpcServer({
    broker,
    ownerSocketPath: ownerSockPath,
    bridgeSocketPath: bridgeSockPath,
    ownerAuthToken,
  });
  await ipcServer.start();

  const fakeEmbeddedHost = {
    stateDir: hostStateDir,
    getEffectiveStateDir: () => hostStateDir,
    isLocalOwnerAttached: () => true,
    getStatus: () => ({
      mode: "embedded" as const,
      state: "running" as const,
      engineBundled: true,
      bundledEngineSha256: "a".repeat(64),
      appVersion: "0.3.14",
      deviceId: identity.deviceId,
      deviceGeneration: 1,
      ownerUserId: USER_ID,
      engineReady: true,
      brokerReady: true,
      relayReady: true,
      upgradeApplied: false,
      errorCode: null,
      errorMessage: null,
    }),
    getVerifiedOwnerSocketPath: () => ownerSockPath,
    getOwnerAuthToken: () => ownerAuthToken,
    getStockEngineLease: () => mockEngine.lease,
    acquireStockEngineLease: async () => mockEngine.lease,
    addStatusListener: () => () => {},
    openLocalOwnerEngineTransport: async (scopes: readonly ("orchestration:read" | "orchestration:operate" | "settings:write" | "providers:manage")[]) => {
      const transport = await openLocalOwnerSession({
        port: mockEngine.port,
        readinessSecret: mockEngine.readinessSecret,
        bootstrapSecret: mockEngine.bootstrapSecret,
        requiredScopes: scopes,
      });
      return { transport, close: () => transport.close() };
    },
    withOwnerEngineTransport: async <T,>(
      scopes: readonly ("orchestration:read" | "orchestration:operate" | "settings:write" | "providers:manage")[],
      action: (transport: Awaited<ReturnType<typeof openLocalOwnerSession>>) => Promise<T>,
    ): Promise<T> => {
      const transport = await openLocalOwnerSession({
        port: mockEngine.port,
        readinessSecret: mockEngine.readinessSecret,
        bootstrapSecret: mockEngine.bootstrapSecret,
        requiredScopes: scopes,
      });
      try {
        return await action(transport);
      } finally {
        await transport.close();
      }
    },
    stop: async () => {},
    destroy: async () => {},
  };

  // Sign in an account manager for DesktopHost & Cloud WorkspaceController
  const makeSignedInController = async (sharedStorage?: ReturnType<typeof createMemoryKeyValueStorage>) => {
    const storage = sharedStorage ?? createMemoryKeyValueStorage();
    const accounts = new ShellAccountManager({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      goTrue: createGoTrueMock(),
      storage,
      locks: createInProcessLockPort(),
      registeredCallbackUrls: [CALLBACK_URL],
    });
    await accounts.restorePersistedAccount();
    if (!accounts.getActiveAccount()) {
      const { attempt } = accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl: CALLBACK_URL });
      await accounts.completeOAuthCallback({ rawCallbackUrl: `${CALLBACK_URL}?code=owner-1&state=${attempt.state}`, replaceUrl: () => {} });
    }
    const transport = new CloudTransportAdapter({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      getAccessToken: (pinned, signal) => accounts.getValidAccessToken(pinned, { signal }),
      fetcher: cloud.fetcher,
      realtime: cloud.realtime,
    });
    const connection = new ShellConnectionManager({ transport });
    const controller = new WorkspaceController({ accounts, connection, storage } as ConstructorParameters<typeof WorkspaceController>[0]);
    return { accounts, transport, connection, controller, storage };
  };

  const results: MetricResult[] = [];

  try {
    // 1. Real bundle & browser cold load
    results.push(await benchmarkBrowserBundle(skipBrowser));

    // 2. App initial load / cold hydration (first interactive channel paint & full hydration)
    const coldFirstSamples: number[] = [];
    const coldFullSamples: number[] = [];
    for (let i = 0; i < 5; i += 1) {
      const { controller } = await makeSignedInController();
      const t0 = performance.now();
      let firstSignalsAt: number | null = null;
      const unsub = controller.subscribe(() => {
        const st = controller.getState();
        if (firstSignalsAt === null && st.listsLoaded && st.signals.length > 0) {
          firstSignalsAt = performance.now() - t0;
        }
      });
      await controller.bootstrapInitialWorkspace();
      const fullElapsed = performance.now() - t0;
      unsub();
      coldFirstSamples.push(Number((firstSignalsAt ?? fullElapsed).toFixed(2)));
      coldFullSamples.push(Number(fullElapsed.toFixed(2)));
    }
    const sortedFirst = [...coldFirstSamples].sort((a, b) => a - b);
    const sortedFull = [...coldFullSamples].sort((a, b) => a - b);
    results.push({
      name: "app_initial_load_first_paint",
      p50Ms: percentile(sortedFirst, 50),
      p95Ms: percentile(sortedFirst, 95),
      samples: coldFirstSamples,
      extra: { fullHydrationP50Ms: percentile(sortedFull, 50) },
    });

    // 2b. Returning-user app restart hydration (same persistent storage after cold app reload)
    const returningStorage = createMemoryKeyValueStorage();
    {
      const { controller: seed } = await makeSignedInController(returningStorage);
      await seed.loadAccountOverview();
      await seed.selectWorkspace(WS_A);
    }
    const returningFirstSamples: number[] = [];
    const returningSignalsSamples: number[] = [];
    for (let i = 0; i < 5; i += 1) {
      const { controller } = await makeSignedInController(returningStorage);
      const t0 = performance.now();
      let firstChromeAt: number | null = null;
      let firstSignalsAt: number | null = null;
      const unsub = controller.subscribe(() => {
        const st = controller.getState();
        if (firstChromeAt === null && st.listsLoaded && st.channels.length > 0) {
          firstChromeAt = performance.now() - t0;
        }
        if (firstSignalsAt === null && st.listsLoaded && st.signals.length > 0) {
          firstSignalsAt = performance.now() - t0;
        }
      });
      const activeWs = controller.getState().activeWorkspaceId ?? WS_A;
      await controller.bootstrapInitialWorkspace({ preferredWorkspaceId: activeWs });
      const fullElapsed = performance.now() - t0;
      unsub();
      returningFirstSamples.push(Number((firstChromeAt ?? fullElapsed).toFixed(2)));
      returningSignalsSamples.push(Number((firstSignalsAt ?? fullElapsed).toFixed(2)));
    }
    const sortedReturning = [...returningFirstSamples].sort((a, b) => a - b);
    const sortedReturningSignals = [...returningSignalsSamples].sort((a, b) => a - b);
    results.push({
      name: "app_initial_load_returning_paint",
      p50Ms: percentile(sortedReturning, 50),
      p95Ms: percentile(sortedReturning, 95),
      samples: returningFirstSamples,
      extra: { liveSignalsRevalidatedP50Ms: percentile(sortedReturningSignals, 50) },
    });

    // 3. Workspace switch warm (WS A -> WS B -> WS A, measuring time to interactive WS A)
    const { controller: navController } = await makeSignedInController();
    await navController.loadAccountOverview();
    await navController.selectWorkspace(WS_A);
    await navController.selectWorkspace(WS_B);
    results.push(
      await measureWithSetup("workspace_switch_warm", 5, async () => {
        await navController.selectWorkspace(WS_B);
        return async () => {
          await new Promise<void>((resolvePaint) => {
            const unsub = navController.subscribe(() => {
              const st = navController.getState();
              if (st.activeWorkspaceId === WS_A && st.listsLoaded && st.signals.length > 0) {
                unsub();
                resolvePaint();
              }
            });
            void navController.selectWorkspace(WS_A);
          });
        };
      }),
    );

    // Prepare Workspace A active for channel, DM, and section benchmarks (plus idle background warming as in entry.tsx)
    await navController.selectWorkspace(WS_A);
    await navController.warmWorkspaceNavigation();

    // 4. Channel switch (cold unvisited after workspace idle warm vs warm revisit)
    results.push(
      await measureWithSetup("channel_switch_cold", 5, async (iter) => {
        const { controller } = await makeSignedInController();
        await controller.loadAccountOverview();
        await controller.selectWorkspace(WS_A);
        await controller.warmWorkspaceNavigation();
        const target = iter % 2 === 0 ? CH_ENG : CH_DESIGN;
        return async () => {
          await new Promise<void>((resolvePaint) => {
            const unsub = controller.subscribe(() => {
              const st = controller.getState();
              if (st.activeFeed?.kind === "channel" && st.activeFeed.channelId === target && st.signals.length > 0) {
                unsub();
                resolvePaint();
              }
            });
            void controller.selectFeed({ kind: "channel", channelId: target });
          });
        };
      }),
    );

    // Warm channel switch: #general -> #engineering -> #general
    await navController.selectFeed({ kind: "channel", channelId: CH_ENG });
    await navController.selectFeed({ kind: "channel", channelId: CH_GENERAL });
    results.push(
      await measure("channel_switch_warm", 7, async (iter) => {
        const target = iter % 2 === 0 ? CH_ENG : CH_GENERAL;
        await new Promise<void>((resolvePaint) => {
          const unsub = navController.subscribe(() => {
            const st = navController.getState();
            if (st.activeFeed?.kind === "channel" && st.activeFeed.channelId === target && st.signals.length > 0) {
              unsub();
              resolvePaint();
            }
          });
          void navController.selectFeed({ kind: "channel", channelId: target });
        });
      }),
    );

    // DM switch warm
    await navController.selectFeed({ kind: "conversation", conversationId: DM_AGENT_A });
    await navController.selectFeed({ kind: "conversation", conversationId: DM_HUMAN });
    results.push(
      await measure("dm_switch_warm", 5, async (iter) => {
        const target = iter % 2 === 0 ? DM_AGENT_A : DM_HUMAN;
        await new Promise<void>((resolvePaint) => {
          const unsub = navController.subscribe(() => {
            const st = navController.getState();
            if (st.activeFeed?.kind === "conversation" && st.activeFeed.conversationId === target && st.signals.length > 0) {
              unsub();
              resolvePaint();
            }
          });
          void navController.selectFeed({ kind: "conversation", conversationId: target });
        });
      }),
    );

    // 5. Brain section (index + document view cold & warm, matching CompanyBrain.tsx route mount)
    results.push(
      await measureWithSetup("section_brain_index_and_doc_cold", 5, async () => {
        const { controller } = await makeSignedInController();
        await controller.loadAccountOverview();
        await controller.selectWorkspace(WS_A);
        await controller.warmWorkspaceNavigation();
        return async () => {
          await Promise.all([
            controller.refreshFiles({ maxAgeMs: 15_000 }),
            controller.refreshBrainMemories({ maxAgeMs: 15_000 }),
          ]);
          await controller.openBrainTopic({ fileId: BRAIN_FILE_1 });
        };
      }),
    );

    await Promise.all([
      navController.refreshFiles({ maxAgeMs: 15_000 }),
      navController.refreshBrainMemories({ maxAgeMs: 15_000 }),
    ]);
    await navController.openBrainTopic({ fileId: BRAIN_FILE_1 });
    results.push(
      await measure("section_brain_reopen_warm", 5, async () => {
        navController.closeBrainPage();
        await Promise.all([
          navController.refreshFiles({ maxAgeMs: 15_000 }),
          navController.refreshBrainMemories({ maxAgeMs: 15_000 }),
        ]);
        await navController.openBrainTopic({ fileId: BRAIN_FILE_1 });
      }),
    );

    // 6. Files section (list + preview, matching CompanyFiles.tsx route mount)
    results.push(
      await measure("section_files_list_and_preview", 5, async () => {
        await navController.refreshFiles({ maxAgeMs: 15_000 });
        const media = await navController.loadAttachmentMedia({ fileId: IMAGE_FILE_1, versionN: 1, purpose: "preview" });
        if (!media || media.status !== "ready") {
          // Also check preview when not ready
        }
      }),
    );

    // 7. To-Dos & Waiting on You / Inbox (section + detail)
    results.push(
      await measure("section_todos_inbox_and_detail", 5, async () => {
        await navController.refreshWaiting({ maxAgeMs: 15_000 });
        await navController.readTodoDetail(TODO_1);
      }),
    );

    // 8. Roster / Overview section
    results.push(
      await measure("section_roster_overview", 5, async () => {
        await navController.refreshOverview({ maxAgeMs: 15_000 });
      }),
    );

    // Set up DesktopHost + StockEngineBridge + real UDS broker for Agent Thread, Launch, Automations & Settings
    const desktopTransport = new CloudTransportAdapter({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      getAccessToken: (pinned, signal) => desktopHost.accounts.getValidAccessToken(pinned, { signal }),
      fetcher: cloud.fetcher,
      realtime: cloud.realtime,
    });
    const fakeFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
    const stockEvents = new Set<(event: StockSocketEvent) => void>();
    const fakeWindow = {
      mainFrame: fakeFrame,
      send: (_channel: string, event: unknown) => {
        for (const listener of stockEvents) listener(event as StockSocketEvent);
      },
    };
    const desktopHost = new DesktopHost({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      safeStorage: {
        isEncryptionAvailable: () => true,
        encryptString: (plain) => Buffer.from(`enc:${plain}`, "utf8"),
        decryptString: (buf) => buf.toString("utf8").replace(/^enc:/, ""),
      },
      dataDir: desktopDataDir,
      getMainFrame: () => fakeFrame,
      openExternal: () => {},
      embeddedHost: fakeEmbeddedHost as unknown as ConstructorParameters<typeof DesktopHost>[0]["embeddedHost"],
      autoStartEmbeddedHost: false,
      disableAutoUpdate: true,
      goTrue: createGoTrueMock(),
      transport: desktopTransport,
      confirmLocalHostAction: async () => true,
      detectLocalProvidersFn: () => [
        { id: "codex", label: "Codex", engineProvider: "codex", installed: true },
        { id: "claude", label: "Claude", engineProvider: "claudeAgent", installed: true },
      ],
    });
    // Wire approved installation key so canWrite & localOwner are true just like a real Desktop host
    (desktopHost as unknown as { installationKeys: { approvedMetadata: () => { keyId: string } } }).installationKeys = {
      approvedMetadata: () => ({ keyId }),
    };

    const { attempt: deskAttempt } = desktopHost.accounts.beginOAuthSignIn({
      provider: "github",
      purpose: "signed-out",
      callbackUrl: DESKTOP_CUSTOM_CALLBACK_URL,
    });
    await desktopHost.accounts.completeOAuthCallback({
      rawCallbackUrl: `${DESKTOP_CUSTOM_CALLBACK_URL}?code=desktop-1&state=${deskAttempt.state}`,
      replaceUrl: () => {},
    });
    desktopHost.accounts.setActiveWorkspace(WS_A);

    const stockBridge = new StockBridgePool({
      getWindow: () => fakeWindow,
      origins: new Set([DESKTOP_APP_ORIGIN]),
      getContext: () => desktopHost.accounts.pinContext(),
      resolveBinding: (ctx, thread, signal) => desktopHost.resolveStockBinding(ctx as PinnedAccountContext, thread, signal),
      getLease: () => fakeEmbeddedHost.getStockEngineLease(),
      dispatchCommand: (scope, command, signal) => desktopHost.dispatchStockCommand(scope, command, signal),
      authorizeSettings: (ctx, scope, write, signal) => desktopHost.authorizeStockSettings(ctx as PinnedAccountContext, scope, write, signal),
      writeSchedule: (ctx, scope, method, input, signal) => desktopHost.writeStockSchedule(ctx as PinnedAccountContext, scope, method, input, signal),
      writeProviderOverride: (ctx, scope, provider, enabled, signal) =>
        desktopHost.writeStockProviderOverride(ctx as PinnedAccountContext, scope, provider, enabled, signal),
      acquireLease: () => fakeEmbeddedHost.acquireStockEngineLease(),
      watchBinding: (scope, signal, revoked) => desktopHost.watchStockBinding(scope, signal, revoked),
      send: (target, event) => target.send("stock:event", event),
    });

    const caller = { sender: fakeWindow, senderFrame: fakeFrame };
    // Expose window.commonswarmStock for stock-ipc.ts
    (globalThis as unknown as { window?: Record<string, unknown> }).window = {
      location: { protocol: "app:", host: "commonswarm" },
      setInterval: globalThis.setInterval.bind(globalThis),
      commonswarmStock: {
        register: (payload: unknown) => stockBridge.invoke("register", caller, payload),
        release: (payload: unknown) => stockBridge.invoke("release", caller, payload),
        http: (payload: unknown) => stockBridge.invoke("http", caller, payload),
        cancel: (payload: unknown) => stockBridge.invoke("cancel", caller, payload),
        open: (payload: unknown) => stockBridge.invoke("open", caller, payload),
        send: (payload: unknown) => stockBridge.invoke("send", caller, payload),
        close: (payload: unknown) => stockBridge.invoke("closeFromRenderer", caller, payload),
        onEvent: (listener: (event: StockSocketEvent) => void) => {
          stockEvents.add(listener);
          return () => stockEvents.delete(listener);
        },
      },
    };

    const stockPool = createStockSessionPool();

    // 9. Existing Agent Thread Open (Cold First Open)
    await installCurrentTicket();
    const beforeColdCloud = { ...cloud.counts };
    results.push(
      await measure(
        "agent_thread_open_cold",
        3,
        async () => {
          stockBridge.clear();
          releaseAllLocalStockSeats();
          stockPool.syncLive();
          await openThreadViaStockBridge({ pool: stockPool, seatId: AGENT_A_ID, threadId: THREAD_A_ID, releaseFirst: true });
        },
        () => ({
          cloudCallsPerOpen: Math.round(
            (Object.values(cloud.counts).reduce((a, b) => a + b, 0) -
              Object.values(beforeColdCloud).reduce((a, b) => a + b, 0)) / 3,
          ),
        }),
      ),
    );

    // 10. Existing Agent Thread Open (Warm Switch Back-and-Forth: Agent A <-> Agent B)
    await openThreadViaStockBridge({ pool: stockPool, seatId: AGENT_A_ID, threadId: THREAD_A_ID, releaseFirst: false });
    await openThreadViaStockBridge({ pool: stockPool, seatId: AGENT_B_ID, threadId: THREAD_B_ID, releaseFirst: false });
    results.push(
      await measure("agent_thread_open_warm_switch", 5, async (iter) => {
        const seat = iter % 2 === 0 ? { seatId: AGENT_A_ID, threadId: THREAD_A_ID } : { seatId: AGENT_B_ID, threadId: THREAD_B_ID };
        await openThreadViaStockBridge({ pool: stockPool, seatId: seat.seatId, threadId: seat.threadId, releaseFirst: false });
      }),
    );

    // 11. Automations / Scheduled Tasks over StockEngineBridge
    results.push(
      await measure("section_automations_schedules", 4, async () => {
        // Fresh subscribe on schedules stream to measure settings authorization + schedule stream latency
        stockBridge.clear();
        releaseAllLocalStockSeats();
        stockPool.syncLive();
        await openThreadViaStockBridge({
          pool: stockPool,
          seatId: AGENT_A_ID,
          threadId: THREAD_A_ID,
          releaseFirst: true,
          subscribeSchedules: true,
        });
      }),
    );

    // 12. Creating & Opening a New Agent Thread (End-to-End)
    results.push(
      await measure("agent_thread_create_and_open", 3, async (iter) => {
        const pinned = desktopHost.accounts.pinContext()!;
        const launchRes = (await desktopHost.handleIpc(
          DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
          caller,
          {
            context: {
              loginId: pinned.loginId,
              workspaceId: pinned.workspaceId,
              viewGeneration: pinned.viewGeneration,
            },
            operationId: randomUUID(),
            workspaceId: WS_A,
            name: `Bench Agent ${iter + 1}`,
            provider: "codex",
            effort: "medium",
          },
        )) as { ok: true; data: { principalId: string; engineThreadId: string } };
        if (!launchRes.ok || !launchRes.data.engineThreadId) {
          throw new Error(`Launch failed: ${JSON.stringify(launchRes)}`);
        }
        await installCurrentTicket();
        await openThreadViaStockBridge({
          pool: stockPool,
          seatId: launchRes.data.principalId,
          threadId: launchRes.data.engineThreadId,
          releaseFirst: false,
        });
      }),
    );

    // 13. Settings Views: Local Providers (cold & warm), Hosts & Devices, Control Keys
    const localProviderAuth = new DesktopLocalProviderAuthManager({
      getHost: () => fakeEmbeddedHost,
    });
    results.push(
      await measure("section_settings_local_providers", 5, async () => {
        const pinned = desktopHost.accounts.pinContext()!;
        await localProviderAuth.listProviders(pinned, { refresh: false });
      }),
    );

    results.push(
      await measure("section_settings_hosts_and_keys", 5, async () => {
        const pinned = desktopHost.accounts.pinContext()!;
        await Promise.all([
          desktopHost.getAuthorizedLocalHostStatus({
            loginId: pinned.loginId,
            workspaceId: pinned.workspaceId,
            viewGeneration: pinned.viewGeneration,
          }),
          desktopHost.connection
            .readCached<Record<string, unknown>>(pinned, { resource: "my_owner_control_keys" }, 10_000)
            .then(async (res) => {
              const rows = Array.isArray(res.keys) ? res.keys : [];
              await Promise.all(rows.map((row) => parseOwnerControlKeyRow(row)));
            }),
        ]);
      }),
    );

    // Print clean summary table
    console.log("\n=== CommonSwarm Performance Benchmark ===");
    console.log("Metric                                   | p50 (ms) | p95 (ms) | Extra");
    console.log("-----------------------------------------+----------+----------+-------------------------");
    for (const r of results) {
      const extraStr = r.extra ? Object.entries(r.extra).map(([k, v]) => `${k}=${v}`).join(", ") : "";
      console.log(`${r.name.padEnd(40)} | ${String(r.p50Ms).padStart(8)} | ${String(r.p95Ms).padStart(8)} | ${extraStr}`);
    }
    if (jsonOut) {
      writeFileSync(jsonOut, JSON.stringify({ generatedAt: new Date().toISOString(), results }, null, 2));
    }

    stockPool.closeAll();
    stockBridge.clear();
    await localProviderAuth.reset();
    await desktopHost.destroy();
  } finally {
    await ipcServer.close().catch(() => {});
    await engineTransportForBroker.close().catch(() => {});
    await mockEngine.close().catch(() => {});
    rmSync(root, { recursive: true, force: true });
  }
}

void main().catch((err) => {
  console.error(err);
  process.exit(1);
});
