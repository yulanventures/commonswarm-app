import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import test from "node:test";
import { build as esbuild } from "esbuild";
import { chromium } from "playwright-core";
import type {
  EnvironmentTransportPort,
  PinnedAccountContext,
} from "../packages/contracts/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  resolveSidebarDirectMessages,
} from "../packages/runtime/src/index.ts";
import {
  AgentThreadStore,
  MemoryControlKeyStore,
  resolveControlKeyScope,
  type AgentThreadBindingDescriptor,
  type HostDeviceDescriptor,
} from "../packages/session-client/src/index.ts";
import type { OrchestrationV2TurnItem } from "../packages/upstream-orchestration/src/index.ts";
import { fetchDesktopLocalDirectory } from "../apps/web/src/agent-dm/host-directory.ts";

const SHELL_ROOT = join(import.meta.dirname, "..");

const WS_ID = "11111111-1111-4111-8111-111111111111";
const OWNER_ID = "22222222-2222-4222-8222-222222222222";
const DEVICE_ID = "33333333-3333-4333-8333-333333333333";
const BINDING_ID = "44444444-4444-4444-8444-444444444444";
const AGENT_ID = "55555555-5555-4555-8555-555555555555";
const DM_ID = "66666666-6666-4666-8666-666666666666";
const API_URL = "https://api.commonswarm.com";

function makeFakeJwt(sub = OWNER_ID, role = "authenticated"): string {
  const b64 = (obj: object) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  return `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub, role, exp: Math.floor(Date.now() / 1000) + 3600 })}.sig`;
}

function makePinned(workspaceId = WS_ID): PinnedAccountContext {
  return {
    loginId: "login-1",
    userId: OWNER_ID,
    workspaceId,
    viewGeneration: 1,
    isCurrent: (expectedWorkspaceId?: string) =>
      expectedWorkspaceId === undefined || expectedWorkspaceId.toLowerCase() === workspaceId.toLowerCase(),
  };
}

function makeDevice(overrides: Partial<HostDeviceDescriptor> = {}): HostDeviceDescriptor {
  return {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    ownerUserId: OWNER_ID,
    label: "Local host",
    capabilities: { providers: ["codex", "claudeAgent"] },
    identityPubEd25519: "ed25519-pub",
    secretBoxPubX25519: "x25519-pub",
    secretBoxPubSig: "sig",
    controlKeyEpoch: 1,
    lastSeenAt: new Date().toISOString(),
    revokedAt: null,
    ...overrides,
  };
}

function makeBinding(overrides: Partial<AgentThreadBindingDescriptor> = {}): AgentThreadBindingDescriptor {
  return {
    bindingId: BINDING_ID,
    bindingEpoch: 1,
    principalId: AGENT_ID,
    ownerUserId: OWNER_ID,
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    primaryWorkspaceId: WS_ID,
    engineThreadId: "thread-local-1",
    engineProjectId: "project-local-1",
    revokedAt: null,
    ...overrides,
  };
}

function makeBaseTurnItem(): Record<string, unknown> {
  return {
    id: "item-1",
    threadId: "thread-local-1",
    runId: "run-1",
    attemptId: "attempt-1",
    providerThreadId: null,
    providerTurnId: null,
    nativeItemRef: null,
    parentItemId: null,
    ordinal: 1,
    status: "completed",
    title: null,
    startedAt: null,
    completedAt: null,
    updatedAt: "2026-12-07T22:00:00.000Z",
  };
}

test("AgentThreadStore.uploadImage works on a live native thread session without legacy-only rejection", async (t) => {
  const keyStore = new MemoryControlKeyStore();
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"],
  );
  const signer = {
    keyId: "key-native-upload",
    privateKey: keyPair.privateKey,
  };
  const store = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: makeFakeJwt("anon"),
    pinned: makePinned(),
    binding: makeBinding(),
    device: makeDevice(),
    getAccessToken: async () => makeFakeJwt(),
    signer,
    controlKeyStore: keyStore,
  });
  t.after(() => store.dispose());

  // Simulate a live native thread where nativeThreadSessionAvailable === true.
  const signedCommands: Array<Record<string, unknown>> = [];
  const fakeRelayClient = {
    getState: () => "connected",
    dispose: () => {},
    uploadOwnerDmImage: async (opts: {
      bytes: Uint8Array;
      fileName?: string;
      signInitCommand: (initPayload: Record<string, unknown>) => Promise<Record<string, unknown>>;
    }) => {
      const signed = await opts.signInitCommand({
        upload_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        mime: "image/png",
        total_bytes: opts.bytes.byteLength,
        sha256_total: "b".repeat(64),
        file_name: opts.fileName,
      });
      signedCommands.push(signed);
      return {
        uploadId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        mime: "image/png" as const,
        totalBytes: opts.bytes.byteLength,
        sha256: "b".repeat(64),
      };
    },
  };
  const internals = store as unknown as {
    relayClient: unknown;
    state: Record<string, unknown>;
  };
  internals.relayClient = fakeRelayClient;
  internals.state = {
    ...internals.state,
    mode: "live_owner",
    connected: true,
    hostOnline: true,
    nativeThreadSessionAvailable: true,
  };

  const res = await store.uploadImage(
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    "native.png",
  );
  assert.equal(res.uploadId, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
  assert.equal(signedCommands.length, 1);
  assert.equal(signedCommands[0]!.command_kind, "attachment.upload.init");
});

/* ---------------- 3. Immediate sidebar invalidation on agent removal & This Mac label ---------------- */

test("beginAgentRemoval.remove immediately clears roster, DM conversation, activeFeed, overview, and sidebar status", async (t) => {
  const accounts = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: makeFakeJwt("anon", "anon") },
    registeredCallbackUrls: ["https://commonswarm.com/app"],
    goTrue: {
      buildPkceAuthorizeUrl: (input) =>
        `https://auth.example/authorize?provider=${input.provider}&redirect_to=${encodeURIComponent(input.redirectTo)}&state=${encodeURIComponent(input.state)}`,
      exchangePkceCode: async () => ({
        accessToken: makeFakeJwt(),
        refreshToken: "refresh-token",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: OWNER_ID, email: "owner@example.com", displayName: "The Owner" },
      }),
      refreshSession: async () => ({
        accessToken: makeFakeJwt(),
        refreshToken: "refresh-token",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: OWNER_ID, email: "owner@example.com", displayName: "The Owner" },
      }),
      verifyUser: async () => ({ id: OWNER_ID, email: "owner@example.com", displayName: "The Owner" }),
      signOutLocal: async () => ({ revoked: true }),
    },
  });
  t.after(() => accounts.destroy());

  const { authorizeUrl } = await accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: "https://commonswarm.com/app",
  });
  const oauthState = new URL(authorizeUrl).searchParams.get("state")!;
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `https://commonswarm.com/app?code=removal-test-code&state=${encodeURIComponent(oauthState)}`,
  });

  const transport: EnvironmentTransportPort = {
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
    read: async <T,>(_pinned: PinnedAccountContext, req: { readonly resource: string }): Promise<T> => {
      if (req.resource === "workspaces") {
        return { workspaces: [{ workspace_id: WS_ID, name: "Home", slug: "home" }] } as T;
      }
      if (req.resource === "roster") {
        return {
          agents: [
            {
              principal_id: AGENT_ID,
              name: "qa-local-0317",
              transport: "host",
              model: "codex",
              owner_user_id: OWNER_ID,
            },
          ],
        } as T;
      }
      if (req.resource === "conversations") {
        return {
          conversations: [
            {
              conversation_id: DM_ID,
              kind: "dm",
              title: "qa-local-0317",
              unread_count: 2,
              members: [
                { kind: "user", id: OWNER_ID, name: "The Owner", left_at: null },
                { kind: "agent", id: AGENT_ID, name: "qa-local-0317", left_at: null },
              ],
            },
          ],
        } as T;
      }
      if (req.resource === "home_overview") {
        return {
          workspaces: [
            {
              workspace_id: WS_ID,
              agents: [{ principal_id: AGENT_ID, state: "online", work: "idle" }],
              needs_you: { asks: 0, assigned: 0, waiting: 0 },
            },
          ],
        } as T;
      }
      if (req.resource === "channels") return { channels: [] } as T;
      if (req.resource === "members") return { members: [] } as T;
      if (req.resource === "files") return { files: [] } as T;
      if (req.resource === "conversation_history") return { messages: [], has_more: false } as T;
      if (req.resource === "decision_queue") return { queue: { workspace_id: WS_ID, total: 0, truncated: false, asks: [] } } as T;
      if (req.resource === "waiting_todos") return { queue: null } as T;
      return {} as T;
    },
    command: async <T,>(): Promise<T> => ({ status: "committed" } as T),
  };

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });
  t.after(() => controller.destroy());

  await controller.selectWorkspace(WS_ID);
  await controller.selectFeed({ kind: "conversation", conversationId: DM_ID });

  assert.equal(controller.getState().roster.length, 1);
  assert.equal(controller.getState().conversations.length, 1);
  assert.deepEqual(controller.getState().activeFeed, { kind: "conversation", conversationId: DM_ID });

  const question = controller.beginAgentRemoval(AGENT_ID);
  await question.remove("permanent");

  const after = controller.getState();
  assert.equal(after.roster.length, 0, "removed agent must immediately leave roster");
  assert.equal(after.conversations.length, 0, "removed agent DM must immediately leave conversations");
  assert.equal(after.activeFeed, null, "open DM of removed agent must clear activeFeed");
  assert.equal(after.overview?.agents[AGENT_ID.toLowerCase()], undefined, "removed agent must leave overview");

  // Even if a legacy non-roster DM conversation remained, resolveSidebarDirectMessages must never attach live status.
  const sidebar = resolveSidebarDirectMessages({
    roster: [],
    members: [],
    conversations: [
      {
        conversationId: DM_ID,
        kind: "dm",
        title: "qa-local-0317",
        peerAgentId: AGENT_ID,
        peerUserId: null,
        channelId: null,
        slug: null,
        joined: true,
        archivedAt: null,
        unreadCount: 1,
        lastActivityAt: "2026-12-07T22:00:00Z",
        soleActiveAgentId: null,
      },
    ],
    activeConversationId: DM_ID,
    viewerUserId: OWNER_ID,
    agentStatusFor: () => ({
      state: "idle",
      label: "Connected to host",
      kind: "online",
      tone: "online",
      needsYou: false,
      detail: null,
      since: null,
    }),
  });
  assert.equal(sidebar.unread.length, 1);
  assert.equal(sidebar.unread[0]!.status, null, "non-roster agent DM must never show Connected to host");
});

test("fetchDesktopLocalDirectory uses 'This Mac' label instead of 'Local host'", async () => {
  const keyStore = new MemoryControlKeyStore();
  const scope = resolveControlKeyScope(API_URL, OWNER_ID);
  await keyStore.putPinnedHost(scope, {
    deviceId: DEVICE_ID,
    deviceGeneration: 1,
    identityPubEd25519: "ed25519-pub",
    identitySasFingerprint: "SAS-1234",
    secretBoxPubX25519: "x25519-pub",
    secretBoxPubSig: "sig",
    pinnedAt: "2026-12-07T22:00:00Z",
  });

  const prevDesktop = (globalThis as { window?: unknown }).window;
  (globalThis as { window?: unknown }).window = {
    commonswarmDesktop: {
      openSessionSocket: async () => ({ ok: false }),
      sendSessionFrame: async () => ({ ok: false }),
      closeSessionSocket: async () => ({ ok: true, data: { closed: true } }),
      onSessionEvent: () => () => {},
      discoverLocalHost: async () => ({
        ok: true,
        data: {
          deviceId: DEVICE_ID,
          deviceGeneration: 1,
          identityPubEd25519: "ed25519-pub",
          providers: ["codex"],
          bindings: [],
        },
      }),
    },
  };
  try {
    const res = await fetchDesktopLocalDirectory(
      {
        apiUrl: API_URL,
        pinned: makePinned(),
        workspaceId: WS_ID,
        read: async () => {
          throw new Error("cloud unreachable");
        },
      },
      keyStore,
    );
    assert.equal(res.kind, "ok");
    assert.equal(res.directory.devices[0]?.label, "This Mac");
  } finally {
    (globalThis as { window?: unknown }).window = prevDesktop;
  }
});
