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
import { boundComposerMutations } from "../apps/web/src/agent-dm/native/bound-composer-mutations.ts";
import { classifyNativeTimelineItem } from "../apps/web/src/agent-dm/native/timeline-item-status.ts";
import { OwnerSessionRegistry } from "../apps/web/src/agent-dm/owner-session-registry.ts";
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

/* ---------------- 1. Native local-agent image attachments ---------------- */

test("boundComposerMutations supports safe image upload and dispatch on live native threads while failing closed when reconnecting", async (t) => {
  const store = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: makeFakeJwt("anon"),
    pinned: makePinned(),
    binding: makeBinding(),
    device: makeDevice(),
    getAccessToken: async () => makeFakeJwt(),
  });
  t.after(() => store.dispose());

  const baseSnap = store.getSnapshot();
  t.mock.method(store, "getSnapshot", () => ({
    ...baseSnap,
    mode: "live_owner" as const,
    connected: true,
    hostOnline: true,
    nativeThreadSessionAvailable: true,
  }));

  const uploadedId = "99999999-9999-4999-8999-999999999991";
  const uploadCalls: Array<{ bytes: Uint8Array; fileName?: string }> = [];
  t.mock.method(store, "uploadImage", async (bytes: Uint8Array, fileName?: string) => {
    uploadCalls.push({ bytes, fileName });
    return {
      uploadId: uploadedId,
      mime: "image/png" as const,
      totalBytes: bytes.byteLength,
      sha256: "a".repeat(64),
    };
  });

  const dispatched: Array<{ text: string; steer: boolean; attachments: readonly unknown[] }> = [];
  const fakeActions = {
    readOutput: async () => "",
    readDiff: async () => ({}) as never,
    send: async (text: string, steer = false, attachments: readonly unknown[] = []) => {
      dispatched.push({ text, steer, attachments });
      return {} as never;
    },
    select: async () => {},
    interrupt: async () => ({}) as never,
    edit: async () => ({}) as never,
    cancel: async () => ({}) as never,
    promote: async () => ({}) as never,
  };

  // Disconnected native session must still fail closed (no legacy fallback).
  const reconnectingComposer = boundComposerMutations(store, null, () => {});
  await assert.rejects(
    () => reconnectingComposer.upload(new Uint8Array([0x89, 0x50, 0x4e, 0x47]), "shot.png"),
    /reconnecting/i,
  );
  await assert.rejects(
    () => reconnectingComposer.send("Look", { attachments: [uploadedId] }),
    /reconnecting/i,
  );
  assert.equal(uploadCalls.length, 0);

  // Live native session uploads and forwards ChatImageAttachment metadata on message.dispatch.
  const liveComposer = boundComposerMutations(store, fakeActions as never, () => {});
  const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);
  const uploadRes = await liveComposer.upload(pngBytes, "shot.png");
  assert.equal(uploadRes.uploadId, uploadedId);
  assert.equal(uploadCalls.length, 1);

  await liveComposer.send("Please inspect this", {
    attachments: [uploadedId],
    stagedImages: [
      {
        uploadId: uploadedId,
        name: "shot.png",
        mime: "image/png",
        totalBytes: pngBytes.byteLength,
      },
    ],
  });
  assert.equal(dispatched.length, 1);
  assert.equal(dispatched[0]!.text, "Please inspect this");
  assert.equal(dispatched[0]!.steer, false);
  assert.deepEqual(dispatched[0]!.attachments, [
    {
      type: "image",
      id: uploadedId,
      name: "shot.png",
      mimeType: "image/png",
      sizeBytes: pngBytes.byteLength,
    },
  ]);

  // Image-only send using cached upload metadata (without stagedImages) also builds valid ChatImageAttachment.
  await liveComposer.send("", { attachments: [uploadedId] });
  assert.equal(dispatched.length, 2);
  assert.deepEqual(dispatched[1]!.attachments, [
    {
      type: "image",
      id: uploadedId,
      name: "shot.png",
      mimeType: "image/png",
      sizeBytes: pngBytes.byteLength,
    },
  ]);
});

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

/* ---------------- 2. MCP startup failure status classification ---------------- */

test("classifyNativeTimelineItem never labels MCP startup failures or errors as completed", () => {
  const mcpNotice = {
    ...makeBaseTurnItem(),
    type: "system_notice",
    status: "completed",
    title: "MCP server t3-code-direct failed to start",
    message: "Connection refused on stdio transport.",
    level: "warning",
  } as unknown as OrchestrationV2TurnItem;

  const classifiedMcp = classifyNativeTimelineItem(mcpNotice);
  assert.equal(classifiedMcp.label, "MCP server t3-code-direct failed to start");
  assert.equal(classifiedMcp.statusLabel, "Failed");
  assert.equal(classifiedMcp.tone, "warning");
  assert.equal(classifiedMcp.isMcpStartupFailure, true);
  assert.equal(classifiedMcp.serverName, "t3-code-direct");
  assert.equal(classifiedMcp.detailText, "Connection refused on stdio transport.");
  assert.match(classifiedMcp.helperNote ?? "", /agent can still answer without it/i);
  assert.notEqual(classifiedMcp.statusLabel?.toLowerCase(), "completed");

  const errorItem = {
    ...makeBaseTurnItem(),
    type: "error",
    status: "completed",
    title: "Provider request failed",
    failure: {
      class: "provider_error",
      message: "Upstream model returned 503.",
      code: "503",
      retryable: true,
    },
  } as unknown as OrchestrationV2TurnItem;
  const classifiedErr = classifyNativeTimelineItem(errorItem);
  assert.equal(classifiedErr.statusLabel, "Failed");
  assert.equal(classifiedErr.tone, "error");
  assert.match(classifiedErr.detailText ?? "", /Upstream model returned 503/);

  const failedNotification = {
    ...makeBaseTurnItem(),
    type: "notification",
    status: "completed",
    source: { kind: "system" },
    outcome: "failed",
    summary: "MCP server t3-code failed to start",
    detail: "Process exited with code 1.",
  } as unknown as OrchestrationV2TurnItem;
  const classifiedNotif = classifyNativeTimelineItem(failedNotification);
  assert.equal(classifiedNotif.statusLabel, "Failed");
  assert.equal(classifiedNotif.tone, "warning");
  assert.equal(classifiedNotif.isMcpStartupFailure, true);

  const infoNotice = {
    ...makeBaseTurnItem(),
    type: "system_notice",
    status: "completed",
    title: "Session resumed",
    message: "Session resumed",
    level: "info",
  } as unknown as OrchestrationV2TurnItem;
  const classifiedInfo = classifyNativeTimelineItem(infoNotice);
  assert.equal(classifiedInfo.statusLabel, "Notice");
  assert.equal(classifiedInfo.tone, "neutral");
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

test("OwnerSessionRegistry.evictPrincipal immediately removes binding and disposes live store", () => {
  const registry = new OwnerSessionRegistry({
    apiUrl: API_URL,
    anonKey: makeFakeJwt("anon"),
    pinned: makePinned(),
    workspaceId: WS_ID,
    getAccessToken: async () => makeFakeJwt(),
    controlKeyStore: new MemoryControlKeyStore(),
  });

  const device = makeDevice();
  const binding = makeBinding();
  registry.syncDirectory({
    devices: [device],
    bindings: [binding],
    hostFingerprints: { [DEVICE_ID]: "FP-1234" },
  });
  assert.equal(registry.getSnapshot().bindings.length, 1);
  assert.ok(registry.getStore(BINDING_ID));

  registry.evictPrincipal(AGENT_ID);
  assert.equal(registry.getSnapshot().bindings.length, 0);
  assert.equal(registry.getStore(BINDING_ID), null);
  registry.dispose();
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

/* ---------------- 4. Mounted Chromium DOM verification ---------------- */

test("mounted Chromium verifies ThreadTimeline MCP failure status, AgentComposer native image attach, and AgentsView 'This Mac' heading", async (t) => {
  const workDir = mkdtempSync(join(tmpdir(), "cs-0318-mounted-"));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  const entryPath = join(workDir, "entry.tsx");
  writeFileSync(
    entryPath,
    `
    import React, { useState } from "react";
    import { createRoot } from "react-dom/client";
    import { ThreadTimeline } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/agent-dm/native/ThreadTimeline.tsx"))};
    import { AgentComposer } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/agent-dm/AgentComposer.tsx"))};
    import { AgentsView } from ${JSON.stringify(join(SHELL_ROOT, "apps/web/src/agents/AgentsView.tsx"))};

    const projection = {
      thread: { id: "thread-local-1" },
      runs: [],
      attempts: [],
      checkpointScopes: [],
      messages: [],
      visibleTurnItems: [],
      turnItems: [
        {
          id: "mcp-1",
          type: "system_notice",
          threadId: "thread-local-1",
          runId: null,
          attemptId: null,
          providerThreadId: null,
          providerTurnId: null,
          nativeItemRef: null,
          parentItemId: null,
          ordinal: 1,
          status: "completed",
          title: "MCP server t3-code-direct failed to start",
          message: "Failed to spawn local MCP process.",
          level: "warning",
          startedAt: null,
          completedAt: null,
          updatedAt: "2026-12-07T22:00:00.000Z",
        },
        {
          id: "mcp-2",
          type: "system_notice",
          threadId: "thread-local-1",
          runId: null,
          attemptId: null,
          providerThreadId: null,
          providerTurnId: null,
          nativeItemRef: null,
          parentItemId: null,
          ordinal: 2,
          status: "completed",
          title: "MCP server t3-code failed to start",
          message: "Executable not found.",
          level: "warning",
          startedAt: null,
          completedAt: null,
          updatedAt: "2026-12-07T22:00:01.000Z",
        },
        {
          id: "user-img-1",
          type: "user_message",
          threadId: "thread-local-1",
          runId: "run-1",
          attemptId: "attempt-1",
          providerThreadId: null,
          providerTurnId: null,
          nativeItemRef: null,
          parentItemId: null,
          ordinal: 3,
          status: "completed",
          title: null,
          startedAt: null,
          completedAt: null,
          updatedAt: "2026-12-07T22:00:02.000Z",
          createdBy: "user",
          creationSource: "web",
          messageId: "msg-img-1",
          freshContext: false,
          inputIntent: "turn_start",
          text: "",
          attachments: [
            {
              type: "image",
              id: "img-att-1",
              name: "screenshot.png",
              mimeType: "image/png",
              sizeBytes: 2048,
            },
          ],
        },
      ],
    };

    const localDevice = {
      deviceId: "33333333-3333-4333-8333-333333333333",
      deviceGeneration: 1,
      ownerUserId: "22222222-2222-4222-8222-222222222222",
      label: "Local host",
      capabilities: { providers: ["codex"] },
      identityPubEd25519: "ed25519-pub",
      secretBoxPubX25519: "x25519-pub",
      secretBoxPubSig: "sig",
      controlKeyEpoch: 1,
      lastSeenAt: new Date().toISOString(),
      revokedAt: null,
    };

    function Harness() {
      const [connectorsOpened, setConnectorsOpened] = useState([]);
      const [sentPayloads, setSentPayloads] = useState([]);
      const [staged, setStaged] = useState([]);
      const [draft, setDraft] = useState("");
      return (
        <div>
          <div data-testid="connectors-opened">{connectorsOpened.join(",")}</div>
          <div data-testid="sent-count">{sentPayloads.length}</div>
          <div data-testid="sent-json">{JSON.stringify(sentPayloads)}</div>

          <section data-testid="timeline-section">
            <ThreadTimeline
              projection={projection}
              agent="qa-local-0317"
              readOutput={async () => ""}
              renderText={(text) => <span>{text}</span>}
              openDiff={() => {}}
              onOpenConnector={(name) => setConnectorsOpened((names) => [...names, name])}
            />
          </section>

          <section data-testid="composer-section">
            <AgentComposer
              destinationKey="inbox:test"
              agentName="qa-local-0317"
              runState="idle"
              isLive={true}
              isOfflineBound={false}
              attachmentsAvailable={true}
              modelSelection={{ provider: "codex", model: "gpt-5.4", runtimeMode: "approval-required" }}
              device={localDevice}
              queuedTurns={[]}
              draft={draft}
              stagedImages={staged}
              onDraftChange={(_key, next) => setDraft(next)}
              onStageImage={(_key, img) => setStaged((prev) => [...prev, img])}
              onRemoveStagedImage={(_key, id) => setStaged((prev) => prev.filter((item) => item.uploadId !== id))}
              onClearDraft={() => {
                setDraft("");
                setStaged([]);
              }}
              onSendTurn={async (text, opts) => {
                setSentPayloads((prev) => [...prev, { text, opts }]);
              }}
              onSteerTurn={async () => {}}
              onInterruptTurn={async () => {}}
              onCancelQueuedTurn={async () => {}}
              onSwitchProvider={async () => {}}
              onUploadImage={async (bytes, fileName) => ({
                uploadId: "upload-1234",
                mime: "image/png",
                totalBytes: bytes.byteLength,
                sha256: "0".repeat(64),
              })}
            />
          </section>

          <section data-testid="agents-section">
            <AgentsView
              roster={[]}
              viewerRole="owner"
              viewerUserId="22222222-2222-4222-8222-222222222222"
              agentStatusFor={() => null}
              statusLoaded={true}
              statusFailed={false}
              onOpenAddAgent={() => {}}
              onSelectAgent={() => {}}
              onRenameAgent={async () => {}}
              onReload={async () => {}}
              hostDevices={[localDevice]}
              agentBindings={[]}
              localHost={{
                mode: "embedded",
                state: "running",
                deviceId: localDevice.deviceId,
                deviceGeneration: 1,
                ownerUserId: localDevice.ownerUserId,
                brokerReady: true,
                engineReady: true,
                relayReady: true,
                engineBundled: true,
                installationKey: null,
                errorCode: null,
                errorMessage: null,
                maxRuntimeMode: "approval-required",
              }}
            />
          </section>
        </div>
      );
    }

    createRoot(document.getElementById("root")).render(<Harness />);
    `,
    "utf8",
  );

  const mirrorRoot = resolve(SHELL_ROOT, "apps/web/upstream/src");
  const generatedRoot = resolve(SHELL_ROOT, "apps/web/src/upstream-generated");
  const shimRoot = resolve(SHELL_ROOT, "apps/web/src/upstream-shims");
  const probeOverlay = (base: string): string | null => {
    for (const ext of ["", ".ts", ".tsx", "/index.ts", "/index.tsx"]) {
      const candidate = base + ext;
      if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
    }
    return null;
  };
  const inside = (file: string, dir: string) => file.startsWith(dir + sep);

  const bundlePath = join(workDir, "bundle.js");
  await esbuild({
    entryPoints: [entryPath],
    bundle: true,
    format: "esm",
    platform: "browser",
    outfile: bundlePath,
    jsx: "automatic",
    tsconfig: join(SHELL_ROOT, "apps/web/tsconfig.json"),
    nodePaths: [join(SHELL_ROOT, "apps/web/node_modules"), join(SHELL_ROOT, "node_modules")],
    plugins: [
      {
        name: "commonswarm-upstream-overlay-test",
        setup(build) {
          build.onResolve({ filter: /\?worker$/ }, (args) => ({
            path: args.path,
            namespace: "vite-worker-stub",
          }));
          build.onLoad({ filter: /.*/, namespace: "vite-worker-stub" }, () => ({
            contents: "export default class WorkerStub { terminate() {} }",
            loader: "js",
          }));
          build.onResolve({ filter: /.*/ }, (args) => {
            if (args.path === "gt-react") {
              return { path: resolve(SHELL_ROOT, "apps/web/src/upstream-shims/_modules/gt-react.tsx") };
            }
            let overlayPath: string | null = null;
            if (args.path.startsWith("~/")) {
              overlayPath = args.path.slice(2);
            } else if (args.path.startsWith(".") && args.importer) {
              const owner = [mirrorRoot, generatedRoot, shimRoot].find((dir) => inside(args.importer, dir));
              if (owner) {
                const rel = relative(owner, resolve(dirname(args.importer), args.path));
                if (!rel.startsWith("..")) overlayPath = rel;
              }
            }
            if (overlayPath === null) return null;
            const resolved =
              probeOverlay(join(shimRoot, overlayPath)) ??
              probeOverlay(join(generatedRoot, overlayPath)) ??
              probeOverlay(join(mirrorRoot, overlayPath));
            return resolved ? { path: resolved } : null;
          });
        },
      },
    ],
    define: { "process.env.NODE_ENV": '"test"' },
  });

  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const pageErrors: string[] = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));

  await page.setContent(`<!doctype html><html><body><div id="root"></div></body></html>`);
  await page.addScriptTag({ path: bundlePath, type: "module" });
  await page.waitForSelector('[data-testid="timeline-section"]');

  // 1. Verify MCP startup failure status badges say "Failed" (NEVER "completed") and expand calm next action.
  const timelineText = await page.locator('[data-testid="timeline-section"]').innerText();
  assert.equal(/\bcompleted\b/i.test(timelineText), false, `unexpected "completed" in timeline: ${timelineText}`);
  const badges = await page.locator('[data-slot="timeline-status-badge"]').allInnerTexts();
  assert.deepEqual(badges, ["Failed", "Failed"]);

  // Click first MCP failure row to expand calm explanation. Both failing servers are built into
  // the engine and have no Connectors row, so the row offers Copy details and no link.
  await page.getByRole("button", { name: /MCP server t3-code-direct failed to start/i }).click();
  await page.waitForSelector('[data-slot="timeline-helper-note"]');
  const helperText = await page.locator('[data-slot="timeline-helper-note"]').first().innerText();
  assert.match(helperText, /agent can still answer without it/i);
  assert.equal(await page.locator('[data-copy-mcp-failure=""]').first().innerText(), "Copy details");
  assert.equal(await page.locator("[data-open-connector]").count(), 0);
  assert.equal(await page.locator('[data-testid="connectors-opened"]').innerText(), "");

  // Verify native image attachment chip renders for image-only user message.
  const attachmentChip = await page.locator('[data-slot="native-message-attachment-chip"]').innerText();
  assert.match(attachmentChip, /screenshot\.png/);

  // 2. Verify Attach image button is enabled on native local-agent thread and uploads + dispatches a PNG.
  const attachBtn = page.locator('[data-testid="composer-section"] button[title="Attach image"]');
  assert.equal(await attachBtn.isDisabled(), false, "Attach image button must be enabled on live native thread");

  // Trigger file input with a valid PNG header.
  const pngBuffer = Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  ]);
  await page.locator('[data-testid="composer-section"] input[type="file"]').setInputFiles({
    name: "proof.png",
    mimeType: "image/png",
    buffer: pngBuffer,
  });
  await page.waitForSelector('[data-testid="composer-section"] :text("proof.png")');
  await page.locator('[data-testid="composer-section"] [data-agent-send=""]').click();
  await page.waitForFunction(
    () => document.querySelector('[data-testid="sent-count"]')?.textContent === "1",
  );
  const sentJson = JSON.parse(await page.locator('[data-testid="sent-json"]').innerText()) as Array<{
    text: string;
    opts?: { attachments?: string[]; stagedImages?: Array<{ uploadId: string; name: string; mime: string }> };
  }>;
  assert.deepEqual(sentJson[0]?.opts?.attachments, ["upload-1234"]);
  assert.equal(sentJson[0]?.opts?.stagedImages?.[0]?.name, "proof.png");
  assert.equal(sentJson[0]?.opts?.stagedImages?.[0]?.mime, "image/png");

  // 3. Verify AgentsView renders "This Mac" heading instead of "Local host" for the local host card.
  const hostLabel = await page.locator('[data-testid="agents-section"] [data-slot="host-device-label"]').innerText();
  assert.equal(hostLabel, "This Mac");
  const hostAriaLabel = await page.locator('[data-testid="agents-section"] [data-slot="host-device-group"]').getAttribute("aria-label");
  assert.equal(hostAriaLabel, "This Mac");

  assert.deepEqual(pageErrors, [], `unexpected browser page errors: ${pageErrors.join("; ")}`);
});
