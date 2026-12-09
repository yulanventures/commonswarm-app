/**
 * Phase 1 PR-P1-B Verification Suite:
 * - Web & Desktop Literal Bidirectional Agent DM (`<AgentThreadView>`) mode routing & live/offline/fallback controls
 * - Offline queued turns with cancel + FIFO reconnect drain preserving exact `command_id`
 * - Pure-TS unified diff parser & renderer (line numbers, XSS/HTML safety, control/bidi stripping, truncation)
 * - Linked PR URL safety (`https:` only; rejects `javascript:`, `data:`, `http:`, credentials)
 * - Owner DM image magic-byte & 10 MiB validation
 * - Provider / model / reasoning / runtimeMode / interactionMode switcher catalog & patch builder
 * - Multi-host device grouping in `AgentsView` + graceful zero-host fallback to owner grouping
 * - Bidirectional `Waiting on you` deduplication & shared-store resolution (approval, `ask_question`, E2EE `request_secret`)
 * - Stage 2 `WorkspaceStatusBeaconStore` integration in `resolveAgentStatusForWorkspace` (<=60s live upgrade, >60s Stage 1 fallback, context teardown)
 * - Owner host directory RPC parser & fail-closed graceful degradation
 * - Component wiring contracts + strict zero-upstream-brand, zero-inline-style/script, zero-WASM, zero-node:*, CSP & token hygiene
 */
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { test } from "node:test";
import "./thread-handoff-ui.test.ts";
import {
  generateHostDeviceIdentity,
  unsealSecretBox,
  verifyOwnerCommandSignature,
} from "../../src/host/broker/crypto.ts";
import type { AgentWorkFacts, HomeOverview } from "../../src/protocol/home-contract.ts";
import type {
  AgentSeatRecord,
  ConversationRecord,
  GoTrueAuthPort,
  KeyValueStoragePort,
  PinnedAccountContext,
  ShellSessionTokens,
  WorkspaceMemberRecord,
} from "../packages/contracts/src/index.ts";
import {
  ShellAccountManager,
  createInProcessLockPort,
  workspaceOverviewFrom,
} from "../packages/runtime/src/index.ts";
import {
  AgentThreadStore,
  MAX_DM_IMAGE_BYTES,
  MemoryControlKeyStore,
  SESSION_ENVELOPE_VERSION,
  SessionClientError,
  WORKSPACE_BEACON_TTL_MS,
  WorkspaceStatusBeaconStore,
  computeKeyFingerprints,
  decodeBase64Url,
  generateOwnerControlKeyPair,
  type AgentStatusBeacon,
  type AgentThreadBindingDescriptor,
  type ControlKeyScope,
  type ControlKeyStore,
  type HostDeviceDescriptor,
  type PinnedHostIdentity,
  type RelayWebSocketLike,
  type SealedSecretBox,
  type SignedOwnerCommandEnvelope,
  type StoredControlKeyRecord,
  type ThreadSnapshot,
} from "../packages/session-client/src/index.ts";
import {
  FencedControlKeyStore,
  controlKeyErasureFenceStorageKey,
  createWebControlKeyLifecycle,
  type DurableFenceStoragePort,
} from "../apps/web/src/agent-dm/fenced-control-key-store.ts";
import {
  fetchOwnerHostDirectory,
  parseAgentThreadBindingRow,
  parseHostDeviceRow,
} from "../apps/web/src/agent-dm/host-directory.ts";
import {
  HOST_ONLINE_MAX_AGE_MS,
  buildNextModelSelection,
  buildProviderSwitcherCatalog,
  canSendLiveOwnerAction,
  drainClientOfflineQueue,
  groupAgentsByHostDevice,
  isHostDeviceOnline,
  isOwnerLiveControlsVisible,
  mergeOfflineQueuedTurns,
  mergeOwnerWaitingItems,
  normalizeLinkedPrs,
  parseUnifiedDiffHunks,
  projectToolActivitiesToWorkLog,
  resolveAgentDmRoute,
  resolveAgentStatusForWorkspace,
  resolveAgentThreadPresentation,
  resolveHostSwitcherListStatus,
  safeLinkedPrUrl,
  sanitizeDisplayText,
  validateOwnerDmImageBytes,
  type ClientQueuedOwnerTurn,
  selectRetryableOwnerTurnText,
} from "../apps/web/src/agent-dm/model.ts";
import { boundComposerMutations } from "../apps/web/src/agent-dm/native/bound-composer-mutations.ts";
import { OwnerSessionRegistry } from "../apps/web/src/agent-dm/owner-session-registry.ts";
// @ts-expect-error plain ESM guard script
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const API_URL = "https://api.commonswarm.example";
const ANON_KEY = "anon-public-key-p1b";
const OWNER_ID = "10000000-0000-4000-8000-000000000001";
const TEAMMATE_ID = "10000000-0000-4000-8000-000000000002";
const WS_ID = "20000000-0000-4000-8000-000000000001";
const OTHER_WS_ID = "20000000-0000-4000-8000-000000000002";
const DEVICE_A = "30000000-0000-4000-8000-000000000001";
const DEVICE_B = "30000000-0000-4000-8000-000000000002";
const BINDING_A = "40000000-0000-4000-8000-000000000001";
const BINDING_B = "40000000-0000-4000-8000-000000000002";
const AGENT_BOUND_1 = "50000000-0000-4000-8000-000000000001";
const AGENT_BOUND_2 = "50000000-0000-4000-8000-000000000002";
const AGENT_UNBOUND = "50000000-0000-4000-8000-000000000003";
const AGENT_TEAMMATE = "50000000-0000-4000-8000-000000000004";
const NOW_MS = Date.parse("2026-12-02T12:00:00.000Z");

function createMutablePinned(params: {
  userId: string;
  workspaceId: string | null;
}): {
  readonly pinned: PinnedAccountContext;
  invalidate(): void;
  setWorkspace(ws: string | null): void;
} {
  let valid = true;
  let workspace = params.workspaceId;
  const pinned: PinnedAccountContext = Object.freeze({
    userId: params.userId,
    loginId: `login-${params.userId}`,
    workspaceId: params.workspaceId,
    viewGeneration: 1,
    isCurrent(expectedWorkspaceId?: string | null): boolean {
      if (!valid) return false;
      if (expectedWorkspaceId !== undefined && workspace !== expectedWorkspaceId) return false;
      return true;
    },
  });
  return {
    pinned,
    invalidate() {
      valid = false;
    },
    setWorkspace(ws: string | null) {
      workspace = ws;
    },
  };
}

class FakeRelaySocket implements RelayWebSocketLike {
  readyState = 0;
  readonly url: string;
  readonly sent: string[] = [];
  closed = false;

  private readonly listeners = new Map<string, Array<(arg?: any) => void>>();
  private readonly onSend?: (data: string, ws: FakeRelaySocket) => void;

  constructor(url: string, onSend?: (data: string, ws: FakeRelaySocket) => void) {
    this.url = url;
    this.onSend = onSend;
  }

  addEventListener(type: string, listener: (...args: any[]) => void): void {
    const arr = this.listeners.get(type) ?? [];
    arr.push(listener);
    this.listeners.set(type, arr);
  }

  emitOpen(): void {
    this.readyState = 1;
    for (const fn of [...(this.listeners.get("open") ?? [])]) fn();
  }

  emitMessage(payload: unknown): void {
    if (this.readyState === 3) return;
    const raw = typeof payload === "string" ? payload : JSON.stringify(payload);
    for (const fn of [...(this.listeners.get("message") ?? [])]) fn({ data: raw });
  }

  send(data: string): void {
    this.sent.push(data);
    this.onSend?.(data, this);
  }

  close(code = 1000, reason = ""): void {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.closed = true;
    for (const fn of [...(this.listeners.get("close") ?? [])]) fn({ code, reason });
  }
}

function makeDevice(over: Partial<HostDeviceDescriptor> = {}): HostDeviceDescriptor {
  const id = over.deviceId ?? DEVICE_A;
  const gen = over.deviceGeneration ?? 1;
  const host = generateHostDeviceIdentity({ deviceId: id, deviceGeneration: gen });
  return Object.freeze({
    deviceId: id,
    deviceGeneration: gen,
    ownerUserId: OWNER_ID,
    label: "Mac mini",
    identityPubEd25519: host.identityPubEd25519,
    secretBoxPubX25519: host.secretBoxPubX25519,
    secretBoxPubSig: host.secretBoxPubSig,
    controlKeyEpoch: 1,
    lastSeenAt: new Date(NOW_MS - 10_000).toISOString(),
    revokedAt: null,
    capabilities: {
      platform: "macOS",
      providers: ["antigravity", "codex", "claudeAgent"],
      models: {
        antigravity: ["gemini-4-neon"],
        codex: ["gpt-6.2-astra"],
      },
    },
    ...over,
  });
}

function makeBinding(over: Partial<AgentThreadBindingDescriptor> = {}): AgentThreadBindingDescriptor {
  return Object.freeze({
    bindingId: BINDING_A,
    bindingEpoch: 1,
    principalId: AGENT_BOUND_1,
    primaryWorkspaceId: WS_ID,
    ownerUserId: OWNER_ID,
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    inboundPolicy: "owner_only",
    lastSeenAt: new Date(NOW_MS - 10_000).toISOString(),
    revokedAt: null,
    ...over,
  });
}

const ROSTER: readonly AgentSeatRecord[] = [
  { principalId: AGENT_BOUND_1, name: "Builder", ownerUserId: OWNER_ID, transport: "local", model: "codex" },
  { principalId: AGENT_BOUND_2, name: "Watchdog", ownerUserId: OWNER_ID, transport: "local", model: "claudeAgent" },
  { principalId: AGENT_UNBOUND, name: "Connector", ownerUserId: OWNER_ID, transport: "hosted_mcp", model: null },
  { principalId: AGENT_TEAMMATE, name: "Reviewer", ownerUserId: TEAMMATE_ID, transport: "local", model: "codex" },
];

const MEMBERS: readonly WorkspaceMemberRecord[] = [
  { userId: OWNER_ID, displayName: "the owner", email: "owner@example.com", role: "owner", revokedAt: null },
  { userId: TEAMMATE_ID, displayName: "Teammate", email: "teammate@example.com", role: "admin", revokedAt: null },
];

const CONVERSATIONS: readonly ConversationRecord[] = [
  {
    conversationId: "conv-bound-1",
    kind: "dm",
    title: "Builder",
    participantNames: ["the owner", "Builder"],
    peerAgentId: AGENT_BOUND_1,
    unreadCount: 0,
    lastActivityAt: new Date(NOW_MS).toISOString(),
  },
  {
    conversationId: "conv-unbound",
    kind: "dm",
    title: "Connector",
    participantNames: ["the owner", "Connector"],
    peerAgentId: AGENT_UNBOUND,
    unreadCount: 0,
    lastActivityAt: new Date(NOW_MS).toISOString(),
  },
  {
    conversationId: "conv-teammate-agent",
    kind: "dm",
    title: "Reviewer",
    participantNames: ["the owner", "Reviewer"],
    peerAgentId: AGENT_TEAMMATE,
    unreadCount: 0,
    lastActivityAt: new Date(NOW_MS).toISOString(),
  },
  {
    conversationId: "conv-human",
    kind: "dm",
    title: "Teammate",
    participantNames: ["the owner", "Teammate"],
    peerAgentId: null,
    unreadCount: 0,
    lastActivityAt: new Date(NOW_MS).toISOString(),
  },
];

/* ---------------- 1. Mode Routing & Owner-Only Control Gating ---------------- */

test("resolveAgentDmRoute routes owner-bound DMs to live view and teammate/unbound DMs strictly to async_fallback", () => {
  const device = makeDevice();
  const binding = makeBinding();

  // Owner <-> own bound agent -> owner_bound
  const ownerRoute = resolveAgentDmRoute({
    activeFeed: { kind: "conversation", conversationId: "conv-bound-1" },
    conversations: CONVERSATIONS,
    roster: ROSTER,
    viewerUserId: OWNER_ID,
    workspaceId: WS_ID,
    bindings: [binding],
    devices: [device],
  });
  assert.equal(ownerRoute.kind, "owner_bound");
  if (ownerRoute.kind === "owner_bound") {
    assert.equal(ownerRoute.binding.bindingId, BINDING_A);
    assert.equal(ownerRoute.device?.deviceId, DEVICE_A);
  }

  // Direct open from AgentsView without an existing cloud DM conversation -> owner_bound
  const directRoute = resolveAgentDmRoute({
    activeFeed: null,
    directAgentId: AGENT_BOUND_1,
    conversations: [],
    roster: ROSTER,
    viewerUserId: OWNER_ID,
    workspaceId: WS_ID,
    bindings: [binding],
    devices: [device],
  });
  assert.equal(directRoute.kind, "owner_bound");

  // Owner <-> unbound hosted connector agent -> async_fallback (unbound)
  const unboundRoute = resolveAgentDmRoute({
    activeFeed: { kind: "conversation", conversationId: "conv-unbound" },
    conversations: CONVERSATIONS,
    roster: ROSTER,
    viewerUserId: OWNER_ID,
    workspaceId: WS_ID,
    bindings: [binding],
    devices: [device],
  });
  assert.equal(unboundRoute.kind, "async_fallback");
  if (unboundRoute.kind === "async_fallback") {
    assert.equal(unboundRoute.reason, "unbound");
  }

  // Workspace admin/teammate <-> someone else's bound agent -> async_fallback (not_owner), NEVER owner_bound
  const teammateRoute = resolveAgentDmRoute({
    activeFeed: { kind: "conversation", conversationId: "conv-bound-1" },
    conversations: CONVERSATIONS,
    roster: ROSTER,
    viewerUserId: TEAMMATE_ID,
    workspaceId: WS_ID,
    bindings: [binding],
    devices: [device],
  });
  assert.equal(teammateRoute.kind, "async_fallback");
  if (teammateRoute.kind === "async_fallback") {
    assert.equal(teammateRoute.reason, "not_owner");
  }

  // Human-to-human DM or channel -> not_agent_dm
  assert.equal(
    resolveAgentDmRoute({
      activeFeed: { kind: "conversation", conversationId: "conv-human" },
      conversations: CONVERSATIONS,
      roster: ROSTER,
      viewerUserId: OWNER_ID,
      workspaceId: WS_ID,
      bindings: [binding],
      devices: [device],
    }).kind,
    "not_agent_dm",
  );
  assert.equal(
    resolveAgentDmRoute({
      activeFeed: { kind: "channel", channelId: "ch-general" },
      conversations: CONVERSATIONS,
      roster: ROSTER,
      viewerUserId: OWNER_ID,
      workspaceId: WS_ID,
      bindings: [binding],
      devices: [device],
    }).kind,
    "not_agent_dm",
  );
});

test("bound composer emits no legacy mutations while a native session reconnects or its capability is unknown", async (t) => {
  const { pinned } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });
  const store = new AgentThreadStore({
    apiUrl: API_URL, anonKey: ANON_KEY, pinned, binding: makeBinding(), device: makeDevice(),
    getAccessToken: async () => "fixture",
  });
  t.after(() => store.dispose());
  const base = store.getSnapshot();
  let capability: boolean | undefined;
  let online = true;
  t.mock.method(store, "getSnapshot", () => ({
    ...base, mode: online ? "live_owner" : "offline_bound", connected: online, hostOnline: online,
    activeRunId: "running", nativeThreadSessionAvailable: capability,
  }));
  const legacy: string[] = [];
  const legacyCall = async (method: string) => { legacy.push(method); };
  for (const method of ["sendTurn", "steerTurn", "interruptTurn", "cancelQueuedTurn", "editQueuedTurn",
    "promoteQueuedTurnToSteer", "switchProvider", "uploadImage"] as const) {
    t.mock.method(store, method, () => legacyCall(method));
  }
  const composer = boundComposerMutations(store, null, () => { legacy.push("offlineQueue"); });
  const send = (attachments?: string[]) => composer.send("question", { attachments });
  const mutations = [
    () => send(), // Also queues when a run is active.
    () => send(["staged-image"]),
    () => composer.upload(new Uint8Array([1]), "image.png"),
    () => composer.steer("steer", {}),
    () => composer.interrupt(),
    () => composer.edit("queued", "revision"),
    () => composer.cancel("queued"),
    () => composer.promote("queued"),
    () => composer.select({ provider: "codex", model: "default", runtimeMode: "approval-required" }),
  ];
  for (capability of [true, undefined]) {
    for (const mutate of mutations) await assert.rejects(mutate, /reconnecting|attachments are unavailable/);
    assert.deepEqual(legacy, []);
  }
  online = false;
  capability = true;
  await assert.rejects(() => send(), /reconnecting/);
  assert.deepEqual(legacy, []);
  capability = false;
  await send();
  assert.deepEqual(legacy.splice(0), ["offlineQueue"]);
  online = true;
  for (const mutate of mutations) await mutate();
  assert.deepEqual(legacy, ["sendTurn", "sendTurn", "uploadImage", "steerTurn", "interruptTurn",
    "editQueuedTurn", "cancelQueuedTurn", "promoteQueuedTurnToSteer", "switchProvider"]);
});

test("AgentThreadStore transitions gate owner-only controls truthfully across live_owner, offline_bound, and async_fallback", async () => {
  const { pinned } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });
  const device = makeDevice();
  const binding = makeBinding();

  // 1. Unbound -> async_fallback -> owner controls hidden
  const unboundStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding: null,
    device: null,
    getAccessToken: async () => "jwt-token",
  });
  assert.equal(unboundStore.getSnapshot().mode, "async_fallback");
  assert.equal(isOwnerLiveControlsVisible(unboundStore.getSnapshot()), false);
  assert.equal(canSendLiveOwnerAction(unboundStore.getSnapshot()), false);
  unboundStore.dispose();

  // 2. Teammate 403 from relay-auth -> async_fallback -> owner controls hidden immediately
  const forbiddenStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding,
    device,
    getAccessToken: async () => "jwt-teammate",
    fetchFn: async () => new Response(JSON.stringify({ error: "forbidden" }), { status: 403 }),
  });
  await forbiddenStore.connect();
  assert.equal(forbiddenStore.getSnapshot().mode, "async_fallback");
  assert.equal(forbiddenStore.getSnapshot().fallbackReason, "not_owner");
  assert.equal(isOwnerLiveControlsVisible(forbiddenStore.getSnapshot()), false);
  assert.equal(canSendLiveOwnerAction(forbiddenStore.getSnapshot()), false);
  forbiddenStore.dispose();

  // 3. Bound owner -> live_owner -> offline_bound transition
  const liveStore = new AgentThreadStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    binding,
    device,
    getAccessToken: async () => "jwt-owner",
  });
  const snapshot: ThreadSnapshot = {
    version: SESSION_ENVELOPE_VERSION,
    type: "thread_snapshot",
    binding_id: BINDING_A,
    binding_epoch: 1,
    engine_seq: 1,
    run_state: "working",
    model_selection: { provider: "codex", model: "gpt-6.2-astra", runtimeMode: "approval-required" },
    items: [],
    tool_activities: [],
    diff_hunks: [],
    pending_approvals: [],
    pending_user_inputs: [],
    pending_secrets: [],
    queued_turns: [],
    subagents: [],
    linked_prs: [],
    has_more_on_host: false,
  };
  liveStore.applySnapshot(snapshot);
  assert.equal(liveStore.getSnapshot().mode, "live_owner");
  assert.equal(isOwnerLiveControlsVisible(liveStore.getSnapshot()), true);
  assert.equal(canSendLiveOwnerAction(liveStore.getSnapshot()), true);

  liveStore.markHostOffline("host_offline");
  assert.equal(liveStore.getSnapshot().mode, "offline_bound");
  assert.equal(isOwnerLiveControlsVisible(liveStore.getSnapshot()), true);
  assert.equal(canSendLiveOwnerAction(liveStore.getSnapshot()), false);
  liveStore.dispose();
});

/* ---------------- 2. Offline Queued Turns + FIFO Single command_id Drain ---------------- */

test("offline queued turns support cancellation, merge deduplication, and FIFO reconnect drain without duplicate command_id", async () => {
  const initial: ClientQueuedOwnerTurn[] = [
    { commandId: "cmd-1", text: "First offline prompt", queuedAt: "2026-12-02T12:00:01.000Z", cancellable: true },
    { commandId: "cmd-2", text: "Cancel me", queuedAt: "2026-12-02T12:00:02.000Z", cancellable: true },
    { commandId: "cmd-3", text: "Third offline prompt", queuedAt: "2026-12-02T12:00:03.000Z", cancellable: true },
  ];

  // Cancel cmd-2 before reconnect
  const afterCancel = initial.filter((t) => t.commandId !== "cmd-2");
  const merged = mergeOfflineQueuedTurns(afterCancel, [
    { commandId: "cmd-1", text: "First offline prompt", queuedAt: "2026-12-02T12:00:01.000Z" },
  ]);
  assert.deepEqual(
    merged.map((m) => m.commandId),
    ["cmd-1", "cmd-3"],
    "merge must deduplicate identical commandId",
  );

  // Drain sequentially in FIFO order preserving exact original commandId
  const sent: Array<{ text: string; commandId: string }> = [];
  const drained: string[] = [];
  const result = await drainClientOfflineQueue(
    afterCancel,
    async (text, opts) => {
      sent.push({ text, commandId: opts.commandId });
      return { commandId: opts.commandId, queuedOffline: false };
    },
    (id) => drained.push(id),
  );
  assert.deepEqual(sent, [
    { text: "First offline prompt", commandId: "cmd-1" },
    { text: "Third offline prompt", commandId: "cmd-3" },
  ]);
  assert.deepEqual(drained, ["cmd-1", "cmd-3"]);
  assert.equal(result.remaining.length, 0);

  // Mid-drain flicker back offline stops cleanly without dropping or duplicating remaining items
  const partial = await drainClientOfflineQueue(
    afterCancel,
    async (_text, opts) => ({
      commandId: opts.commandId,
      queuedOffline: opts.commandId === "cmd-1",
    }),
  );
  assert.deepEqual(partial.drainedIds, ["cmd-1"]);
  assert.deepEqual(
    partial.remaining.map((r) => r.commandId),
    ["cmd-3"],
  );
});

/* ---------------- 3. Unified Diff Parser (XSS + Control/Bidi Safety + Line Numbers) ---------------- */

test("parseUnifiedDiffHunks tracks line numbers, strips control/bidi chars, keeps HTML/XSS payloads literal, and caps huge diffs", () => {
  const maliciousPatch = [
    "--- a/src/xss.tsx",
    "+++ b/src/xss.tsx",
    "@@ -10,3 +10,3 @@ function render() {",
    " const safe = true;",
    "-const oldVal = '<script>alert(1)</script>\u202e\u0007';",
    "+const newVal = '<img src=x onerror=alert(2)>\u001b[31m';",
    " return safe;",
  ].join("\n");

  const parsed = parseUnifiedDiffHunks([{ filePath: "src/xss\u202e.tsx\u0000", patch: maliciousPatch }]);
  assert.equal(parsed.length, 1);
  const file = parsed[0]!;
  assert.equal(file.filePath, "src/xss.tsx");
  assert.equal(file.additions, 1);
  assert.equal(file.deletions, 1);
  assert.equal(file.hunkCount, 1);

  const delLine = file.lines.find((l) => l.kind === "del")!;
  const addLine = file.lines.find((l) => l.kind === "add")!;
  assert.equal(delLine.oldLine, 11);
  assert.equal(delLine.newLine, null);
  assert.equal(addLine.oldLine, null);
  assert.equal(addLine.newLine, 11);
  assert.equal(delLine.text, "const oldVal = '<script>alert(1)</script>';");
  assert.equal(addLine.text, "const newVal = '<img src=x onerror=alert(2)>[31m';");
  assert.equal(delLine.text.includes("\u202e"), false, "bidi override must be stripped");
  assert.equal(delLine.text.includes("\u0007"), false, "BEL control char must be stripped");
  assert.equal(addLine.text.includes("\u001b"), false, "ESC control char must be stripped");

  // Truncation cap prevents DOM blowup on huge patches
  const hugeLines = ["@@ -1,5 +1,5 @@", ...Array.from({ length: 20 }, (_, i) => `+line ${i}`)].join("\n");
  const capped = parseUnifiedDiffHunks([{ filePath: "big.txt", patch: hugeLines }], 5)[0]!;
  assert.equal(capped.lines.length, 5);
  assert.equal(capped.truncatedCount, 16);
});

/* ---------------- 4. Linked PR URL Safety ---------------- */

test("safeLinkedPrUrl and normalizeLinkedPrs allow ONLY https: URLs and reject javascript:, data:, http:, credentials, and control chars", () => {
  assert.equal(
    safeLinkedPrUrl("https://github.com/yulanventures/commonswarm-app/pull/12"),
    "https://github.com/yulanventures/commonswarm-app/pull/12",
  );
  assert.equal(safeLinkedPrUrl("javascript:alert(1)"), null);
  assert.equal(safeLinkedPrUrl("JAVASCRIPT:alert(1)"), null);
  assert.equal(safeLinkedPrUrl("data:text/html,<script>alert(1)</script>"), null);
  assert.equal(safeLinkedPrUrl("vbscript:msgbox(1)"), null);
  assert.equal(safeLinkedPrUrl("http://github.com/yulanventures/commonswarm-app/pull/12"), null);
  assert.equal(safeLinkedPrUrl("https://user:pass@github.com/org/repo/pull/1"), null);
  assert.equal(safeLinkedPrUrl("https://github.com/org/repo\u0000/pull/1"), null);
  assert.equal(safeLinkedPrUrl("not-a-url"), null);

  const prs = normalizeLinkedPrs([
    { repository: "org/repo", number: 5, url: "https://github.com/org/repo/pull/5", state: "open" },
    { repository: "org/repo", number: 5, url: "https://github.com/org/repo/pull/5", state: "merged" },
    { repository: "org/repo", number: 6, url: "javascript:void(0)", state: "closed" },
  ]);
  assert.equal(prs.length, 2);
  assert.equal(prs[0]!.safeUrl, "https://github.com/org/repo/pull/5");
  assert.equal(prs[1]!.safeUrl, null);
});

/* ---------------- 5. Owner DM Image Magic Bytes & Provider Switcher ---------------- */

test("validateOwnerDmImageBytes enforces PNG/JPEG/WebP/GIF magic bytes and 10 MiB limit", () => {
  const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);
  const jpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0]);
  const gif = new Uint8Array([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0, 0, 0, 0, 0, 0]);
  const webp = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0, 0, 0, 0, 0x57, 0x45, 0x42, 0x50]);
  const svg = new TextEncoder().encode("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>");

  assert.deepEqual(validateOwnerDmImageBytes(png), { ok: true, mime: "image/png", sizeBytes: 12 });
  assert.deepEqual(validateOwnerDmImageBytes(jpeg), { ok: true, mime: "image/jpeg", sizeBytes: 12 });
  assert.deepEqual(validateOwnerDmImageBytes(gif), { ok: true, mime: "image/gif", sizeBytes: 12 });
  assert.deepEqual(validateOwnerDmImageBytes(webp), { ok: true, mime: "image/webp", sizeBytes: 12 });

  const svgResult = validateOwnerDmImageBytes(svg);
  assert.equal(svgResult.ok, false);
  assert.equal(validateOwnerDmImageBytes(new Uint8Array(0)).ok, false);

  const tooBig = new Uint8Array(MAX_DM_IMAGE_BYTES + 1);
  tooBig.set(png);
  const bigResult = validateOwnerDmImageBytes(tooBig);
  assert.equal(bigResult.ok, false);
  if (!bigResult.ok) assert.equal(bigResult.code, "too_large");
});

test("buildProviderSwitcherCatalog and buildNextModelSelection preserve active selection and patch options cleanly", () => {
  const device = makeDevice();
  const current = {
    provider: "codex",
    model: "gpt-6.2-astra",
    runtimeMode: "approval-required" as const,
    interactionMode: "default",
    options: { reasoningEffort: "high", keepFlag: true },
  };
  const catalog = buildProviderSwitcherCatalog(current, device);
  assert.deepEqual(catalog.providers, ["antigravity", "codex", "claudeAgent"]);
  assert.equal(catalog.activeReasoningEffort, "high");

  const switchedProvider = buildNextModelSelection(current, { provider: "antigravity" }, catalog);
  assert.equal(switchedProvider.provider, "antigravity");
  assert.equal(switchedProvider.model, "gemini-4-neon");
  assert.equal(buildNextModelSelection(current, { provider: "antigravity" }, {
    ...catalog, modelsByProvider: {},
  }).model, "default");
  assert.equal(switchedProvider.options?.keepFlag, true);

  const clearedEffort = buildNextModelSelection(current, { reasoningEffort: "default", interactionMode: "plan" }, catalog);
  assert.equal(clearedEffort.interactionMode, "plan");
  assert.equal("reasoningEffort" in (clearedEffort.options ?? {}), false);
  assert.equal(clearedEffort.options?.keepFlag, true);

  const workLog = projectToolActivitiesToWorkLog([
    { activityId: "a1", toolKind: "shell_exec", status: "completed", summary: "ok\u0007" },
  ]);
  assert.equal(workLog[0]!.label, "shell exec");
  assert.equal(workLog[0]!.summary, "ok");
  assert.equal(sanitizeDisplayText("abc\u202edef"), "abcdef");
});

/* ---------------- 6. Multi-Host Grouping & Zero-Host Fallback ---------------- */

test("groupAgentsByHostDevice groups bound agents by host (online first) and falls back cleanly when zero host devices exist", () => {
  // Zero host devices -> graceful fallback to classic owner-grouped layout
  const zeroHost = groupAgentsByHostDevice({
    roster: ROSTER,
    members: MEMBERS,
    viewerUserId: OWNER_ID,
    hostDevices: [],
    bindings: [],
    nowMs: NOW_MS,
  });
  assert.equal(zeroHost.hasHostDevices, false);
  assert.equal(zeroHost.hostGroups.length, 0);
  assert.equal(zeroHost.fallbackOwnerGroups.length, 2);
  assert.equal(zeroHost.fallbackOwnerGroups[0]!.owner?.userId, OWNER_ID);
  assert.equal(zeroHost.fallbackOwnerGroups[0]!.agents.length, 3);
  assert.equal(zeroHost.fallbackOwnerGroups[1]!.owner?.userId, TEAMMATE_ID);

  // Two enrolled hosts: Device B is online, Device A is offline -> Device B sorted first
  const devOffline = makeDevice({
    deviceId: DEVICE_A,
    label: "Alpha Host",
    lastSeenAt: new Date(NOW_MS - 180_000).toISOString(),
  });
  const devOnline = makeDevice({
    deviceId: DEVICE_B,
    label: "Beta Mac mini",
    lastSeenAt: new Date(NOW_MS - 5_000).toISOString(),
    capabilities: { platform: "macOS", providers: ["antigravity", "codex"] },
  });
  const bindA = makeBinding({ bindingId: BINDING_A, principalId: AGENT_BOUND_1, deviceId: DEVICE_A });
  const bindB = makeBinding({ bindingId: BINDING_B, principalId: AGENT_BOUND_2, deviceId: DEVICE_B });

  const grouped = groupAgentsByHostDevice({
    roster: ROSTER,
    members: MEMBERS,
    viewerUserId: OWNER_ID,
    hostDevices: [devOffline, devOnline],
    bindings: [bindA, bindB],
    hostFingerprints: {
      [DEVICE_A]: "1111:2222:3333:4444:5555:6666:7777:8888",
      [DEVICE_B]: "aaaa:bbbb:cccc:dddd:eeee:ffff:0000:1111",
    },
    nowMs: NOW_MS,
  });

  assert.equal(grouped.hasHostDevices, true);
  assert.equal(grouped.hostGroups.length, 2);
  assert.equal(grouped.hostGroups[0]!.device.deviceId, DEVICE_B);
  assert.equal(grouped.hostGroups[0]!.online, true);
  assert.equal(grouped.hostGroups[0]!.sasFingerprint, "aaaa:bbbb:cccc:dddd:eeee:ffff:0000:1111");
  assert.deepEqual(grouped.hostGroups[0]!.capabilities.providers, ["antigravity", "codex"]);
  assert.deepEqual(
    grouped.hostGroups[0]!.agents.map((a) => a.agent.principalId),
    [AGENT_BOUND_2],
  );

  assert.equal(grouped.hostGroups[1]!.device.deviceId, DEVICE_A);
  assert.equal(grouped.hostGroups[1]!.online, false);
  assert.deepEqual(
    grouped.hostGroups[1]!.agents.map((a) => a.agent.principalId),
    [AGENT_BOUND_1],
  );

  // Unbound owner agent (Connector) and teammate agent (Reviewer) remain visible in fallback groups
  const remainingIds = grouped.fallbackOwnerGroups.flatMap((g) => g.agents.map((a) => a.principalId));
  assert.deepEqual(remainingIds.sort(), [AGENT_UNBOUND, AGENT_TEAMMATE].sort());
});

/* ---------------- 7. Bidirectional Waiting on You + Real E2EE Secret Sealing ---------------- */

test("OwnerSessionRegistry deduplicates Waiting on you requests, resolves bidirectionally with Host Broker crypto, and tears down on context change", async () => {
  const hostId = generateHostDeviceIdentity({ deviceId: DEVICE_A, deviceGeneration: 1 });
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
    secretBoxPubX25519: hostId.secretBoxPubX25519,
    secretBoxPubSig: hostId.secretBoxPubSig,
  });
  const binding = makeBinding({ bindingId: BINDING_A, principalId: AGENT_BOUND_1, deviceId: DEVICE_A });
  const controlKey = await generateOwnerControlKeyPair("key-owner-1", { clientKind: "web" });
  const keyStore = new MemoryControlKeyStore();
  const scope = { origin: new URL(API_URL).origin, userId: OWNER_ID };
  await keyStore.putControlKey(scope, {
    metadata: controlKey.metadata,
    privateKey: controlKey.privateKey,
    publicKey: controlKey.publicKey,
  });
  const hostFp = await computeKeyFingerprints(decodeBase64Url(hostId.identityPubEd25519)!);
  await keyStore.putPinnedHost(scope, {
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
    identityFingerprintSha256: hostFp.fingerprintSha256,
    identitySasFingerprint: hostFp.sasFingerprint,
    pinnedAt: new Date(NOW_MS).toISOString(),
  });

  const sockets: FakeRelaySocket[] = [];
  const receivedCommands: SignedOwnerCommandEnvelope[] = [];
  const { pinned, setWorkspace } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });

  const fetchMock: typeof globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        ticket: "es256-owner-ticket",
        role: "viewer",
        lane: "owner",
        device_id: DEVICE_A,
        device_generation: 1,
        binding_id: BINDING_A,
        binding_epoch: 1,
        control_key_epoch: 1,
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        ttl_seconds: 60,
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );

  const registry = new OwnerSessionRegistry({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    workspaceId: WS_ID,
    pinned,
    getAccessToken: async () => "jwt-owner",
    controlKeyStore: keyStore,
    fetchFn: fetchMock,
    autoConnectBindings: false,
    webSocketFactory: (url) => {
      const ws = new FakeRelaySocket(url, (raw, sock) => {
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.type === "auth") {
          sock.emitMessage({ type: "auth_ok" });
        } else if (msg.type === "hello") {
          const helloId = typeof msg.hello_id === "string" ? msg.hello_id : undefined;
          sock.emitMessage({
            type: "hello_ack",
            lane: "owner",
            device_id: DEVICE_A,
            device_generation: 1,
            binding_id: BINDING_A,
            binding_epoch: 1,
            ...(helloId ? { hello_id: helloId, request_id: helloId } : {}),
            payload: {
              broker_time_ms: NOW_MS,
              ...(helloId ? { hello_id: helloId, request_id: helloId } : {}),
            },
          });
        } else if (msg.type === "OwnerCommand") {
          const env = msg.payload as SignedOwnerCommandEnvelope;
          receivedCommands.push(env);
          sock.emitMessage({
            type: "CommandAck",
            lane: "owner",
            device_id: DEVICE_A,
            device_generation: 1,
            binding_id: BINDING_A,
            binding_epoch: 1,
            payload: { command_id: env.command_id, ok: true },
          });
        }
      });
      sockets.push(ws);
      queueMicrotask(() => ws.emitOpen());
      return ws;
    },
  });

  try {
    registry.syncDirectory({
      devices: [device],
      bindings: [binding],
      hostFingerprints: { [DEVICE_A]: hostFp.sasFingerprint },
    });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(registry.getSnapshot().pinnedHostFingerprints[DEVICE_A], hostFp.sasFingerprint);

    const store = registry.getStore(BINDING_A)!;
    assert.ok(store);
    await store.connect();

    // Apply snapshot with 1 approval, 1 ask_question, 1 E2EE secret, plus a foreign-recipient approval that MUST be filtered out.
    store.applySnapshot({
      version: SESSION_ENVELOPE_VERSION,
      type: "thread_snapshot",
      binding_id: BINDING_A,
      binding_epoch: 1,
      engine_seq: 1,
      run_state: "waiting",
      model_selection: { provider: "codex", model: "gpt-6.2-astra", runtimeMode: "approval-required" },
      items: [],
      tool_activities: [],
      diff_hunks: [],
      pending_approvals: [
        {
          requestId: "req-1",
          toolKind: "shell.exec",
          description: "Run deploy check",
          allowAcceptAlways: false,
          recipientUserId: OWNER_ID,
          createdAt: "2026-12-02T12:00:01.000Z",
        },
        {
          requestId: "req-foreign",
          toolKind: "shell.exec",
          description: "Should not surface to wrong user",
          allowAcceptAlways: false,
          recipientUserId: TEAMMATE_ID,
          createdAt: "2026-12-02T12:00:02.000Z",
        },
      ],
      pending_user_inputs: [
        {
          requestId: "req-2",
          prompt: "Continue?",
          options: ["Yes", "No"],
          recipientUserId: OWNER_ID,
          createdAt: "2026-12-02T12:00:03.000Z",
        },
      ],
      pending_secrets: [
        {
          requestId: "req-3",
          label: "SSH Passphrase",
          reason: "Unlock deploy key",
          delivery: "secretRef",
          fields: [{ name: "passphrase", label: "Passphrase", secret: true }],
          recipientUserId: OWNER_ID,
          createdAt: "2026-12-02T12:00:04.000Z",
        },
      ],
      queued_turns: [],
      subagents: [],
      linked_prs: [],
      has_more_on_host: false,
    });

    // Deduplication across duplicated sources & recipient filtering
    const merged = mergeOwnerWaitingItems({
      sources: [store, store.getSnapshot()],
      viewerUserId: OWNER_ID,
      workspaceId: WS_ID,
      roster: ROSTER,
      devices: [device],
      hostFingerprints: registry.getSnapshot().pinnedHostFingerprints,
    });
    assert.deepEqual(
      merged.map((m) => `${m.item.kind}:${m.item.requestId}`),
      ["approval:req-1", "user_input:req-2", "secret:req-3"],
    );
    assert.equal(merged[0]!.agentName, "Builder");
    assert.equal(merged[0]!.hostLabel, "Mac mini");
    assert.equal(merged[2]!.hostSasFingerprint, hostFp.sasFingerprint);

    // 1. Resolve approval from Waiting on you -> verified signed command + cleared in BOTH views on resolution event
    await registry.respondApproval(BINDING_A, "req-1", "approve");
    assert.equal(receivedCommands.length, 1);
    assert.equal(receivedCommands[0]!.command_kind, "runtimeRequest.respond");
    assert.equal(
      verifyOwnerCommandSignature(receivedCommands[0]!, {
        algorithm: "ecdsa-p256",
        publicKey: controlKey.metadata.publicKeyP256,
      }).ok,
      true,
    );

    sockets[0]!.emitMessage({
      type: "PendingRequestResolved",
      lane: "owner",
      device_id: DEVICE_A,
      device_generation: 1,
      binding_id: BINDING_A,
      binding_epoch: 1,
      payload: {
        version: SESSION_ENVELOPE_VERSION,
        type: "pending_request_resolved",
        binding_id: BINDING_A,
        binding_epoch: 1,
        request_id: "req-1",
        kind: "approval",
        resolved_at: new Date(NOW_MS + 5000).toISOString(),
      },
    });
    assert.equal(store.getSnapshot().pendingApprovals.some((a) => a.requestId === "req-1"), false);
    assert.equal(registry.getSnapshot().waitingItems.some((w) => w.requestId === "req-1"), false);

    // 2. Resolve ask_question directly on AgentThreadStore -> clears in Waiting on you too
    await store.respondUserInput("req-2", { answer: "Yes" });
    assert.equal(receivedCommands.length, 2);
    assert.equal(
      verifyOwnerCommandSignature(receivedCommands[1]!, {
        algorithm: "ecdsa-p256",
        publicKey: controlKey.metadata.publicKeyP256,
      }).ok,
      true,
    );
    sockets[0]!.emitMessage({
      type: "PendingRequestResolved",
      lane: "owner",
      device_id: DEVICE_A,
      device_generation: 1,
      binding_id: BINDING_A,
      binding_epoch: 1,
      payload: {
        version: SESSION_ENVELOPE_VERSION,
        type: "pending_request_resolved",
        binding_id: BINDING_A,
        binding_epoch: 1,
        request_id: "req-2",
        kind: "user_input",
        resolved_at: new Date(NOW_MS + 6000).toISOString(),
      },
    });
    assert.equal(store.getSnapshot().pendingUserInputs.length, 0);
    assert.equal(registry.getSnapshot().waitingItems.some((w) => w.requestId === "req-2"), false);

    // 3. Resolve E2EE secret from Waiting on you -> ciphertext ONLY on wire, unseals cleanly with Host Broker private key
    const secretValue = "super-secret-token-xyz-987";
    await registry.respondSecretRequest(BINDING_A, "req-3", { passphrase: secretValue });
    assert.equal(receivedCommands.length, 3);
    const secretEnv = receivedCommands[2]!;
    assert.equal(secretEnv.command_kind, "secretRequest.respond");
    assert.equal(
      verifyOwnerCommandSignature(secretEnv, {
        algorithm: "ecdsa-p256",
        publicKey: controlKey.metadata.publicKeyP256,
      }).ok,
      true,
    );
    assert.equal(
      secretEnv.canonical_payload_utf8.includes(secretValue),
      false,
      "plaintext secret MUST NEVER appear in signed relay payload",
    );
    const parsedSecretPayload = JSON.parse(secretEnv.canonical_payload_utf8) as {
      request_id: string;
      sealed_box: SealedSecretBox;
    };
    const decrypted = unsealSecretBox({
      brokerX25519PrivJwk: hostId.secretBoxPrivX25519Jwk,
      sealedBox: parsedSecretPayload.sealed_box,
      deviceId: DEVICE_A,
      deviceGeneration: 1,
      bindingId: BINDING_A,
      bindingEpoch: 1,
      requestId: "req-3",
      keyId: controlKey.metadata.keyId,
    });
    assert.deepEqual(decrypted, { request_id: "req-3", values: { passphrase: secretValue } });

    // 4. Switching workspace disposes registry & closes socket immediately
    setWorkspace(OTHER_WS_ID);
    registry.syncDirectory({ devices: [device], bindings: [binding], hostFingerprints: {} });
    assert.equal(sockets[0]!.closed, true);
    assert.equal(registry.getAllStores().length, 0);
  } finally {
    registry.dispose();
  }
});

/* ---------------- 8. Stage 2 WorkspaceStatusBeaconStore Integration in agentStatusFor ---------------- */

test("resolveAgentStatusForWorkspace upgrades Stage 1 status with live Stage 2 beacons and falls back past 60s TTL or teardown", () => {
  const facts: AgentWorkFacts = {
    transport: "local",
    turn_only: false,
    connection: "live",
    last_activity_at: new Date(NOW_MS - 300_000).toISOString(),
    messages_waiting_since: null,
    messages_waiting_count: 0,
    wake: {
      watcher_at: null,
      channel_at: null,
      listener_at: new Date(NOW_MS - 30_000).toISOString(),
      turn_at: null,
    },
    doing: null,
    working_on: null,
  };
  const overview = workspaceOverviewFrom(
    {
      viewer_user_id: OWNER_ID,
      generated_at: new Date(NOW_MS).toISOString(),
      workspaces: [
        {
          workspace_id: WS_ID,
          name: "Northwind",
          role: "owner",
          last_seen_at: new Date(NOW_MS).toISOString(),
          new_messages: 0,
          content: null,
          needs_you: { asks: [], assigned: [], waiting: [] },
          people: [
            {
              user_id: OWNER_ID,
              display_name: "the owner",
              role: "owner",
              is_viewer: true,
              agents: [
                {
                  principal_id: AGENT_BOUND_1,
                  name: "Builder",
                  queue: { working: 0, up_next: 0, not_yet: 0, requests: 0 },
                  status: { work: "idle", facts },
                },
              ],
            },
          ],
        },
      ],
    } satisfies HomeOverview,
    WS_ID,
    NOW_MS,
  )!;

  let clock = NOW_MS;
  const { pinned, invalidate } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });
  const beaconStore = new WorkspaceStatusBeaconStore({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    workspaceId: WS_ID,
    pinned,
    getAccessToken: async () => "jwt",
    nowMs: () => clock,
  });

  // Before any beacon: Stage 1 fallback -> listening (ready, inlineLabel: null)
  const stage1 = resolveAgentStatusForWorkspace({
    workspaceId: WS_ID,
    liveOverview: overview,
    beaconStore,
    principalId: AGENT_BOUND_1,
    nowMs: clock,
  });
  assert.equal(stage1?.kind, "listening");
  assert.equal(stage1?.inlineLabel, null);

  // Ingest fresh Stage 2 beacon (state = working) -> immediately upgrades to pulsing live Working
  const beacon: AgentStatusBeacon = {
    type: "agent_status_beacon",
    workspace_id: WS_ID,
    principal_id: AGENT_BOUND_1,
    binding_epoch: 1,
    state: "working",
    updated_at: new Date(clock).toISOString(),
  };
  assert.equal(beaconStore.ingestBeacon(beacon, clock), true);
  const stage2 = resolveAgentStatusForWorkspace({
    workspaceId: WS_ID,
    liveOverview: overview,
    beaconStore,
    principalId: AGENT_BOUND_1,
    nowMs: clock,
  });
  assert.equal(stage2?.kind, "working");
  assert.equal(stage2?.shape, "dot");
  assert.equal(stage2?.pulse, true);
  assert.equal(stage2?.inlineLabel, "Working");

  // Past 60s TTL -> automatically falls back to Stage 1 home_overview
  clock = NOW_MS + WORKSPACE_BEACON_TTL_MS + 1;
  const expiredFallback = resolveAgentStatusForWorkspace({
    workspaceId: WS_ID,
    liveOverview: overview,
    beaconStore,
    principalId: AGENT_BOUND_1,
    nowMs: clock,
  });
  assert.equal(expiredFallback?.kind, "listening");
  assert.equal(expiredFallback?.inlineLabel, null);

  // Invalidating PinnedAccountContext disposes store cleanly on next ingest/dispose
  invalidate();
  assert.equal(beaconStore.ingestBeacon(beacon, NOW_MS), false);
  assert.equal(beaconStore.getBeacon(WS_ID, AGENT_BOUND_1, NOW_MS), null);
  beaconStore.dispose();
});

/* ---------------- 9. Host Directory Loader Parsing & Graceful Degradation ---------------- */

test("fetchOwnerHostDirectory parses valid owner devices/bindings, filters revoked/foreign rows, and degrades gracefully on 404", async () => {
  const host = generateHostDeviceIdentity({ deviceId: DEVICE_A, deviceGeneration: 2 });
  const { pinned, invalidate } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });

  assert.equal(parseHostDeviceRow({ device_id: "not-a-uuid" }), null);
  assert.equal(parseAgentThreadBindingRow({ binding_id: BINDING_A, revoked_at: "2026-12-01T00:00:00Z" }), null);

  const okFetch: typeof globalThis.fetch = async (input) => {
    const url = String(input);
    if (url.endsWith("/rpc/my_host_devices")) {
      return new Response(
        JSON.stringify({
          devices: [
            {
              device_id: DEVICE_A,
              owner_user_id: OWNER_ID,
              label: "Studio Mac mini",
              device_generation: 2,
              identity_pubkey_ed25519: host.identityPubEd25519,
              secret_box_pubkey_x25519: host.secretBoxPubX25519,
              secret_box_pubkey_sig: host.secretBoxPubSig,
              control_key_epoch: 3,
              capabilities: { platform: "macOS", providers: ["codex"] },
              last_seen_at: new Date(NOW_MS).toISOString(),
              revoked_at: null,
            },
            {
              device_id: DEVICE_B,
              owner_user_id: TEAMMATE_ID,
              label: "Other Host",
              device_generation: 1,
              identity_pubkey_ed25519: host.identityPubEd25519,
              secret_box_pubkey_x25519: host.secretBoxPubX25519,
              secret_box_pubkey_sig: host.secretBoxPubSig,
              control_key_epoch: 1,
              last_seen_at: null,
              revoked_at: null,
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(
      JSON.stringify({
        bindings: [
          {
            binding_id: BINDING_A,
            principal_id: AGENT_BOUND_1,
            primary_workspace_id: WS_ID,
            owner_user_id: OWNER_ID,
            device_id: DEVICE_A,
            device_generation: 2,
            binding_epoch: 4,
            inbound_policy: "owner_only",
            updated_at: new Date(NOW_MS).toISOString(),
            revoked_at: null,
          },
        ],
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };

  const dir = await fetchOwnerHostDirectory({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: okFetch,
  });
  assert.equal(dir.devices.length, 1);
  assert.equal(dir.devices[0]!.deviceId, DEVICE_A);
  assert.equal(dir.bindings.length, 1);
  assert.equal(dir.bindings[0]!.bindingEpoch, 4);
  assert.match(dir.hostFingerprints[DEVICE_A] ?? "", /^([0-9a-f]{4}:){7}[0-9a-f]{4}$/);

  // 404 (pre-migration backend) degrades gracefully to empty arrays
  const notFoundDir = await fetchOwnerHostDirectory({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: async () => new Response(JSON.stringify({ code: "PGRST202" }), { status: 404 }),
  });
  assert.equal(notFoundDir.devices.length, 0);
  assert.equal(notFoundDir.bindings.length, 0);

  // Stale context drops results immediately
  invalidate();
  const staleDir = await fetchOwnerHostDirectory({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS_ID,
    getAccessToken: async () => "jwt",
    fetchFn: okFetch,
  });
  assert.equal(staleDir.devices.length, 0);
});

/* ---------------- 10. Component Contracts, CSP, Token, Zero-WASM, and Hygiene Audit ---------------- */

test("agent-dm web components satisfy wiring contracts, strict zero-WASM, zero-inline-style, zero-XSS, token-only CSS, and trademark hygiene", () => {
  const hygiene = checkShellTrademarkHygiene(SHELL_ROOT);
  assert.equal(hygiene.ok, true, `Hygiene violations: ${JSON.stringify(hygiene.violations)}`);

  const agentDmDir = join(SHELL_ROOT, "apps/web/src/agent-dm");
  const files: string[] = [];
  for (const entry of readdirSync(agentDmDir)) {
    const full = join(agentDmDir, entry);
    if (statSync(full).isFile()) files.push(full);
  }
  assert.ok(files.length >= 6, "expected agent-dm modules");

  for (const file of files) {
    const rel = relative(SHELL_ROOT, file);
    const source = readFileSync(file, "utf8");
    assert.doesNotMatch(source, /dangerouslySetInnerHTML/, `${rel}: no dangerouslySetInnerHTML`);
    assert.doesNotMatch(source, /\.innerHTML\b/, `${rel}: no innerHTML`);
    assert.doesNotMatch(source, /\bstyle=\{\{/, `${rel}: no inline JSX style literals`);
    assert.doesNotMatch(source, /from\s+["']node:/, `${rel}: no node:* imports`);
    assert.doesNotMatch(source, /from\s+["']~\//, `${rel}: import UI primitives through ../kit only`);
    assert.doesNotMatch(source, /WebAssembly|\.wasm\b/i, `${rel}: strict zero-WASM`);
    assert.doesNotMatch(source, /supabase\.from\(/, `${rel}: zero raw supabase.from queries`);
  }

  // Verify required UI wiring contracts across components
  const inspectorSrc = readFileSync(join(agentDmDir, "InspectorPane.tsx"), "utf8");
  assert.match(inspectorSrc, /AGENT_DM_INSPECTOR_STORAGE_KEY\s*=\s*"commonswarm\.agent-dm\.inspector"/);
  assert.match(inspectorSrc, /<DetailPane[\s\S]*storageKey=\{AGENT_DM_INSPECTOR_STORAGE_KEY\}/);
  assert.match(inspectorSrc, /onCancelSubagent/);
  assert.match(inspectorSrc, /normalizeLinkedPrs/);
  assert.match(inspectorSrc, /<DiffViewer/);

  const requestCardsSrc = readFileSync(join(agentDmDir, "RequestCards.tsx"), "utf8");
  assert.match(requestCardsSrc, /type=\{isSecretField && !isVisible \? "password" : "text"\}/);
  assert.match(requestCardsSrc, /clearAllInputs\(\)/);
  assert.match(requestCardsSrc, /!hostSasFingerprint/);
  assert.match(requestCardsSrc, /approval\.allowAcceptAlways/);

  const threadViewSrc = readFileSync(join(agentDmDir, "AgentThreadView.tsx"), "utf8");
  assert.match(threadViewSrc, /useSyncExternalStore\(store\.subscribe,\s*store\.getSnapshot\)/);
  assert.match(threadViewSrc, /resolveAgentThreadPresentation\(/);
  assert.match(threadViewSrc, /if\s*\(presentation\.kind === "async_fallback"\)\s*\{\s*return\s*<>\{asyncFallback\}<\/>;/);
  assert.match(threadViewSrc, /if\s*\(presentation\.kind === "placement_switcher"\)\s*\{/);
  assert.match(threadViewSrc, /<InspectorPane/);
  assert.match(threadViewSrc, /data-slot="agent-offline-banner"/);

  const appSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/App.tsx"), "utf8");
  assert.match(appSrc, /new WorkspaceStatusBeaconStore\(/);
  assert.match(appSrc, /new OwnerSessionRegistry\(/);
  assert.match(appSrc, /resolveAgentStatusForWorkspace\(/);
  assert.match(appSrc, /mergeOwnerWaitingItems\(/);
  assert.match(appSrc, /<AgentThreadView/);
  assert.match(appSrc, /runtime\.signOutAccount/);
  assert.match(appSrc, /runtime\.signOutAllAccounts/);

  const bootstrapSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/bootstrap.ts"), "utf8");
  assert.match(bootstrapSrc, /createWebControlKeyLifecycle\(/);
  assert.doesNotMatch(bootstrapSrc, /clearScope\([\s\S]*?\)\.catch\(\(\)\s*=>\s*\{\}\)/, "bootstrap must never swallow clearScope errors");

  const waitingSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/waiting/WaitingView.tsx"), "utf8");
  assert.match(waitingSrc, /<ApprovalRequestCard/);
  assert.match(waitingSrc, /<UserInputRequestCard/);
  assert.match(waitingSrc, /<SecretRequestCard/);

  const agentsSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/agents/AgentsView.tsx"), "utf8");
  assert.match(agentsSrc, /groupAgentsByHostDevice\(/);
  assert.match(agentsSrc, /onOpenAgentDm/);

  // Verify agent-dm.css uses style.md CSS tokens exclusively (zero literal hex or rgba colors)
  const css = readFileSync(join(SHELL_ROOT, "apps/web/src/styles/agent-dm.css"), "utf8");
  const literalColors = css.match(/#[0-9a-fA-F]{3,8}\b|rgba?\(/g) ?? [];
  assert.deepEqual(literalColors, [], "agent-dm.css must use --cs-* tokens instead of literal colors");
});

/* ---------------- 11. Tracked Sign-Out Control-Key Erasure & Scope Fencing ---------------- */

function createTestKeyValueStorage(): DurableFenceStoragePort & {
  readonly data: Map<string, string>;
  getItemOverride: ((key: string, fallback: () => string | null) => string | null) | null;
  setItemOverride: ((key: string, value: string, fallback: () => void) => void) | null;
  removeItemOverride: ((key: string, fallback: () => void) => void) | null;
  keysOverride: ((fallback: () => readonly string[]) => readonly string[]) | null;
} {
  const data = new Map<string, string>();
  const port = {
    data,
    getItemOverride: null as ((key: string, fallback: () => string | null) => string | null) | null,
    setItemOverride: null as ((key: string, value: string, fallback: () => void) => void) | null,
    removeItemOverride: null as ((key: string, fallback: () => void) => void) | null,
    keysOverride: null as ((fallback: () => readonly string[]) => readonly string[]) | null,
    getItem: (key: string) =>
      port.getItemOverride ? port.getItemOverride(key, () => data.get(key) ?? null) : (data.get(key) ?? null),
    setItem: (key: string, value: string) => {
      if (port.setItemOverride) {
        port.setItemOverride(key, value, () => {
          data.set(key, value);
        });
        return;
      }
      data.set(key, value);
    },
    removeItem: (key: string) => {
      if (port.removeItemOverride) {
        port.removeItemOverride(key, () => {
          data.delete(key);
        });
        return;
      }
      data.delete(key);
    },
    keys: () => (port.keysOverride ? port.keysOverride(() => [...data.keys()]) : [...data.keys()]),
  };
  return port;
}

const TEST_ANON_JWT = [
  Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ role: "anon", iss: "commonswarm-test" })).toString("base64url"),
  "test-signature",
].join(".");

function createTestAccountManager(storage: KeyValueStoragePort): ShellAccountManager {
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl: () => `${API_URL}/auth/v1/authorize`,
    exchangePkceCode: async () => {
      throw new Error("unused");
    },
    verifyUser: async () => {
      throw new Error("unused");
    },
    refreshSession: async () => {
      throw new Error("unused");
    },
    signOutLocal: async () => ({ revoked: true }),
  };
  return new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: TEST_ANON_JWT },
    goTrue,
    storage,
    locks: createInProcessLockPort(),
    registeredCallbackUrls: ["https://commonswarm.com/app"],
  });
}

function createTestSessionTokens(userId: string, email: string): ShellSessionTokens {
  return {
    accessToken: `access-${userId}-${Math.random().toString(36).slice(2)}`,
    refreshToken: `refresh-${userId}-${Math.random().toString(36).slice(2)}`,
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: userId, email, displayName: email.split("@")[0] ?? userId },
  };
}

async function seedScopeSecrets(
  store: ControlKeyStore,
  scope: ControlKeyScope,
  device: HostDeviceDescriptor,
): Promise<{ readonly keyId: string; readonly pinned: PinnedHostIdentity }> {
  const generated = await generateOwnerControlKeyPair();
  await store.putControlKey(scope, {
    metadata: generated.metadata,
    privateKey: generated.privateKey,
    publicKey: generated.publicKey,
  });
  const hostFp = await computeKeyFingerprints(decodeBase64Url(device.identityPubEd25519)!);
  const pinned: PinnedHostIdentity = {
    deviceId: device.deviceId,
    deviceGeneration: device.deviceGeneration,
    identityPubEd25519: device.identityPubEd25519,
    identityFingerprintSha256: hostFp.fingerprintSha256,
    identitySasFingerprint: hostFp.sasFingerprint,
    pinnedAt: new Date(NOW_MS).toISOString(),
  };
  await store.putPinnedHost(scope, pinned);
  await store.nextClientSeq(scope, device.deviceId, generated.metadata.keyId);
  return { keyId: generated.metadata.keyId, pinned };
}

class ControllableControlKeyStore implements ControlKeyStore {
  readonly inner = new MemoryControlKeyStore();
  clearScopeImpl: ((scope: ControlKeyScope, inner: MemoryControlKeyStore) => Promise<void>) | null = null;
  getControlKeyHook: ((scope: ControlKeyScope, inner: MemoryControlKeyStore) => Promise<StoredControlKeyRecord | null>) | null = null;
  putControlKeyHook: ((scope: ControlKeyScope, record: StoredControlKeyRecord, inner: MemoryControlKeyStore) => Promise<void>) | null = null;
  clearCalls: ControlKeyScope[] = [];

  getControlKey(scope: ControlKeyScope): Promise<StoredControlKeyRecord | null> {
    if (this.getControlKeyHook) return this.getControlKeyHook(scope, this.inner);
    return this.inner.getControlKey(scope);
  }
  putControlKey(scope: ControlKeyScope, record: StoredControlKeyRecord): Promise<void> {
    if (this.putControlKeyHook) return this.putControlKeyHook(scope, record, this.inner);
    return this.inner.putControlKey(scope, record);
  }
  deleteControlKey(scope: ControlKeyScope): Promise<void> {
    return this.inner.deleteControlKey(scope);
  }
  getPinnedHost(scope: ControlKeyScope, deviceId: string): Promise<PinnedHostIdentity | null> {
    return this.inner.getPinnedHost(scope, deviceId);
  }
  putPinnedHost(scope: ControlKeyScope, identity: PinnedHostIdentity): Promise<void> {
    return this.inner.putPinnedHost(scope, identity);
  }
  listPinnedHosts(scope: ControlKeyScope): Promise<readonly PinnedHostIdentity[]> {
    return this.inner.listPinnedHosts(scope);
  }
  deletePinnedHost(scope: ControlKeyScope, deviceId: string): Promise<void> {
    return this.inner.deletePinnedHost(scope, deviceId);
  }
  nextClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    return this.inner.nextClientSeq(scope, deviceId, keyId);
  }
  getLastClientSeq(scope: ControlKeyScope, deviceId: string, keyId: string): Promise<number> {
    return this.inner.getLastClientSeq(scope, deviceId, keyId);
  }
  clearScope(scope: ControlKeyScope): Promise<void> {
    this.clearCalls.push(scope);
    if (this.clearScopeImpl) {
      return this.clearScopeImpl(scope, this.inner);
    }
    return this.inner.clearScope(scope);
  }
}

test("failed IndexedDB control-key deletion rejects sign-out, fences same-user re-login across reloads, and lifts only after cleanup succeeds", async () => {
  const storage = createTestKeyValueStorage();
  const accounts = createTestAccountManager(storage);
  const controllable = new ControllableControlKeyStore();
  const lifecycle = createWebControlKeyLifecycle({
    accounts,
    apiUrl: API_URL,
    controlKeyStore: controllable,
    fenceStorage: storage,
  });

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const otherScope: ControlKeyScope = { origin: apiOrigin, userId: TEAMMATE_ID };
  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });

  const ownerAccount = await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  await accounts.commitSignedInSession(createTestSessionTokens(TEAMMATE_ID, "teammate@example.com"));

  const { keyId: ownerKeyId } = await seedScopeSecrets(lifecycle.controlKeyStore, ownerScope, device);
  const { keyId: otherKeyId } = await seedScopeSecrets(lifecycle.controlKeyStore, otherScope, device);

  // Inject IndexedDB clearScope failure while leaving underlying records intact.
  controllable.clearScopeImpl = async () => {
    throw new Error("IndexedDB transaction aborted: disk I/O error");
  };

  // Sign-out MUST reject and never report success when erasure fails.
  await assert.rejects(
    () => lifecycle.signOutAccount(ownerAccount.loginId),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Pre-sign-out private handle and pinned host are still physically in inner storage,
  // but the scope is fenced BOTH in memory and in durable storage.
  assert.notEqual(await controllable.inner.getControlKey(ownerScope), null);
  assert.notEqual(await controllable.inner.getPinnedHost(ownerScope, DEVICE_A), null);
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "failed");
  assert.equal(lifecycle.controlKeyStore.isScopeFenced(ownerScope), true);
  assert.equal(lifecycle.controlKeyStore.listDurableFencedScopes().length, 1);

  // Other user's scope on the same origin stays completely unaffected.
  assert.equal((await lifecycle.controlKeyStore.getControlKey(otherScope))?.metadata.keyId, otherKeyId);
  assert.notEqual(await lifecycle.controlKeyStore.getPinnedHost(otherScope, DEVICE_A), null);

  // Same-user re-login MUST NOT reuse the pre-sign-out private signing handle or pinned host.
  await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  const freshGenerated = await generateOwnerControlKeyPair();

  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.listPinnedHosts(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.nextClientSeq(ownerScope, DEVICE_A, ownerKeyId),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.getLastClientSeq(ownerScope, DEVICE_A, ownerKeyId),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () =>
      lifecycle.controlKeyStore.putControlKey(ownerScope, {
        metadata: freshGenerated.metadata,
        privateKey: freshGenerated.privateKey,
        publicKey: freshGenerated.publicKey,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // OwnerSessionRegistry mounted for the re-logged-in user fails closed: never exposes pre-sign-out pin.
  const { pinned } = createMutablePinned({ userId: OWNER_ID, workspaceId: WS_ID });
  const registry = new OwnerSessionRegistry({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    workspaceId: WS_ID,
    pinned,
    getAccessToken: async () => "jwt",
    controlKeyStore: lifecycle.controlKeyStore,
    autoConnectBindings: false,
  });
  registry.syncDirectory({
    devices: [device],
    bindings: [makeBinding({ bindingId: BINDING_A, principalId: AGENT_BOUND_1, deviceId: DEVICE_A })],
    hostFingerprints: { [DEVICE_A]: "1111:2222:3333:4444:5555:6666:7777:8888" },
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(registry.getSnapshot().pinnedHostFingerprints, {});
  registry.dispose();

  // Simulate a full page reload / OAuth redirect: a brand-new FencedControlKeyStore backed by
  // the same inner store and durable storage MUST STILL fence the scope until cleanup succeeds.
  const reloadedStore = new FencedControlKeyStore({
    inner: controllable,
    fenceStorage: storage,
    fenceOriginHash: accounts.originHash,
  });
  assert.equal(reloadedStore.getScopeFenceState(ownerScope), "failed");
  await assert.rejects(
    () => reloadedStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => reloadedStore.getPinnedHost(ownerScope, DEVICE_A),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Reconciling while storage is STILL failing keeps the fence locked.
  const failedReconcile = await reloadedStore.reconcileDurableFences();
  assert.equal(failedReconcile.cleared.length, 0);
  assert.equal(failedReconcile.failed.length, 1);
  assert.equal(reloadedStore.isScopeFenced(ownerScope), true);

  // Once IndexedDB cleanup succeeds, the fence lifts and pre-sign-out secrets are provably gone.
  controllable.clearScopeImpl = null;
  const okReconcile = await reloadedStore.reconcileDurableFences();
  assert.equal(okReconcile.cleared.length, 1);
  assert.equal(okReconcile.failed.length, 0);
  assert.equal(reloadedStore.getScopeFenceState(ownerScope), "clear");
  assert.equal(reloadedStore.listDurableFencedScopes().length, 0);
  assert.equal(await reloadedStore.getControlKey(ownerScope), null);
  assert.equal(await reloadedStore.getPinnedHost(ownerScope, DEVICE_A), null);
  assert.deepEqual(await reloadedStore.listPinnedHosts(ownerScope), []);
  assert.equal(await reloadedStore.getLastClientSeq(ownerScope, DEVICE_A, ownerKeyId), 0);

  // Fresh enrollment succeeds cleanly after erasure completes.
  await reloadedStore.putControlKey(ownerScope, {
    metadata: freshGenerated.metadata,
    privateKey: freshGenerated.privateKey,
    publicKey: freshGenerated.publicKey,
  });
  assert.equal((await reloadedStore.getControlKey(ownerScope))?.metadata.keyId, freshGenerated.metadata.keyId);

  lifecycle.dispose();
});

test("same-user re-login while control-key deletion is pending is fenced until deletion resolves or fails", async () => {
  const storage = createTestKeyValueStorage();
  const accounts = createTestAccountManager(storage);
  const controllable = new ControllableControlKeyStore();
  const lifecycle = createWebControlKeyLifecycle({
    accounts,
    apiUrl: API_URL,
    controlKeyStore: controllable,
    fenceStorage: storage,
  });

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });

  /* ---- Branch A: pending deletion -> succeeds ---- */
  const firstLogin = await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  const { keyId: firstKeyId } = await seedScopeSecrets(lifecycle.controlKeyStore, ownerScope, device);

  let releaseDelete!: () => void;
  let clearStartedResolve!: () => void;
  const clearStarted = new Promise<void>((r) => {
    clearStartedResolve = r;
  });
  controllable.clearScopeImpl = async (scope, inner) => {
    clearStartedResolve();
    await new Promise<void>((resolve) => {
      releaseDelete = resolve;
    });
    await inner.clearScope(scope);
  };

  let signOutSettled = false;
  const signOutPromise = lifecycle.signOutAccount(firstLogin.loginId).then(
    (res) => {
      signOutSettled = true;
      return res;
    },
    (err) => {
      signOutSettled = true;
      throw err;
    },
  );
  await clearStarted;
  await new Promise((r) => setTimeout(r, 10));

  // Sign-out MUST stay pending while IndexedDB erasure has not finished.
  assert.equal(signOutSettled, false);
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "pending");

  // Same user re-logs in WHILE deletion is still pending!
  const reloginAccount = await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  assert.equal(accounts.getActiveAccount()?.loginId, reloginAccount.loginId);
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "pending");

  // Re-logged-in session CANNOT access pre-sign-out signing handle, pinned host, seq, or write new keys while pending.
  const replacementKey = await generateOwnerControlKeyPair();
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.nextClientSeq(ownerScope, DEVICE_A, firstKeyId),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () =>
      lifecycle.controlKeyStore.putControlKey(ownerScope, {
        metadata: replacementKey.metadata,
        privateKey: replacementKey.privateKey,
        publicKey: replacementKey.publicKey,
      }),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Release deferred deletion -> signOutAccount resolves, fence lifts, old handle & pin are gone.
  releaseDelete();
  await signOutPromise;
  assert.equal(signOutSettled, true);
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "clear");
  assert.equal(await lifecycle.controlKeyStore.getControlKey(ownerScope), null);
  assert.equal(await lifecycle.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A), null);

  // Re-logged-in user can now cleanly enroll a brand-new key.
  await lifecycle.controlKeyStore.putControlKey(ownerScope, {
    metadata: replacementKey.metadata,
    privateKey: replacementKey.privateKey,
    publicKey: replacementKey.publicKey,
  });
  assert.equal((await lifecycle.controlKeyStore.getControlKey(ownerScope))?.metadata.keyId, replacementKey.metadata.keyId);

  /* ---- Branch B: pending deletion -> fails ---- */
  let rejectDelete!: (err: Error) => void;
  let clear2StartedResolve!: () => void;
  const clear2Started = new Promise<void>((r) => {
    clear2StartedResolve = r;
  });
  controllable.clearScopeImpl = async () => {
    clear2StartedResolve();
    await new Promise<void>((_resolve, reject) => {
      rejectDelete = reject;
    });
  };

  const signOut2Promise = lifecycle.signOutAccount(reloginAccount.loginId);
  await clear2Started;
  // Re-login same user while deletion #2 is pending.
  await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "pending");
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Fail deferred deletion #2 -> sign-out rejects AND scope transitions pending -> failed (stays locked!).
  rejectDelete(new Error("IndexedDB quota/lock failure"));
  await assert.rejects(
    () => signOut2Promise,
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "failed");
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  lifecycle.dispose();
});

test("signOutAllAccounts propagates partial erasure failure and fences in-flight reads/writes racing with sign-out", async () => {
  const storage = createTestKeyValueStorage();
  const accounts = createTestAccountManager(storage);
  const controllable = new ControllableControlKeyStore();
  const lifecycle = createWebControlKeyLifecycle({
    accounts,
    apiUrl: API_URL,
    controlKeyStore: controllable,
    fenceStorage: storage,
  });

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const teammateScope: ControlKeyScope = { origin: apiOrigin, userId: TEAMMATE_ID };
  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });

  await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  await accounts.commitSignedInSession(createTestSessionTokens(TEAMMATE_ID, "teammate@example.com"));
  await seedScopeSecrets(lifecycle.controlKeyStore, ownerScope, device);
  await seedScopeSecrets(lifecycle.controlKeyStore, teammateScope, device);

  // Start an in-flight read on OWNER_ID BEFORE signOutAll runs, then hold it across signOutAll.
  let releaseInFlightRead!: () => void;
  let readEnteredResolve!: () => void;
  const readEntered = new Promise<void>((r) => {
    readEnteredResolve = r;
  });
  controllable.getControlKeyHook = async (scope, inner) => {
    if (scope.userId === OWNER_ID) {
      readEnteredResolve();
      await new Promise<void>((resolve) => {
        releaseInFlightRead = resolve;
      });
    }
    return inner.getControlKey(scope);
  };
  const racingRead = lifecycle.controlKeyStore.getControlKey(ownerScope);
  await readEntered;

  // Owner erasure succeeds, teammate erasure fails.
  controllable.clearScopeImpl = async (scope, inner) => {
    if (scope.userId === TEAMMATE_ID) {
      throw new Error("teammate IDB delete failed");
    }
    await inner.clearScope(scope);
  };

  await assert.rejects(
    () => lifecycle.signOutAllAccounts(),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Even though OWNER_ID erasure completed cleanly, the pre-sign-out in-flight read MUST reject
  // instead of returning the stale pre-sign-out signing handle.
  releaseInFlightRead();
  await assert.rejects(
    () => racingRead,
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Owner scope is cleanly cleared & unfenced; teammate scope remains fenced & blocked.
  controllable.getControlKeyHook = null;
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "clear");
  assert.equal(await lifecycle.controlKeyStore.getControlKey(ownerScope), null);
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(teammateScope), "failed");
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(teammateScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Clear calls must not double-fire for scopes already cleared under the lock.
  const ownerClears = controllable.clearCalls.filter((s) => s.userId === OWNER_ID);
  assert.equal(ownerClears.length, 1);

  // Also prove an in-flight write racing with sign-out cannot survive erasure.
  controllable.clearScopeImpl = null;
  const freshOwner = await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  let releaseRacingWrite!: () => void;
  let writeEnteredResolve!: () => void;
  const writeEntered = new Promise<void>((r) => {
    writeEnteredResolve = r;
  });
  controllable.putControlKeyHook = async (scope, record, inner) => {
    writeEnteredResolve();
    await new Promise<void>((resolve) => {
      releaseRacingWrite = resolve;
    });
    await inner.putControlKey(scope, record);
  };
  const racingKey = await generateOwnerControlKeyPair();
  const racingWrite = lifecycle.controlKeyStore.putControlKey(ownerScope, {
    metadata: racingKey.metadata,
    privateKey: racingKey.privateKey,
    publicKey: racingKey.publicKey,
  });
  await writeEntered;
  await lifecycle.signOutAccount(freshOwner.loginId);
  releaseRacingWrite();
  await assert.rejects(
    () => racingWrite,
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  controllable.putControlKeyHook = null;
  await lifecycle.controlKeyStore.awaitScopeErasures([ownerScope]);
  assert.equal(await lifecycle.controlKeyStore.getControlKey(ownerScope), null);

  lifecycle.dispose();
});

test("failed durable fence persistence followed by reload and same-user re-login fails closed (both with removeItem ok and removeItem throwing)", async () => {
  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });

  // Case 1: setItem throws (e.g. QuotaExceededError) while removeItem succeeds + IndexedDB clearScope fails -> reload -> re-login
  {
    const storage = createTestKeyValueStorage();
    const locks = createInProcessLockPort();
    const accounts1 = new ShellAccountManager({
      config: { apiUrl: API_URL, anonKey: TEST_ANON_JWT },
      goTrue: {
        buildPkceAuthorizeUrl: () => `${API_URL}/auth/v1/authorize`,
        exchangePkceCode: async () => { throw new Error("unused"); },
        verifyUser: async () => { throw new Error("unused"); },
        refreshSession: async () => { throw new Error("unused"); },
        signOutLocal: async () => ({ revoked: true }),
      },
      storage,
      locks,
      registeredCallbackUrls: ["https://commonswarm.com/app"],
    });
    const controllable = new ControllableControlKeyStore();
    const lifecycle1 = createWebControlKeyLifecycle({
      accounts: accounts1,
      apiUrl: API_URL,
      controlKeyStore: controllable,
      fenceStorage: storage,
      locks,
    });

    const login1 = await accounts1.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
    await seedScopeSecrets(lifecycle1.controlKeyStore, ownerScope, device);

    const fenceKey = controlKeyErasureFenceStorageKey(accounts1.originHash, ownerScope);
    assert.notEqual(storage.data.get(fenceKey), undefined, "active seal must exist before sign-out");

    // Simulate localStorage write failure on the fence key AND IndexedDB clearScope failure!
    storage.setItemOverride = (key, _value, fallback) => {
      if (key === fenceKey) throw new Error("QuotaExceededError: localStorage full");
      fallback();
    };
    controllable.clearScopeImpl = async () => {
      throw new Error("IndexedDB clearScope failed");
    };

    await assert.rejects(
      () => lifecycle1.signOutAccount(login1.loginId),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    lifecycle1.dispose();

    // Simulate full page reload: localStorage recovers, new account manager + new lifecycle, same inner IndexedDB!
    storage.setItemOverride = null;
    const accounts2 = new ShellAccountManager({
      config: { apiUrl: API_URL, anonKey: TEST_ANON_JWT },
      goTrue: {
        buildPkceAuthorizeUrl: () => `${API_URL}/auth/v1/authorize`,
        exchangePkceCode: async () => { throw new Error("unused"); },
        verifyUser: async () => { throw new Error("unused"); },
        refreshSession: async () => { throw new Error("unused"); },
        signOutLocal: async () => ({ revoked: true }),
      },
      storage,
      locks,
      registeredCallbackUrls: ["https://commonswarm.com/app"],
    });
    const lifecycle2 = createWebControlKeyLifecycle({
      accounts: accounts2,
      apiUrl: API_URL,
      controlKeyStore: controllable,
      fenceStorage: storage,
      locks,
    });

    // Same user logs back in after reload: old signing handle & pinned host are still in inner IDB,
    // so reads & writes MUST fail closed instead of exposing residual unsealed records!
    await accounts2.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
    const replacementKey = await generateOwnerControlKeyPair();
    await assert.rejects(
      () => lifecycle2.controlKeyStore.getControlKey(ownerScope),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    await assert.rejects(
      () => lifecycle2.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    await assert.rejects(
      () => lifecycle2.controlKeyStore.listPinnedHosts(ownerScope),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    await assert.rejects(
      () =>
        lifecycle2.controlKeyStore.putControlKey(ownerScope, {
          metadata: replacementKey.metadata,
          privateKey: replacementKey.privateKey,
          publicKey: replacementKey.publicKey,
        }),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );

    // Once IndexedDB cleanup succeeds, scope clears cleanly and fresh enrollment works.
    controllable.clearScopeImpl = null;
    await lifecycle2.controlKeyStore.clearScope(ownerScope);
    assert.equal(await lifecycle2.controlKeyStore.getControlKey(ownerScope), null);
    assert.equal(await lifecycle2.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A), null);
    await lifecycle2.controlKeyStore.putControlKey(ownerScope, {
      metadata: replacementKey.metadata,
      privateKey: replacementKey.privateKey,
      publicKey: replacementKey.publicKey,
    });
    assert.equal((await lifecycle2.controlKeyStore.getControlKey(ownerScope))?.metadata.keyId, replacementKey.metadata.keyId);
    lifecycle2.dispose();
  }

  // Case 2: BOTH setItem AND removeItem throw on fenceKey + IndexedDB clearScope fails -> reload -> re-login
  // Stale active seal still carries login1's loginId != login2 -> MUST STILL fail closed on reload!
  {
    const storage = createTestKeyValueStorage();
    const locks = createInProcessLockPort();
    const accounts1 = createTestAccountManager(storage);
    const controllable = new ControllableControlKeyStore();
    const lifecycle1 = createWebControlKeyLifecycle({
      accounts: accounts1,
      apiUrl: API_URL,
      controlKeyStore: controllable,
      fenceStorage: storage,
      locks,
    });

    const login1 = await accounts1.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
    await seedScopeSecrets(lifecycle1.controlKeyStore, ownerScope, device);

    const fenceKey = controlKeyErasureFenceStorageKey(accounts1.originHash, ownerScope);
    storage.setItemOverride = (key, _value, fallback) => {
      if (key === fenceKey) throw new Error("localStorage setItem blocked");
      fallback();
    };
    storage.removeItemOverride = (key, fallback) => {
      if (key === fenceKey) throw new Error("localStorage removeItem blocked");
      fallback();
    };
    controllable.clearScopeImpl = async () => {
      throw new Error("IndexedDB clearScope failed");
    };

    await assert.rejects(
      () => lifecycle1.signOutAccount(login1.loginId),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    lifecycle1.dispose();

    // Reload and re-login as the SAME user (new loginId) while old active seal lingers.
    storage.setItemOverride = null;
    storage.removeItemOverride = null;
    const accounts2 = createTestAccountManager(storage);
    const lifecycle2 = createWebControlKeyLifecycle({
      accounts: accounts2,
      apiUrl: API_URL,
      controlKeyStore: controllable,
      fenceStorage: storage,
      locks,
    });
    await accounts2.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));

    assert.equal(lifecycle2.controlKeyStore.getScopeFenceState(ownerScope), "failed");
    await assert.rejects(
      () => lifecycle2.controlKeyStore.getControlKey(ownerScope),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );
    await assert.rejects(
      () => lifecycle2.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A),
      (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
    );

    // Startup reconciliation cleans up the orphaned previous-login seal once IndexedDB recovers.
    controllable.clearScopeImpl = null;
    const reconciled = await lifecycle2.reconcilePendingErasures();
    assert.equal(reconciled.cleared.length, 1);
    assert.equal(reconciled.failed.length, 0);
    assert.equal(await lifecycle2.controlKeyStore.getControlKey(ownerScope), null);
    lifecycle2.dispose();
  }
});

test("durable fence read errors and malformed fence payloads fail closed instead of treating fence as empty", async () => {
  const storage = createTestKeyValueStorage();
  const accounts = createTestAccountManager(storage);
  const controllable = new ControllableControlKeyStore();
  const lifecycle = createWebControlKeyLifecycle({
    accounts,
    apiUrl: API_URL,
    controlKeyStore: controllable,
    fenceStorage: storage,
  });

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });

  await accounts.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  await seedScopeSecrets(lifecycle.controlKeyStore, ownerScope, device);
  const fenceKey = controlKeyErasureFenceStorageKey(accounts.originHash, ownerScope);

  // 1. Throwing getItem MUST fail closed (never treated as empty/clear).
  storage.getItemOverride = (key, fallback) => {
    if (key === fenceKey) throw new Error("SecurityError: storage read denied");
    return fallback();
  };
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "failed");
  assert.equal(lifecycle.controlKeyStore.isScopeFenced(ownerScope), true);
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => lifecycle.controlKeyStore.getPinnedHost(ownerScope, DEVICE_A),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  storage.getItemOverride = null;

  // 2. Malformed/corrupt JSON MUST fail closed (never treated as empty/clear).
  storage.data.set(fenceKey, "{corrupt-json");
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "failed");
  assert.equal(lifecycle.controlKeyStore.isScopeFenced(ownerScope), true);
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  const corruptReconcile = await lifecycle.reconcilePendingErasures();
  assert.equal(corruptReconcile.failed.length, 1);

  // 3. Scope-mismatched payload MUST fail closed.
  storage.data.set(
    fenceKey,
    JSON.stringify({ version: 1, state: "active", sealId: "s1", loginId: null, origin: apiOrigin, userId: TEAMMATE_ID }),
  );
  assert.equal(lifecycle.controlKeyStore.getScopeFenceState(ownerScope), "failed");
  await assert.rejects(
    () => lifecycle.controlKeyStore.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  lifecycle.dispose();
});

test("overlapping erasures across two tabs never let an earlier tab clear a newer tab's fence and isolate distinct scopes without shared-list RMW", async () => {
  const sharedStorage = createTestKeyValueStorage();
  const sharedLocks = createInProcessLockPort();
  const sharedInner = new ControllableControlKeyStore();

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const teammateScope: ControlKeyScope = { origin: apiOrigin, userId: TEAMMATE_ID };
  const originHash = "testhash01";

  const tabA = new FencedControlKeyStore({
    inner: sharedInner,
    fenceStorage: sharedStorage,
    fenceOriginHash: originHash,
    locks: sharedLocks,
  });
  const tabB = new FencedControlKeyStore({
    inner: sharedInner,
    fenceStorage: sharedStorage,
    fenceOriginHash: originHash,
    locks: sharedLocks,
  });

  const hostId = generateHostDeviceIdentity(DEVICE_A, 1);
  const device = makeDevice({
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    identityPubEd25519: hostId.identityPubEd25519,
  });
  await seedScopeSecrets(tabA, ownerScope, device);
  await seedScopeSecrets(tabB, teammateScope, device);

  // Distinct scopes use completely separate durable keys (zero shared-list read-modify-write).
  const ownerKey = controlKeyErasureFenceStorageKey(originHash, ownerScope);
  const teammateKey = controlKeyErasureFenceStorageKey(originHash, teammateScope);
  assert.notEqual(ownerKey, teammateKey);
  assert.notEqual(sharedStorage.data.get(ownerKey), undefined);
  assert.notEqual(sharedStorage.data.get(teammateKey), undefined);

  // Set up two independent barriers for overlapping erasures on ownerScope in Tab A and Tab B.
  let releaseTabA!: () => void;
  let releaseTabB!: () => void;
  let rejectTabB!: (err: Error) => void;
  let callIndex = 0;

  sharedInner.clearScopeImpl = async (scope, inner) => {
    const idx = ++callIndex;
    if (idx === 1) {
      await new Promise<void>((resolve) => {
        releaseTabA = resolve;
      });
      await inner.clearScope(scope);
      return;
    }
    if (idx === 2) {
      await new Promise<void>((resolve, reject) => {
        releaseTabB = resolve;
        rejectTabB = reject;
      });
      await inner.clearScope(scope);
      return;
    }
    await inner.clearScope(scope);
  };

  // Tab A starts erasure #1 -> persists erasureId A.
  const eraseA = tabA.beginScopeErasure(ownerScope);
  const recordAfterA = JSON.parse(sharedStorage.data.get(ownerKey)!) as { state: string; erasureId: string };
  assert.equal(recordAfterA.state, "erasing");

  // Tab B starts overlapping erasure #2 -> persists newer erasureId B.
  const eraseB = tabB.beginScopeErasure(ownerScope);
  const recordAfterB = JSON.parse(sharedStorage.data.get(ownerKey)!) as { state: string; erasureId: string };
  assert.equal(recordAfterB.state, "erasing");
  assert.notEqual(recordAfterB.erasureId, recordAfterA.erasureId);

  // Tab A's cleanup completes FIRST! It MUST NOT delete Tab B's newer fence.
  releaseTabA();
  await eraseA;

  const recordAfterAComplete = JSON.parse(sharedStorage.data.get(ownerKey)!) as { state: string; erasureId: string };
  assert.equal(recordAfterAComplete.state, "erasing");
  assert.equal(
    recordAfterAComplete.erasureId,
    recordAfterB.erasureId,
    "Tab A must never remove Tab B's newer durable fence",
  );

  // BOTH Tab A and Tab B MUST remain fenced while Tab B's erasure is still pending!
  assert.equal(tabA.isScopeFenced(ownerScope), true);
  assert.equal(tabB.isScopeFenced(ownerScope), true);
  await assert.rejects(
    () => tabA.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  await assert.rejects(
    () => tabB.getControlKey(ownerScope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  // Teammate scope (separate per-scope key) is untouched while ownerScope erasures overlap.
  assert.equal(tabB.isScopeFenced(teammateScope), false);
  assert.notEqual(await tabB.getControlKey(teammateScope), null);

  // If Tab B's erasure fails, the fence stays locked across both tabs.
  rejectTabB(new Error("Tab B IndexedDB failure"));
  await assert.rejects(
    () => eraseB,
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  assert.equal(tabA.isScopeFenced(ownerScope), true);
  assert.equal(tabB.isScopeFenced(ownerScope), true);
  assert.notEqual(sharedStorage.data.get(ownerKey), undefined);

  // Once a subsequent erasure completes cleanly (call #3), the fence removes cleanly for both tabs.
  await tabB.clearScope(ownerScope);
  assert.equal(sharedStorage.data.get(ownerKey), undefined);
  assert.equal(tabA.isScopeFenced(ownerScope), false);
  assert.equal(tabB.isScopeFenced(ownerScope), false);
  assert.equal(await tabA.getControlKey(ownerScope), null);

  // Keep lint/TS satisfied for unused resolver variable in failure branch
  assert.equal(typeof releaseTabB, "function");
});

test("paused active-seal creation in Tab A preserves Tab B's concurrent erasure marker and refuses the write", async () => {
  const sharedStorage = createTestKeyValueStorage();
  const sharedLocks = createInProcessLockPort();
  const sharedInner = new ControllableControlKeyStore();

  const makeGoTrue = (): GoTrueAuthPort => ({
    buildPkceAuthorizeUrl: () => `${API_URL}/auth/v1/authorize`,
    exchangePkceCode: async () => { throw new Error("unused"); },
    verifyUser: async () => { throw new Error("unused"); },
    refreshSession: async () => { throw new Error("unused"); },
    signOutLocal: async () => ({ revoked: true }),
  });

  const accountsTabA = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: TEST_ANON_JWT },
    goTrue: makeGoTrue(),
    storage: sharedStorage,
    locks: sharedLocks,
    registeredCallbackUrls: ["https://commonswarm.com/app"],
  });
  const accountsTabB = new ShellAccountManager({
    config: { apiUrl: API_URL, anonKey: TEST_ANON_JWT },
    goTrue: makeGoTrue(),
    storage: sharedStorage,
    locks: sharedLocks,
    registeredCallbackUrls: ["https://commonswarm.com/app"],
  });

  const login1 = await accountsTabA.commitSignedInSession(createTestSessionTokens(OWNER_ID, "owner@example.com"));
  // Sync Tab B with the persisted session before overlapping operations start.
  await accountsTabB.restorePersistedAccount();

  const lifecycleTabA = createWebControlKeyLifecycle({
    accounts: accountsTabA,
    apiUrl: API_URL,
    controlKeyStore: sharedInner,
    fenceStorage: sharedStorage,
    locks: sharedLocks,
  });
  const lifecycleTabB = createWebControlKeyLifecycle({
    accounts: accountsTabB,
    apiUrl: API_URL,
    controlKeyStore: sharedInner,
    fenceStorage: sharedStorage,
    locks: sharedLocks,
  });

  const apiOrigin = new URL(API_URL).origin;
  const ownerScope: ControlKeyScope = { origin: apiOrigin, userId: OWNER_ID };
  const fenceKey = controlKeyErasureFenceStorageKey(accountsTabA.originHash, ownerScope);

  // Pause Tab A inside ensureActiveSealBeforeWrite's IndexedDB residual-check read.
  let releaseSealRead!: () => void;
  let sealReadPausedResolve!: () => void;
  const sealReadPaused = new Promise<void>((r) => {
    sealReadPausedResolve = r;
  });
  sharedInner.getControlKeyHook = async (scope, inner) => {
    sealReadPausedResolve();
    await new Promise<void>((resolve) => {
      releaseSealRead = resolve;
    });
    return inner.getControlKey(scope);
  };

  // Hold Tab B's IndexedDB clearScope pending so its erasing marker remains active.
  let releaseTabBErase!: () => void;
  let tabBEraseStartedResolve!: () => void;
  const tabBEraseStarted = new Promise<void>((r) => {
    tabBEraseStartedResolve = r;
  });
  sharedInner.clearScopeImpl = async (scope, inner) => {
    tabBEraseStartedResolve();
    await new Promise<void>((resolve) => {
      releaseTabBErase = resolve;
    });
    await inner.clearScope(scope);
  };

  const generated = await generateOwnerControlKeyPair();
  const tabAWrite = lifecycleTabA.controlKeyStore.putControlKey(ownerScope, {
    metadata: generated.metadata,
    privateKey: generated.privateKey,
    publicKey: generated.publicKey,
  });
  await sealReadPaused;

  // While Tab A is paused awaiting IndexedDB reads, Tab B signs out and installs the erasing marker.
  const tabBSignOut = lifecycleTabB.signOutAccount(login1.loginId);
  await tabBEraseStarted;

  const erasingBeforeResume = JSON.parse(sharedStorage.data.get(fenceKey)!) as {
    state: string;
    erasureId: string;
  };
  assert.equal(erasingBeforeResume.state, "erasing");

  // Resume Tab A's IndexedDB read -> Tab A MUST refuse the write and MUST NOT overwrite Tab B's erasing marker!
  sharedInner.getControlKeyHook = null;
  releaseSealRead();
  await assert.rejects(
    () => tabAWrite,
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );

  const erasingAfterResume = JSON.parse(sharedStorage.data.get(fenceKey)!) as {
    state: string;
    erasureId: string;
  };
  assert.equal(erasingAfterResume.state, "erasing", "Tab A must never overwrite Tab B's erasing marker");
  assert.equal(erasingAfterResume.erasureId, erasingBeforeResume.erasureId);
  assert.equal(await sharedInner.inner.getControlKey(ownerScope), null, "refused write must never land in inner store");

  // Complete Tab B's erasure cleanly.
  releaseTabBErase();
  await tabBSignOut;
  assert.equal(sharedStorage.data.get(fenceKey), undefined);
  assert.equal(await sharedInner.inner.getControlKey(ownerScope), null);

  lifecycleTabA.dispose();
  lifecycleTabB.dispose();
});

test("PR-P3-B (P1-3): Web AgentThreadView exposes 1:many host thread switcher for new_thread_placement and hides controls for non-owner/unbound/revoked", () => {
  const baseBinding: AgentThreadBindingDescriptor = {
    bindingId: BINDING_A,
    bindingEpoch: 2,
    principalId: AGENT_BOUND_1,
    primaryWorkspaceId: WS_ID,
    ownerUserId: OWNER_ID,
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    engineEnvId: "env-local",
    engineProjectId: "proj-1",
    engineThreadId: null,
    inboxThreadId: null,
    wakeThreadMode: "new_thread",
    inboundPolicy: "owner_only",
    revokedAt: null,
  };
  const makeState = (overrides: Partial<ReturnType<AgentThreadStore["getSnapshot"]>>) => ({
    mode: "async_fallback" as const,
    fallbackReason: "new_thread_placement" as const,
    binding: baseBinding,
    device: null,
    connected: false,
    hostOnline: false,
    lastSeenAt: null,
    clockSkewMs: 0,
    engineSeq: 0,
    activeRunId: null,
    runState: "offline" as const,
    modelSelection: null,
    items: [],
    toolActivities: [],
    diffHunks: [],
    pendingApprovals: [],
    pendingUserInputs: [],
    pendingSecrets: [],
    queuedTurns: [],
    offlineQueue: [],
    subagents: [],
    linkedPrs: [],
    hasMoreOnHost: false,
    lastError: null,
    ...overrides,
  });

  // 1. new_thread_placement before picking a host thread -> placement_switcher (switcher visible, no inbox live controls)
  assert.deepEqual(
    resolveAgentThreadPresentation({
      bindingState: makeState({}),
      hasHostShellStore: true,
      viewingExternalHostThread: false,
    }),
    {
      kind: "placement_switcher",
      showLiveOwnerView: false,
      showHostThreadSwitcher: true,
      isNewThreadPlacement: true,
    },
  );

  // 2. new_thread_placement AFTER selecting a host thread -> live_owner (full live owner view + switcher)
  assert.deepEqual(
    resolveAgentThreadPresentation({
      bindingState: makeState({}),
      hasHostShellStore: true,
      viewingExternalHostThread: true,
    }),
    {
      kind: "live_owner",
      showLiveOwnerView: true,
      showHostThreadSwitcher: true,
      isNewThreadPlacement: true,
    },
  );

  // 3. Without hostShellStore or for any other fallback reason (not_owner, unbound, revoked, unauthenticated) -> strict async_fallback
  assert.deepEqual(
    resolveAgentThreadPresentation({
      bindingState: makeState({}),
      hasHostShellStore: false,
      viewingExternalHostThread: true,
    }),
    {
      kind: "async_fallback",
      showLiveOwnerView: false,
      showHostThreadSwitcher: false,
      isNewThreadPlacement: false,
    },
  );
  for (const reason of ["not_owner", "unbound", "revoked", "unauthenticated"] as const) {
    assert.deepEqual(
      resolveAgentThreadPresentation({
        bindingState: makeState({ fallbackReason: reason }),
        hasHostShellStore: true,
        viewingExternalHostThread: true,
      }),
      {
        kind: "async_fallback",
        showLiveOwnerView: false,
        showHostThreadSwitcher: false,
        isNewThreadPlacement: false,
      },
      `fallbackReason=${reason} must never expose owner controls or switcher`,
    );
  }
  assert.deepEqual(
    resolveAgentThreadPresentation({
      bindingState: makeState({
        binding: { ...baseBinding, revokedAt: "2026-12-02T12:00:00.000Z" },
      }),
      hasHostShellStore: true,
      viewingExternalHostThread: true,
    }),
    {
      kind: "async_fallback",
      showLiveOwnerView: false,
      showHostThreadSwitcher: false,
      isNewThreadPlacement: false,
    },
  );
});

test("HOST_ONLINE_MAX_AGE_MS widens host last_seen_at freshness to 150 s", () => {
  assert.equal(HOST_ONLINE_MAX_AGE_MS, 150_000);
  const host = generateHostDeviceIdentity({ deviceId: DEVICE_A, deviceGeneration: 1 });
  const makeDevice = (lastSeenAt: string | null): HostDeviceDescriptor => ({
    deviceId: DEVICE_A,
    ownerUserId: OWNER_ID,
    label: "Remote Mac",
    deviceGeneration: 1,
    identityPubkeyEd25519: host.identityPubEd25519,
    secretBoxPubkeyX25519: host.secretBoxPubX25519,
    secretBoxPubkeySig: host.secretBoxPubSig,
    controlKeyEpoch: 1,
    capabilities: { platform: "macOS" },
    lastSeenAt,
    revokedAt: null,
  });

  // 140 s and 150 s remain online (covering a 60 s heartbeat cadence with margin).
  assert.equal(isHostDeviceOnline(makeDevice(new Date(NOW_MS - 140_000).toISOString()), NOW_MS), true);
  assert.equal(isHostDeviceOnline(makeDevice(new Date(NOW_MS - 150_000).toISOString()), NOW_MS), true);
  // 151 s falls offline when no live agent beacon is present.
  assert.equal(isHostDeviceOnline(makeDevice(new Date(NOW_MS - 151_000).toISOString()), NOW_MS), false);
  // Live agent beacon still keeps the host online past 150 s, unless revoked.
  assert.equal(isHostDeviceOnline(makeDevice(new Date(NOW_MS - 151_000).toISOString()), NOW_MS, true), true);
  assert.equal(
    isHostDeviceOnline({ ...makeDevice(new Date(NOW_MS).toISOString()), revokedAt: new Date(NOW_MS).toISOString() }, NOW_MS, true),
    false,
  );
});

test("the thread switcher's list status and the turn a failed run can be retried with", () => {
  // Answered only once the host sent a shell snapshot. Until then: failed if the shell store
  // holds an error, loading otherwise. An empty list is "no other threads" only when answered.
  const snapshot = { snapshotSequence: 1, projects: [], threads: [] } as never;
  const error = { code: "relay_unreachable", message: "Relay unreachable." };
  assert.equal(resolveHostSwitcherListStatus(null), "loading");
  assert.equal(resolveHostSwitcherListStatus({ shellSnapshot: null, lastError: null }), "loading");
  assert.equal(resolveHostSwitcherListStatus({ shellSnapshot: null, lastError: error }), "failed");
  assert.equal(resolveHostSwitcherListStatus({ shellSnapshot: snapshot, lastError: null }), "answered");
  assert.equal(resolveHostSwitcherListStatus({ shellSnapshot: snapshot, lastError: error }), "answered", "a list the host answered is still shown");

  // The last owner turn, and only while no agent reply follows it: a turn that failed before
  // the engine echoed it is not in the list, and an older answered turn is never resent for it.
  const item = (role: "owner" | "teammate" | "agent" | "system", text: string, n: number) => ({ itemId: `i-${n}`, role, text, createdAt: `2026-12-08T10:0${n}:00.000Z` });
  assert.equal(selectRetryableOwnerTurnText([]), null);
  assert.equal(selectRetryableOwnerTurnText([item("owner", "Fix the build", 1)]), "Fix the build");
  assert.equal(selectRetryableOwnerTurnText([item("owner", "First", 1), item("agent", "Done", 2), item("owner", "Second", 3)]), "Second");
  assert.equal(selectRetryableOwnerTurnText([item("owner", "Fix the build", 1), item("system", "Run failed", 2)]), "Fix the build", "a system notice is not a reply");
  assert.equal(selectRetryableOwnerTurnText([item("owner", "First", 1), item("agent", "Done", 2)]), null, "answered: nothing to resend");
  assert.equal(selectRetryableOwnerTurnText([item("agent", "Hello", 1)]), null);
  assert.equal(selectRetryableOwnerTurnText([item("owner", "   ", 1)]), null, "an image-only or blank turn is not resent as text");
  assert.equal(selectRetryableOwnerTurnText([item("owner", "  keep spacing  ", 1)]), "  keep spacing  ", "the text is resent as it was sent");

  // The view's wiring: Retry only for a failed run that can be sent to, and the switcher's
  // status rows read the same rule.
  const viewSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/agent-dm/AgentThreadView.tsx"), "utf8");
  assert.match(viewSrc, /const canRetryFailedTurn = state\.runState === "error" && isLive && retryTurnText !== null;/);
  assert.match(viewSrc, /const switcherListStatus = resolveHostSwitcherListStatus\(hostShellState\);/);
  assert.match(viewSrc, /switcherListStatus === "loading"[\s\S]{0,400}Loading threads/);
  assert.match(viewSrc, /switcherListStatus === "failed"[\s\S]{0,700}Could not load threads[\s\S]{0,400}hostShellStore\.connect\(\)/);
  assert.match(viewSrc, /<StatusPill tone="needs-you">Error<\/StatusPill>/, "the header pill stays Error");
});
