/**
 * Account-trust PR 5 UI & security witnesses:
 * - Hosts & devices local hosting presenter (all 7 DesktopLocalHostingState values + foreign_owner non-leakage)
 * - Local owner IPC error mapping (offline 503 refusal, silent confirmation cancel, busy, non-owner)
 * - Remote host row presenter across all OwnerHostPresenceKind states + Remove safety gate
 * - Settings > Debug strict redaction, foreign_owner non-leakage, and synchronous cross-account fencing
 * - PR 4 IPC diagnostic action allowlist & trusted summary templates
 */
import assert from "node:assert/strict";
import test from "node:test";
import {
  DiagnosticLogBuffer,
  type DesktopDebugLogSnapshot,
  type DiagnosticLogEntry,
} from "../packages/contracts/src/index.ts";
import { remoteStockEnvironmentId } from "../packages/contracts/src/stock-scope.ts";
import { localHostDiagnostic, readScopedLocalHost, type DesktopLocalHostStatusSnapshot } from "../apps/web/src/agents/desktop-onboarding.ts";
import type { DesktopLocalHostingStatus } from "../apps/web/src/desktop-bridge.ts";
import { buildDebugSettingsView } from "../apps/web/src/company/debug-settings-model.ts";
import {
  EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT,
  buildOwnerHostDirectory,
  canKeepActiveRemoteStockRoute,
  canNavigateToRemoteStockEntry,
  countHostsNeedingAttention,
  findConnectingRemoteStockCandidate,
  formatOwnerDirectoryScopeKey,
  resolveDirectAgentRemoteNavigation,
  resolveRemoteRowNavigation,
  type OwnerHostDirectorySnapshot,
  type OwnerHostEntry,
  type OwnerHostPresenceKind,
  type RemoteStockCandidate,
} from "../apps/web/src/company/host-directory-view.ts";
import {
  mapLocalOwnerActionError,
  presentHostRemovalConfirm,
  presentLocalHostingCard,
  presentOwnerHostRow,
  selectOwnedInstallationKeyId,
} from "../apps/web/src/company/hosts-settings-model.ts";

const DEVICE_A = "11111111-1111-4111-8111-111111111111";
const DEVICE_B = "22222222-2222-4222-8222-222222222222";
const OWNER = "aaaa1111-1111-4111-8111-111111111111";
const WS = "bbbb1111-1111-4111-8111-111111111111";

function baseLocalStatus(
  hosting: DesktopLocalHostingStatus,
  over: Partial<DesktopLocalHostStatusSnapshot> = {},
): DesktopLocalHostStatusSnapshot {
  return {
    mode: hosting.hostProfile,
    state: hosting.state === "running" ? "running" : "stopped",
    engineBundled: true,
    bundledEngineSha256: "abc123",
    appVersion: "0.3.40",
    deviceId: hosting.deviceId,
    deviceGeneration: hosting.deviceGeneration,
    ownerUserId: hosting.ownedByThisAccount ? OWNER : null,
    engineReady: hosting.state === "running",
    brokerReady: hosting.state === "running",
    relayReady: hosting.state === "running",
    upgradeApplied: false,
    errorCode: null,
    errorMessage: null,
    identityPubEd25519: "ed25519-pub-secret-check",
    identitySasFingerprint: "ABCD-EFGH-1234-5678",
    hosting,
    ...over,
  };
}

function sampleHostEntry(over: Partial<OwnerHostEntry> = {}): OwnerHostEntry {
  return {
    deviceId: DEVICE_B,
    deviceGeneration: 2,
    label: "MacBook Pro",
    isLocalMac: false,
    paired: false,
    online: false,
    lastSeenAt: "2026-12-10T03:00:00.000Z",
    pairingMode: "account_auto",
    trustSource: null,
    presenceKind: "connecting",
    presenceLabel: "Connecting",
    bindings: [],
    ...over,
  };
}

test("local identity waits for workspace sync, retries a stale read and drops late results on switch", async () => {
  const sync = Promise.withResolvers<void>();
  let active = true;
  const pinned = { loginId: "login", userId: OWNER, workspaceId: WS, viewGeneration: 1, isCurrent: () => active };
  const auth = { waitForPendingSync: () => sync.promise };
  const stopped = baseLocalStatus({
    state: "stopped", hostProfile: "embedded", ownedByThisAccount: true, deviceId: DEVICE_A,
    deviceGeneration: 1, pairingMode: null, pairingModeExplicit: false,
  }, { deviceId: null });
  let reads = 0;
  const first = readScopedLocalHost({
    async getLocalHostStatus() {
      return ++reads === 1 ? { ok: false, error: { code: "stale_context", message: "switching" } }
        : { ok: true, data: stopped };
    },
  }, auth, pinned, () => true);
  await Promise.resolve();
  assert.equal(reads, 0);
  sync.resolve();
  assert.equal((await first)?.hosting?.deviceId, DEVICE_A);
  assert.equal(reads, 2);
  assert.equal(await readScopedLocalHost({
    async getLocalHostStatus() { return { ok: false, error: { code: "stale_context", message: "switching" } }; },
  }, auth, pinned, () => true), undefined);
  assert.equal(await readScopedLocalHost({
    async getLocalHostStatus() { return { ok: false, error: { code: "forbidden", message: "refused" } }; },
  }, auth, pinned, () => true), null);
  assert.equal(await readScopedLocalHost({
    async getLocalHostStatus() {
      active = false;
      return { ok: true, data: stopped };
    },
  }, auth, pinned, () => true), null);
});

test("presentLocalHostingCard covers all 7 PR 4 states and hides every detail for foreign_owner", () => {
  const running = presentLocalHostingCard(
    baseLocalStatus({
      state: "running",
      hostProfile: "embedded",
      ownedByThisAccount: true,
      deviceId: DEVICE_A,
      deviceGeneration: 3,
      pairingMode: "account_auto",
      pairingModeExplicit: false,
    }),
    OWNER,
    { serverAccountAutoActive: true },
  );
  assert.ok(running);
  assert.equal(running.badgeLabel, "Online");
  assert.equal(running.badgeTone, "working");
  assert.equal(running.canStop, true);
  assert.equal(running.canResume, false);
  assert.equal(running.showPairingModeRow, true);
  assert.equal(running.canTogglePairingMode, true);
  assert.equal(running.pairingMode, "account_auto");
  assert.equal(running.configuredPairingMode, "account_auto");
  assert.equal(running.canShowLocalManualPair, true);
  assert.equal(running.shortDeviceId, "11111111");
  assert.equal(running.deviceGeneration, 3);

  const hardened = presentLocalHostingCard(
    baseLocalStatus({
      state: "running",
      hostProfile: "hardened",
      ownedByThisAccount: false,
      deviceId: null,
      deviceGeneration: null,
      pairingMode: null,
      pairingModeExplicit: null,
    }),
  );
  assert.ok(hardened);
  assert.equal(hardened.canStop, false);
  assert.equal(hardened.canTogglePairingMode, false);
  assert.equal(hardened.canShowLocalManualPair, false);

  const stoppedByOwner = presentLocalHostingCard(
    baseLocalStatus({
      state: "stopped_by_owner",
      hostProfile: "embedded",
      ownedByThisAccount: true,
      deviceId: DEVICE_A,
      deviceGeneration: 3,
      pairingMode: null,
      pairingModeExplicit: null,
    }),
  );
  assert.ok(stoppedByOwner);
  assert.equal(stoppedByOwner.badgeLabel, "Stopped");
  assert.equal(stoppedByOwner.canResume, true);
  assert.equal(stoppedByOwner.canStop, false);
  assert.equal(stoppedByOwner.canSetup, false);

  const waitingCloud = presentLocalHostingCard(
    baseLocalStatus({
      state: "stopped",
      hostProfile: "embedded",
      ownedByThisAccount: true,
      deviceId: DEVICE_A,
      deviceGeneration: 3,
      pairingMode: null,
      pairingModeExplicit: null,
    }),
  );
  assert.ok(waitingCloud);
  assert.equal(waitingCloud.badgeLabel, "Waiting");
  assert.match(waitingCloud.message ?? "", /cloud confirmation/i);
  assert.equal(waitingCloud.canResume, false);
  assert.equal(waitingCloud.canSetup, false);

  const revoked = presentLocalHostingCard(
    baseLocalStatus({
      state: "revoked",
      hostProfile: "embedded",
      ownedByThisAccount: true,
      deviceId: DEVICE_A,
      deviceGeneration: 3,
      pairingMode: null,
      pairingModeExplicit: null,
    }),
  );
  assert.ok(revoked);
  assert.equal(revoked.canSetup, true);
  assert.equal(revoked.setupFreshIdentity, true);
  assert.equal(revoked.setupLabel, "Connect this Mac");

  const uninitialized = presentLocalHostingCard(
    baseLocalStatus({
      state: "uninitialized",
      hostProfile: "embedded",
      ownedByThisAccount: false,
      deviceId: null,
      deviceGeneration: null,
      pairingMode: null,
      pairingModeExplicit: null,
    }),
  );
  assert.ok(uninitialized);
  assert.equal(uninitialized.canSetup, true);
  assert.equal(uninitialized.setupFreshIdentity, false);

  // foreign_owner must disclose ZERO deviceId, deviceGeneration, pairingMode, or owner controls
  const foreign = presentLocalHostingCard(
    baseLocalStatus(
      {
        state: "foreign_owner",
        hostProfile: "embedded",
        ownedByThisAccount: false,
        deviceId: DEVICE_A, // even if mispopulated, presenter must redact
        deviceGeneration: 9,
        pairingMode: "account_auto",
        pairingModeExplicit: true,
      },
      { deviceId: DEVICE_A, deviceGeneration: 9, ownerUserId: "other-owner" },
    ),
  );
  assert.ok(foreign);
  assert.equal(foreign.state, "foreign_owner");
  assert.equal(foreign.shortDeviceId, null);
  assert.equal(foreign.deviceGeneration, null);
  assert.equal(foreign.pairingMode, null);
  assert.equal(foreign.canStop, false);
  assert.equal(foreign.canResume, false);
  assert.equal(foreign.canSetup, false);
  assert.equal(foreign.canTogglePairingMode, false);
  assert.equal(foreign.canShowLocalManualPair, false);

  const ambiguous = presentLocalHostingCard(
    baseLocalStatus({
      state: "ambiguous_state",
      hostProfile: "embedded",
      ownedByThisAccount: false,
      deviceId: null,
      deviceGeneration: null,
      pairingMode: null,
      pairingModeExplicit: null,
    }),
  );
  assert.ok(ambiguous);
  assert.equal(ambiguous.badgeTone, "needs-you");
  assert.equal(ambiguous.canStop, false);
  assert.equal(ambiguous.canResume, false);
  assert.equal(ambiguous.canSetup, false);
});

test("mapLocalOwnerActionError handles offline resume refusal and silent confirmation cancel", () => {
  assert.deepEqual(
    mapLocalOwnerActionError({ code: "confirmation_declined", message: "cancelled" }, "resume"),
    { message: null, cancelled: true },
  );
  assert.deepEqual(
    mapLocalOwnerActionError({ code: "confirmation_declined", message: "cancelled" }, "pairing_mode"),
    { message: null, cancelled: true },
  );
  const offline = mapLocalOwnerActionError(
    { code: "local_host_unconfirmed", message: "offline" },
    "resume",
  );
  assert.equal(offline.cancelled, false);
  assert.match(offline.message ?? "", /offline/i);
  const unavailable = mapLocalOwnerActionError(
    { code: "local_host_unavailable", message: "revoked" },
    "resume",
  );
  assert.equal(unavailable.cancelled, false);
  assert.match(unavailable.message ?? "", /cannot be resumed/i);
});

test("presentOwnerHostRow hides manual Pair for connecting hosts, keeps identity_changed fail-closed, and gates Remove", () => {
  // Connecting (account_auto in flight) must NOT show Pair CTA.
  const connecting = presentOwnerHostRow(
    sampleHostEntry({ presenceKind: "connecting", presenceLabel: "Connecting", online: false }),
    { directoryLoaded: true },
  );
  assert.equal(connecting.actionKind, "none");
  assert.equal(connecting.badgeLabel, "Connecting");
  assert.equal(connecting.pairingModeLabel, "Automatic");
  assert.equal(connecting.canRemove, true);

  // Only manual_pairing_required (not_paired) surfaces the primary Pair action.
  const manual = presentOwnerHostRow(
    sampleHostEntry({
      presenceKind: "not_paired",
      presenceLabel: "Pair host",
      pairingMode: "manual_sas",
      online: true,
    }),
    { directoryLoaded: true },
  );
  assert.equal(manual.actionKind, "pair");
  assert.equal(manual.pairingModeLabel, "Manual code");
  assert.equal(manual.canRemove, true, "an online host can be removed: a duplicate enrollment is online");

  // Stale/unloaded directory blocks Remove even for offline hosts.
  const staleDir = presentOwnerHostRow(
    sampleHostEntry({ presenceKind: "offline", presenceLabel: "Offline", online: false }),
    { directoryLoaded: false },
  );
  assert.equal(staleDir.canRemove, false, "Remove must stay disabled when directory is not loaded");

  // A host with a live relay connection can be removed as well.
  const relayConnected = presentOwnerHostRow(
    sampleHostEntry({
      paired: true,
      online: false,
      presenceKind: "offline",
      presenceLabel: "Offline",
    }),
    { directoryLoaded: true, remotePresence: "connected" },
  );
  assert.equal(relayConnected.presenceKind, "online");
  assert.equal(relayConnected.canRemove, true);
  const relayConnectedStale = presentOwnerHostRow(
    sampleHostEntry({ paired: true, online: true, presenceKind: "online", presenceLabel: "Online" }),
    { directoryLoaded: false, remotePresence: "connected" },
  );
  assert.equal(relayConnectedStale.canRemove, false, "an online host still needs a loaded directory");

  // Recovery states map cleanly without auto-approving changed identity.
  const cases: readonly [OwnerHostPresenceKind, string, boolean][] = [
    ["identity_changed", "pair_manual_warning", true],
    ["sign_in_required", "verify_client", true],
    ["key_revoked", "control_keys", true],
    ["device_limit", "control_keys", true],
    ["identity_pending", "none", false],
    ["older_installation", "none", false],
  ];
  for (const [kind, expectedAction, expectNote] of cases) {
    const row = presentOwnerHostRow(sampleHostEntry({ presenceKind: kind, online: false }), {
      directoryLoaded: true,
    });
    assert.equal(row.actionKind, expectedAction, `action for ${kind}`);
    assert.equal(Boolean(row.note), expectNote, `note for ${kind}`);
  }
  for (const online of [true, false]) {
    const row = presentOwnerHostRow(sampleHostEntry({ presenceKind: "sign_in_required", online }), {
      directoryLoaded: true,
    });
    assert.equal(row.badgeLabel, online ? "Recently active" : "Offline");
    assert.doesNotMatch(JSON.stringify(row), /sign in again/i);
    assert.equal(row.badgeTone, "idle");
  }
});

test("host removal confirm names the agents that lose the host and says it is permanent", () => {
  assert.deepEqual(presentHostRemovalConfirm({ hostLabel: "Mac mini", agentNames: [], agentCount: 0 }), {
    title: "Remove Mac mini?",
    detail: "This is permanent. Any agent bound to it in another workspace loses it.",
    confirmLabel: "Remove host",
  });
  assert.equal(
    presentHostRemovalConfirm({ hostLabel: "Mac mini", agentNames: ["Scout"], agentCount: 1 }).detail,
    "This is permanent. Scout loses this host, and so does any agent bound to it in another workspace.",
  );
  assert.equal(
    presentHostRemovalConfirm({ hostLabel: "Mac mini", agentNames: ["Scout", " Builder "], agentCount: 2 }).detail,
    "This is permanent. Scout and Builder lose this host, and so does any agent bound to it in another workspace.",
  );
  assert.equal(
    presentHostRemovalConfirm({ hostLabel: "Mac mini", agentNames: ["A", "B", "C"], agentCount: 3 }).detail,
    "This is permanent. A, B and C lose this host, and so does any agent bound to it in another workspace.",
  );
  // More than three names, or bound agents whose name is not known here, are counted.
  assert.equal(
    presentHostRemovalConfirm({ hostLabel: "Mac mini", agentNames: ["A", "B", "C", "D"], agentCount: 6 }).detail,
    "This is permanent. A, B, C and 3 more lose this host, and so does any agent bound to it in another workspace.",
  );
  assert.equal(
    presentHostRemovalConfirm({ hostLabel: "Mac mini", agentNames: [], agentCount: 1 }).detail,
    "This is permanent. 1 agent here loses this host, and so does any agent bound to it in another workspace.",
  );
  assert.equal(
    presentHostRemovalConfirm({ hostLabel: "Mac mini", agentNames: ["", "  "], agentCount: 2 }).detail,
    "This is permanent. 2 agents here lose this host, and so does any agent bound to it in another workspace.",
  );
});

test("missing account identities distinguish older installations from live or newly registered computers", () => {
  const device = {
    deviceId: DEVICE_B,
    deviceGeneration: 1,
    ownerUserId: OWNER,
    label: "Studio",
    identityPubEd25519: "pub",
    secretBoxPubX25519: "box",
    secretBoxPubSig: "sig",
    controlKeyEpoch: 1,
    lastSeenAt: "2026-12-10T03:00:00.000Z",
    revokedAt: null,
  };
  const build = (extra: Record<string, unknown> = {}, localDeviceId?: string) =>
    buildOwnerHostDirectory({
      scopeKey: JSON.stringify(["login-a", WS, 1]),
      ownerUserId: OWNER,
      workspaceId: WS,
      devices: [{ ...device, ...extra }],
      ...(localDeviceId ? { localDeviceId, localDeviceRunning: true } : {}),
      bindings: [],
      pairedConfigsByDeviceId: new Map(),
      pairingStatesByDeviceId: new Map([[DEVICE_B, "host_update_required"]]),
      keyStatusKind: "ready",
      nowMs: Date.parse("2026-12-10T03:00:10.000Z"),
    }).snapshot.hosts[0]!;

  const inactive = { lastSeenAt: "2026-12-04T03:00:00.000Z" };
  const old = build(inactive);
  assert.equal(old.presenceKind, "older_installation");
  const oldRow = presentOwnerHostRow(old, { directoryLoaded: true });
  assert.equal(oldRow.badgeLabel, "Older installation");
  assert.equal(oldRow.badgeTone, "idle");
  assert.equal(oldRow.actionKind, "none");
  assert.equal(oldRow.canRemove, true);
  assert.equal(build(inactive, DEVICE_B).presenceKind, "online");
  // The same channel author can have records from both installations.
  // A higher epoch on the obsolete one must not steal the current destination.
  const binding = (deviceId: string, bindingEpoch: number) => ({
    deviceId, bindingEpoch, bindingId: deviceId, deviceGeneration: 1, engineThreadId: "thread-" + deviceId,
    principalId: "agent", ownerUserId: OWNER, primaryWorkspaceId: WS, inboundPolicy: "owner_only" as const,
  });
  const mixed = buildOwnerHostDirectory({
    ownerUserId: OWNER, workspaceId: WS, localDeviceId: DEVICE_A, localDeviceRunning: true,
    devices: [{ ...device, ...inactive }, { ...device, deviceId: DEVICE_A }],
    bindings: [binding(DEVICE_B, 5), binding(DEVICE_A, 1)],
    pairedConfigsByDeviceId: new Map(), pairingStatesByDeviceId: new Map([[DEVICE_B, "host_update_required"]]),
    nowMs: Date.parse("2026-12-10T03:00:10.000Z"),
  }).snapshot;
  assert.equal(mixed.hosts[0]?.bindings.length, 1);
  assert.equal(mixed.hosts[1]?.label, "Studio");
  assert.equal(mixed.bindingsByPrincipalId.get("agent")?.host.deviceId, DEVICE_A);
  for (const host of [
    build(), build({ lastSeenAt: null, createdAt: device.lastSeenAt }),
    build({ ...inactive, pqV2: { identityKeyId: "kid", hybridFingerprintSha384: "fp" } }),
  ]) {
    assert.equal(host.presenceKind, "identity_pending");
    assert.equal(host.presenceLabel, "Waiting for host");
    const row = presentOwnerHostRow(host, { directoryLoaded: true });
    assert.equal(row.badgeTone, "idle");
    assert.doesNotMatch([row.badgeLabel, row.note].join(" "), /update/i);
  }
});

test("countHostsNeedingAttention counts only hosts that need the person and run an agent here", () => {
  const scopeKey = JSON.stringify(["login-a", WS, 1]);
  const binding = (deviceId: string, revokedAt: string | null = null) =>
    ({ principalId: `agent-${deviceId}`, deviceId, revokedAt }) as never;
  const host = (deviceId: string, over: Partial<OwnerHostEntry>) =>
    sampleHostEntry({ deviceId, bindings: [binding(deviceId)], ...over });
  const snapshot = (hosts: readonly OwnerHostEntry[], over: Partial<OwnerHostDirectorySnapshot> = {}) => ({
    ...EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT,
    scopeKey,
    workspaceId: WS,
    directoryLoaded: true,
    hosts,
    ...over,
  });

  const hosts: OwnerHostEntry[] = [
    host("h-pair", { presenceKind: "not_paired", presenceLabel: "Pair host" }),
    host("h-identity", { presenceKind: "identity_changed" }),
    host("h-key", { presenceKind: "key_revoked" }),
    host("h-limit", { presenceKind: "device_limit" }),
    host("h-sign-in", { presenceKind: "sign_in_required" }),
    // Quiet: only the host can change these, or nothing is wrong.
    host("h-older", { presenceKind: "older_installation" }),
    host("h-waiting", { presenceKind: "identity_pending" }),
    host("h-connecting", { presenceKind: "connecting" }),
    host("h-offline", { presenceKind: "offline", paired: true }),
    host("h-online", { presenceKind: "online", paired: true, online: true }),
    // No agent of this workspace runs there.
    sampleHostEntry({ deviceId: "h-empty", presenceKind: "not_paired", bindings: [] }),
    sampleHostEntry({ deviceId: "h-revoked", presenceKind: "not_paired", bindings: [binding("h-revoked", "2026-12-01T00:00:00Z")] }),
    // This computer is managed from its own card.
    host("h-local", { presenceKind: "not_paired", isLocalMac: true }),
  ];
  assert.equal(countHostsNeedingAttention(snapshot(hosts), scopeKey), 5);
  assert.equal(countHostsNeedingAttention(snapshot(hosts.slice(5)), scopeKey), 0);

  // Another scope, an unloaded directory and a missing scope all count nothing.
  assert.equal(countHostsNeedingAttention(snapshot(hosts), JSON.stringify(["login-a", WS, 2])), 0);
  assert.equal(countHostsNeedingAttention(snapshot(hosts, { directoryLoaded: false }), scopeKey), 0);
  assert.equal(countHostsNeedingAttention(snapshot(hosts), ""), 0);
  assert.equal(countHostsNeedingAttention(EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT, scopeKey), 0);
});

test("buildDebugSettingsView redacts secrets/paths/emails, hides foreign_owner details, and fences scope synchronously", () => {
  const scopeA = JSON.stringify(["login-a", WS, 1]);
  const scopeB = JSON.stringify(["login-b", WS, 2]);
  const fakeUserPathA = ["", "Users", "alice", "secret"].join("/");
  const fakeUserPathB = ["", "Users", "bob", "key.pem"].join("/");
  const dirA: OwnerHostDirectorySnapshot = {
    scopeKey: scopeA,
    workspaceId: WS,
    directoryLoaded: true,
    keyStatusKind: "ready",
    hosts: [
      sampleHostEntry({
        deviceId: DEVICE_B,
        label: `Studio user@example.com ${fakeUserPathA} Bearer eyJhbGciOiJIUzI1NiJ9.payload1234.sig5678`,
        presenceKind: "online",
        presenceLabel: "Online",
        paired: true,
        online: true,
        pairingMode: "account_auto",
        trustSource: "account",
      }),
    ],
    bindingsByPrincipalId: new Map(),
  };

  const poisonedDesktopSnapshot: DesktopDebugLogSnapshot = {
    runtime: "desktop",
    appVersion: "0.3.40",
    platform: "darwin",
    arch: "arm64",
    entries: [
      {
        timestamp: "2026-12-10T03:05:00.000Z",
        source: "main",
        level: "error",
        category: "host",
        action: "host:resumehosting",
        code: "local_host_unconfirmed",
        status: 503,
        summary: `UNTRUSTED RAW Bearer secret-token ${fakeUserPathB} alice@corp.com`,
      },
    ],
  };

  const rendererPoisoned: readonly DiagnosticLogEntry[] = [
    {
      timestamp: "2026-12-10T03:06:00.000Z",
      source: "renderer",
      level: "warn",
      category: "transport",
      action: "command:revoke_host_device",
      code: "fresh_auth_required",
      status: 401,
      summary: "RAW LEAK refresh_token=supersecret",
    },
  ];

  // 1. Same scope: sanitized telemetry, ZERO secrets/emails/paths/SAS/raw summary.
  const viewA = buildDebugSettingsView({
    scopeKey: scopeA,
    isDesktop: true,
    desktopLogSnapshot: poisonedDesktopSnapshot,
    localHostStatus: {
      scopeKey: scopeA,
      status: baseLocalStatus({
        state: "running",
        hostProfile: "embedded",
        ownedByThisAccount: true,
        deviceId: DEVICE_A,
        deviceGeneration: 2,
        pairingMode: "account_auto",
        pairingModeExplicit: false,
      }),
    },
    hostDirectory: dirA,
    remoteEnvironments: [],
    rendererEntries: rendererPoisoned,
  });

  const serialized = JSON.stringify(viewA);
  assert.equal(viewA.appVersion, "0.3.40");
  assert.equal(viewA.keyStatusLabel, "Ready");
  assert.equal(viewA.hosts.length, 1);
  assert.equal(viewA.entries.length, 2);
  assert.equal(viewA.entries[0]?.action, "command:revoke_host_device");
  assert.equal(viewA.entries[0]?.summary, "Recent sign-in required to finish connecting.");
  assert.equal(viewA.entries[1]?.action, "host:resumehosting");
  assert.equal(viewA.entries[1]?.summary, "Could not confirm this Mac's host with CommonSwarm while offline.");
  assert.ok(!serialized.includes("user@example.com"), "must redact email from host label");
  assert.ok(!serialized.includes(fakeUserPathA), "must redact local path from host label");
  assert.ok(!serialized.includes(fakeUserPathB), "must redact local path from untrusted entry summary");
  assert.ok(!serialized.includes("eyJhbGciOiJIUzI1NiJ9"), "must redact JWT from host label");
  assert.ok(!serialized.includes("secret-token"), "must ignore untrusted entry summary");
  assert.ok(!serialized.includes("supersecret"), "must ignore untrusted renderer summary");
  assert.ok(!serialized.includes("ABCD-EFGH-1234-5678"), "must never expose SAS fingerprint in debug telemetry");
  assert.ok(!serialized.includes("ed25519-pub-secret-check"), "must never expose host public key in debug telemetry");

  // 2. foreign_owner local host must NOT leak deviceId, generation, pairingMode, or readiness flags.
  const viewForeign = buildDebugSettingsView({
    scopeKey: scopeA,
    isDesktop: true,
    desktopLogSnapshot: poisonedDesktopSnapshot,
    localHostStatus: {
      scopeKey: scopeA,
      status: baseLocalStatus({
        state: "foreign_owner",
        hostProfile: "embedded",
        ownedByThisAccount: false,
        deviceId: DEVICE_A,
        deviceGeneration: 7,
        pairingMode: "account_auto",
        pairingModeExplicit: true,
      }),
    },
    hostDirectory: EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT,
    remoteEnvironments: [],
    rendererEntries: [],
  });
  assert.deepEqual(viewForeign.localHost, {
    state: "foreign_owner",
    hostProfile: "embedded",
    ownedByThisAccount: false,
    shortDeviceId: null,
    deviceGeneration: null,
    pairingMode: null,
    engineReady: null,
    brokerReady: null,
    relayReady: null,
  });

  // 3. Synchronous cross-account scope switch immediately clears prior host & local status telemetry.
  const viewB = buildDebugSettingsView({
    scopeKey: scopeB,
    isDesktop: true,
    desktopLogSnapshot: poisonedDesktopSnapshot,
    localHostStatus: {
      scopeKey: scopeA,
      status: baseLocalStatus({
        state: "running",
        hostProfile: "embedded",
        ownedByThisAccount: true,
        deviceId: DEVICE_A,
        deviceGeneration: 2,
        pairingMode: "account_auto",
        pairingModeExplicit: false,
      }),
    },
    hostDirectory: dirA,
    remoteEnvironments: [],
    rendererEntries: [],
  });
  assert.equal(viewB.directoryLoaded, false);
  assert.equal(viewB.hosts.length, 0);
  assert.equal(viewB.localHost, null);
  assert.equal(viewB.keyStatusLabel, "Not checked");
});

test("an owned bridge startup error offers retry without exposing stderr or asking for setup", () => {
  const failed = baseLocalStatus({
    state: "stopped", hostProfile: "embedded", ownedByThisAccount: true, deviceId: DEVICE_A,
    deviceGeneration: 1, pairingMode: null, pairingModeExplicit: null,
  }, {
    state: "error", errorCode: "embedded_bridge_start_failed", errorMessage: "private worker stderr",
  });
  const card = presentLocalHostingCard(failed, OWNER)!;
  assert.equal(card.badgeLabel, "Offline");
  assert.equal(card.canResume, true);
  assert.equal(card.canSetup, false);
  assert.match(card.message ?? "", /relay connection/);
  assert.equal(localHostDiagnostic(failed), card.message);
  assert.doesNotMatch(JSON.stringify(card), /private worker|cloud confirmation/);
  const view = buildDebugSettingsView({
    scopeKey: "a", isDesktop: true, desktopLogSnapshot: null,
    localHostStatus: { scopeKey: "a", status: failed },
    hostDirectory: EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT, remoteEnvironments: [], rendererEntries: [],
  });
  assert.equal(view.localHost?.state, "error");
  assert.doesNotMatch(JSON.stringify(view), /private worker/);
  const starting = presentLocalHostingCard({ ...failed, state: "starting" }, OWNER)!;
  assert.equal(starting.badgeLabel, "Starting");
  assert.equal(starting.canResume, false);
  for (const state of ["foreign_owner", "revoked", "ambiguous_state"] as const) {
    const other = { ...failed, hosting: { ...failed.hosting!, state, ownedByThisAccount: false } };
    assert.equal(presentLocalHostingCard(other, OWNER)?.canResume, false);
    assert.doesNotMatch(localHostDiagnostic(other) ?? "", /private worker|relay connection/);
  }
  const entry = new DiagnosticLogBuffer({ source: "main" }).record({
    category: "host", action: "embedded_host:error", code: failed.errorCode!,
  });
  assert.equal(entry.code, "embedded_bridge_start_failed");
  assert.match(entry.summary, /relay bridge/);
});

test("DiagnosticLogBuffer allowlists PR 4 local owner IPC actions and trusted error summaries", () => {
  const buf = new DiagnosticLogBuffer({ source: "main" });
  const e1 = buf.record({
    category: "host",
    action: "host:setpairingmode",
    code: "confirmation_declined",
    status: 403,
  });
  const e2 = buf.record({
    category: "host",
    action: "host:stophosting",
    code: "local_host_busy",
    status: 409,
  });
  const e3 = buf.record({
    category: "host",
    action: "host:resumehosting",
    code: "local_host_unconfirmed",
    status: 503,
  });
  assert.equal(e1.action, "host:setpairingmode");
  assert.equal(e1.summary, "Action was cancelled.");
  assert.equal(e2.action, "host:stophosting");
  assert.equal(e2.summary, "This Mac's host is busy. Try again.");
  assert.equal(e3.action, "host:resumehosting");
  assert.equal(e3.summary, "Could not confirm this Mac's host with CommonSwarm while offline.");
});

test("buildOwnerHostDirectory populates pairingMode, trustSource, directoryLoaded, and keyStatusKind", () => {
  const built = buildOwnerHostDirectory({
    scopeKey: JSON.stringify(["login-a", WS, 1]),
    ownerUserId: OWNER,
    workspaceId: WS,
    devices: [
      {
        deviceId: DEVICE_B,
        deviceGeneration: 1,
        ownerUserId: OWNER,
        label: "Studio",
        identityPubEd25519: "pub",
        secretBoxPubX25519: "box",
        secretBoxPubSig: "sig",
        controlKeyEpoch: 1,
        lastSeenAt: "2026-12-10T03:00:00.000Z",
        revokedAt: null,
        accountIdentity: {
          deviceId: DEVICE_B,
          deviceGeneration: 1,
          ownerUserId: OWNER,
          identityPubEd25519: "pub",
          identityPubMlDsa65: "ml",
          identityKeyId: "kid",
          hybridFingerprintSha384: "fp",
          pairingMode: "account_auto",
          attestation: {},
          publishedAt: "2026-12-10T02:00:00.000Z",
        },
      },
    ],
    bindings: [],
    pairedConfigsByDeviceId: new Map(),
    pairingStatesByDeviceId: new Map([[DEVICE_B, "pending"]]),
    keyStatusKind: "ready",
    nowMs: Date.parse("2026-12-10T03:00:10.000Z"),
  });
  assert.equal(built.snapshot.directoryLoaded, true);
  assert.equal(built.snapshot.keyStatusKind, "ready");
  assert.equal(built.snapshot.hosts[0]?.pairingMode, "account_auto");
  assert.equal(built.snapshot.hosts[0]?.presenceKind, "connecting");
  assert.equal(built.snapshot.hosts[0]?.trustSource, null);
});

test("remote stock navigation blocks connecting and identity_changed hosts even with a retained remote entry", () => {
  const scopeA = JSON.stringify(["login-a", WS, 1]);
  const scopeB = JSON.stringify(["login-b", WS, 2]);
  const seatId = "33333333-3333-4333-8333-333333333333";
  const threadId = "thr-remote-1";
  const binding = {
    bindingId: "44444444-4444-4444-8444-444444444444",
    bindingEpoch: 2,
    principalId: seatId,
    primaryWorkspaceId: WS,
    ownerUserId: OWNER,
    deviceId: DEVICE_B,
    deviceGeneration: 2,
    engineEnvId: "env-remote",
    engineProjectId: "proj-remote",
    engineThreadId: threadId,
    wakeThreadMode: "inbox" as const,
    inboundPolicy: "owner_only" as const,
    revokedAt: null,
  };

  const makeDir = (hostOver: Partial<OwnerHostEntry>, scopeKey: string = scopeA): OwnerHostDirectorySnapshot => {
    const host = sampleHostEntry({
      deviceId: DEVICE_B,
      bindings: [binding],
      ...hostOver,
    });
    return {
      scopeKey,
      workspaceId: WS,
      directoryLoaded: true,
      keyStatusKind: "ready",
      hosts: [host],
      bindingsByPrincipalId: new Map([[seatId.toLowerCase(), { host, binding }]]),
    };
  };

  const authoritativeEnvId = remoteStockEnvironmentId(
    binding.bindingId,
    binding.bindingEpoch,
    binding.deviceGeneration,
  );
  const retainedConnecting: RemoteStockCandidate = {
    id: authoritativeEnvId,
    hostId: DEVICE_B,
    seatId,
    threadId,
    presence: "connecting",
  };
  const retainedConnected: RemoteStockCandidate = {
    ...retainedConnecting,
    presence: "connected",
  };

  // 1a. Paired host whose remote transport is still "connecting" must never navigate into stock.
  const pairedDir = makeDir({ paired: true, online: true, presenceKind: "online", presenceLabel: "Online" });
  assert.equal(
    canNavigateToRemoteStockEntry({ scopeKey: scopeA, hostDirectory: pairedDir, entry: retainedConnecting }),
    false,
  );
  assert.deepEqual(
    resolveRemoteRowNavigation({ scopeKey: scopeA, hostDirectory: pairedDir, entry: retainedConnecting }),
    { kind: "none" },
  );
  assert.deepEqual(
    resolveDirectAgentRemoteNavigation({
      scopeKey: scopeA,
      hostDirectory: pairedDir,
      remote: [retainedConnecting],
      principalId: seatId,
    }),
    { kind: "none" },
  );

  // 1b. Unpaired "connecting" (account_auto pending) host with a retained connected remote must not navigate into stock.
  const connectingDir = makeDir({
    paired: false,
    online: true,
    presenceKind: "connecting",
    presenceLabel: "Connecting",
  });
  assert.equal(
    canNavigateToRemoteStockEntry({ scopeKey: scopeA, hostDirectory: connectingDir, entry: retainedConnected }),
    false,
  );
  assert.deepEqual(
    resolveRemoteRowNavigation({ scopeKey: scopeA, hostDirectory: connectingDir, entry: retainedConnected }),
    { kind: "none" },
  );
  assert.deepEqual(
    resolveDirectAgentRemoteNavigation({
      scopeKey: scopeA,
      hostDirectory: connectingDir,
      remote: [retainedConnected],
      principalId: seatId,
    }),
    { kind: "none" },
  );

  // 2. "identity_changed" host with a retained connected remote entry must NEVER navigate into stock.
  const changedDir = makeDir({
    paired: false,
    online: true,
    presenceKind: "identity_changed",
    presenceLabel: "Identity changed",
  });
  assert.equal(
    canNavigateToRemoteStockEntry({ scopeKey: scopeA, hostDirectory: changedDir, entry: retainedConnected }),
    false,
  );
  assert.deepEqual(
    resolveRemoteRowNavigation({ scopeKey: scopeA, hostDirectory: changedDir, entry: retainedConnected }),
    { kind: "hosts_settings" },
  );
  assert.deepEqual(
    resolveDirectAgentRemoteNavigation({
      scopeKey: scopeA,
      hostDirectory: changedDir,
      remote: [retainedConnected],
      principalId: seatId,
    }),
    { kind: "hosts_settings" },
  );

  // 3. Scope-mismatched directory with a retained connected remote must fail closed.
  assert.equal(
    canNavigateToRemoteStockEntry({ scopeKey: scopeB, hostDirectory: pairedDir, entry: retainedConnected }),
    false,
  );
  assert.deepEqual(
    resolveDirectAgentRemoteNavigation({
      scopeKey: scopeB,
      hostDirectory: pairedDir,
      remote: [retainedConnected],
      principalId: seatId,
    }),
    { kind: "none" },
  );

  // 4. Retained old environment IDs (prior bindingId, prior bindingEpoch, or prior deviceGeneration)
  //    MUST be refused by direct-route admission AND both click paths even when connected and paired.
  const staleEnvCandidates: readonly RemoteStockCandidate[] = [
    {
      ...retainedConnected,
      id: remoteStockEnvironmentId(binding.bindingId, binding.bindingEpoch - 1, binding.deviceGeneration),
    },
    {
      ...retainedConnected,
      id: remoteStockEnvironmentId("55555555-5555-4555-8555-555555555555", binding.bindingEpoch, binding.deviceGeneration),
    },
    {
      ...retainedConnected,
      id: remoteStockEnvironmentId(binding.bindingId, binding.bindingEpoch, binding.deviceGeneration - 1),
    },
  ];
  for (const staleEntry of staleEnvCandidates) {
    assert.equal(
      canNavigateToRemoteStockEntry({ scopeKey: scopeA, hostDirectory: pairedDir, entry: staleEntry }),
      false,
      `direct-route admission must refuse stale environmentId ${staleEntry.id}`,
    );
    assert.deepEqual(
      resolveRemoteRowNavigation({ scopeKey: scopeA, hostDirectory: pairedDir, entry: staleEntry }),
      { kind: "none" },
      `remote row click must refuse stale environmentId ${staleEntry.id}`,
    );
    assert.deepEqual(
      resolveDirectAgentRemoteNavigation({
        scopeKey: scopeA,
        hostDirectory: pairedDir,
        remote: [staleEntry],
        principalId: seatId,
      }),
      { kind: "none" },
      `direct-agent click must refuse stale environmentId ${staleEntry.id}`,
    );
  }

  // 5. Current scope-matched paired directory binding + authoritative environmentId + connected transport admits stock navigation.
  assert.equal(
    canNavigateToRemoteStockEntry({ scopeKey: scopeA, hostDirectory: pairedDir, entry: retainedConnected }),
    true,
  );
  assert.deepEqual(
    resolveRemoteRowNavigation({ scopeKey: scopeA, hostDirectory: pairedDir, entry: retainedConnected }),
    { kind: "stock", environmentId: retainedConnected.id, threadId },
  );
  assert.deepEqual(
    resolveDirectAgentRemoteNavigation({
      scopeKey: scopeA,
      hostDirectory: pairedDir,
      remote: [retainedConnected],
      principalId: seatId,
    }),
    { kind: "stock", environmentId: retainedConnected.id, threadId },
  );
});

test("legacy snapshots without hosting require affirmative owner match and redact foreign accounts", () => {
  const scopeA = JSON.stringify(["login-a", WS, 1]);
  const OTHER_OWNER = "ffff2222-2222-4222-8222-222222222222";

  const makeLegacyStatus = (
    over: Partial<DesktopLocalHostStatusSnapshot> = {},
  ): DesktopLocalHostStatusSnapshot => ({
    mode: "embedded",
    state: "running",
    engineBundled: true,
    bundledEngineSha256: "abc123",
    appVersion: "0.3.40",
    deviceId: DEVICE_A,
    deviceGeneration: 7,
    ownerUserId: OTHER_OWNER,
    engineReady: true,
    brokerReady: true,
    relayReady: true,
    upgradeApplied: false,
    errorCode: null,
    errorMessage: null,
    identityPubEd25519: "ed25519-pub-secret-check",
    identitySasFingerprint: "ABCD-EFGH-1234-5678",
    ...over,
  });

  // 1. Foreign legacy snapshot (running embedded host owned by another user) must expose ONLY state + profile, zero actions, zero telemetry.
  const foreignRunning = makeLegacyStatus({ state: "running", ownerUserId: OTHER_OWNER });
  const foreignCard = presentLocalHostingCard(foreignRunning, OWNER);
  assert.ok(foreignCard);
  assert.equal(foreignCard.state, "foreign_owner");
  assert.equal(foreignCard.hostProfile, "embedded");
  assert.equal(foreignCard.ownedByThisAccount, false);
  assert.equal(foreignCard.shortDeviceId, null);
  assert.equal(foreignCard.deviceGeneration, null);
  assert.equal(foreignCard.pairingMode, null);
  assert.equal(foreignCard.canStop, false);
  assert.equal(foreignCard.canResume, false);
  assert.equal(foreignCard.canSetup, false);
  assert.equal(foreignCard.canTogglePairingMode, false);
  assert.equal(foreignCard.canShowLocalManualPair, false);
  assert.equal(foreignCard.canRefresh, false);

  const foreignDebug = buildDebugSettingsView({
    scopeKey: scopeA,
    currentUserId: OWNER,
    isDesktop: true,
    desktopLogSnapshot: null,
    localHostStatus: { scopeKey: scopeA, status: foreignRunning },
    hostDirectory: EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT,
    remoteEnvironments: [],
    rendererEntries: [],
  });
  assert.ok(foreignDebug.localHost);
  assert.equal(foreignDebug.localHost.state, "foreign_owner");
  assert.equal(foreignDebug.localHost.hostProfile, "embedded");
  assert.equal(foreignDebug.localHost.ownedByThisAccount, false);
  assert.equal(foreignDebug.localHost.shortDeviceId, null);
  assert.equal(foreignDebug.localHost.deviceGeneration, null);
  assert.equal(foreignDebug.localHost.pairingMode, null);
  assert.equal(foreignDebug.localHost.engineReady, null);
  assert.equal(foreignDebug.localHost.brokerReady, null);
  assert.equal(foreignDebug.localHost.relayReady, null);

  // 2. Unverified legacy snapshot (missing currentUserId) also fails closed even when ownerUserId is populated.
  const unverifiedCard = presentLocalHostingCard(foreignRunning);
  assert.ok(unverifiedCard);
  assert.equal(unverifiedCard.ownedByThisAccount, false);
  assert.equal(unverifiedCard.shortDeviceId, null);
  assert.equal(unverifiedCard.deviceGeneration, null);
  assert.equal(unverifiedCard.canShowLocalManualPair, false);
  assert.equal(unverifiedCard.canStop, false);
  assert.equal(unverifiedCard.canRefresh, false);

  const unverifiedDebug = buildDebugSettingsView({
    scopeKey: scopeA,
    isDesktop: true,
    desktopLogSnapshot: null,
    localHostStatus: { scopeKey: scopeA, status: foreignRunning },
    hostDirectory: EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT,
    remoteEnvironments: [],
    rendererEntries: [],
  });
  assert.ok(unverifiedDebug.localHost);
  assert.equal(unverifiedDebug.localHost.ownedByThisAccount, false);
  assert.equal(unverifiedDebug.localHost.shortDeviceId, null);
  assert.equal(unverifiedDebug.localHost.deviceGeneration, null);
  assert.equal(unverifiedDebug.localHost.engineReady, null);
  assert.equal(unverifiedDebug.localHost.brokerReady, null);
  assert.equal(unverifiedDebug.localHost.relayReady, null);

  // 3. Affirmatively owned legacy snapshot (matching currentUserId === ownerUserId) restores owner view.
  const ownLegacy = makeLegacyStatus({ state: "running", ownerUserId: OWNER.toUpperCase() });
  const ownCard = presentLocalHostingCard(ownLegacy, OWNER);
  assert.ok(ownCard);
  assert.equal(ownCard.ownedByThisAccount, true);
  assert.equal(ownCard.shortDeviceId, "11111111");
  assert.equal(ownCard.deviceGeneration, 7);
  assert.equal(ownCard.canShowLocalManualPair, true);

  const ownDebug = buildDebugSettingsView({
    scopeKey: scopeA,
    currentUserId: OWNER,
    isDesktop: true,
    desktopLogSnapshot: null,
    localHostStatus: { scopeKey: scopeA, status: ownLegacy },
    hostDirectory: EMPTY_OWNER_HOST_DIRECTORY_SNAPSHOT,
    remoteEnvironments: [],
    rendererEntries: [],
  });
  assert.ok(ownDebug.localHost);
  assert.equal(ownDebug.localHost.ownedByThisAccount, true);
  assert.equal(ownDebug.localHost.shortDeviceId, "11111111");
  assert.equal(ownDebug.localHost.deviceGeneration, 7);
  assert.equal(ownDebug.localHost.engineReady, true);
});

test("local hosting card and debug view disable Automatic connection and show effective manual_sas while server account_auto is off", () => {
  const scopeA = JSON.stringify(["login-a", WS, 1]);
  const runningAutoStatus = baseLocalStatus({
    state: "running",
    hostProfile: "embedded",
    ownedByThisAccount: true,
    deviceId: DEVICE_A,
    deviceGeneration: 3,
    pairingMode: "account_auto",
    pairingModeExplicit: true,
  });

  // 1. While server-side account_auto is off (default / directory has pairingMode: null),
  // the switch is disabled, effective pairingMode is manual_sas, and stored preference is preserved.
  const cardOff = presentLocalHostingCard(runningAutoStatus, OWNER, { serverAccountAutoActive: false });
  assert.ok(cardOff);
  assert.equal(cardOff.showPairingModeRow, true);
  assert.equal(cardOff.canTogglePairingMode, false);
  assert.equal(cardOff.serverAccountAutoActive, false);
  assert.equal(cardOff.pairingMode, "manual_sas");
  assert.equal(cardOff.configuredPairingMode, "account_auto");
  assert.equal(cardOff.canShowLocalManualPair, true);

  // Default (omitted options) also fails closed to disabled + manual_sas.
  const cardDefault = presentLocalHostingCard(runningAutoStatus, OWNER);
  assert.ok(cardDefault);
  assert.equal(cardDefault.canTogglePairingMode, false);
  assert.equal(cardDefault.pairingMode, "manual_sas");
  assert.equal(cardDefault.configuredPairingMode, "account_auto");

  // Debug telemetry reports effective manual_sas when server directory has no accountIdentity pairingMode.
  const dirServerOff: OwnerHostDirectorySnapshot = {
    scopeKey: scopeA,
    workspaceId: WS,
    directoryLoaded: true,
    keyStatusKind: "ready",
    hosts: [
      sampleHostEntry({
        deviceId: DEVICE_A,
        deviceGeneration: 3,
        isLocalMac: true,
        paired: true,
        online: true,
        pairingMode: null,
        presenceKind: "online",
        presenceLabel: "Online",
      }),
    ],
    bindingsByPrincipalId: new Map(),
  };
  const debugOff = buildDebugSettingsView({
    scopeKey: scopeA,
    currentUserId: OWNER,
    isDesktop: true,
    desktopLogSnapshot: null,
    localHostStatus: { scopeKey: scopeA, status: runningAutoStatus },
    hostDirectory: dirServerOff,
    remoteEnvironments: [],
    rendererEntries: [],
  });
  assert.equal(debugOff.localHost?.pairingMode, "manual_sas");

  // 2. Once server-side account_auto is active (directory reports non-null pairingMode for this device/generation),
  // both Hosts & devices and Debug reflect account_auto and unlock the switch.
  const cardOn = presentLocalHostingCard(runningAutoStatus, OWNER, { serverAccountAutoActive: true });
  assert.ok(cardOn);
  assert.equal(cardOn.canTogglePairingMode, true);
  assert.equal(cardOn.serverAccountAutoActive, true);
  assert.equal(cardOn.pairingMode, "account_auto");
  assert.equal(cardOn.configuredPairingMode, "account_auto");

  const dirServerOn: OwnerHostDirectorySnapshot = {
    ...dirServerOff,
    hosts: [
      sampleHostEntry({
        deviceId: DEVICE_A,
        deviceGeneration: 3,
        isLocalMac: true,
        paired: true,
        online: true,
        pairingMode: "account_auto",
        presenceKind: "online",
        presenceLabel: "Online",
      }),
    ],
  };
  const debugOn = buildDebugSettingsView({
    scopeKey: scopeA,
    currentUserId: OWNER,
    isDesktop: true,
    desktopLogSnapshot: null,
    localHostStatus: { scopeKey: scopeA, status: runningAutoStatus },
    hostDirectory: dirServerOn,
    remoteEnvironments: [],
    rendererEntries: [],
  });
  assert.equal(debugOn.localHost?.pairingMode, "account_auto");
});

test("selectOwnedInstallationKeyId redacts foreign and unverified legacy installationKey snapshots", () => {
  const OTHER_OWNER = "ffff2222-2222-4222-8222-222222222222";
  const FOREIGN_KEY_ID = "inst-foreign-legacy-key-9999";
  const OWNED_KEY_ID = "inst-owned-legacy-key-1234";

  const makeLegacyWithInstallKey = (
    ownerUserId: string | null,
    keyId: string,
  ): DesktopLocalHostStatusSnapshot => ({
    mode: "embedded",
    state: "running",
    engineBundled: true,
    bundledEngineSha256: "abc123",
    appVersion: "0.3.40",
    deviceId: DEVICE_A,
    deviceGeneration: 7,
    ownerUserId,
    engineReady: true,
    brokerReady: true,
    relayReady: true,
    upgradeApplied: false,
    errorCode: null,
    errorMessage: null,
    installationKey: {
      keyId,
      fingerprintSha256: "deadbeef".repeat(8),
    },
  });

  // 1. Foreign legacy snapshot with installationKey fails closed.
  const foreignLegacy = makeLegacyWithInstallKey(OTHER_OWNER, FOREIGN_KEY_ID);
  assert.equal(selectOwnedInstallationKeyId(foreignLegacy, OWNER), null);

  // 2. Unverified legacy snapshot (null currentUserId or null ownerUserId) fails closed.
  assert.equal(selectOwnedInstallationKeyId(foreignLegacy, null), null);
  assert.equal(selectOwnedInstallationKeyId(makeLegacyWithInstallKey(null, FOREIGN_KEY_ID), OWNER), null);

  // 3. Modern hosting snapshot marked foreign_owner also fails closed.
  const modernForeign = baseLocalStatus(
    {
      state: "foreign_owner",
      hostProfile: "embedded",
      ownedByThisAccount: false,
      deviceId: null,
      deviceGeneration: null,
      pairingMode: null,
      pairingModeExplicit: false,
      stopReason: null,
    },
    {
      installationKey: { keyId: FOREIGN_KEY_ID, fingerprintSha256: "deadbeef".repeat(8) },
    },
  );
  assert.equal(selectOwnedInstallationKeyId(modernForeign, OWNER), null);

  // 4. Affirmatively owned legacy snapshot returns exact keyId.
  const ownLegacy = makeLegacyWithInstallKey(OWNER.toUpperCase(), OWNED_KEY_ID);
  assert.equal(selectOwnedInstallationKeyId(ownLegacy, OWNER), OWNED_KEY_ID);
});

test("findConnectingRemoteStockCandidate only matches paired online connecting seats and excludes channelWakeOnly", () => {
  const scopeA = formatOwnerDirectoryScopeKey("login-a", WS, 1);
  const scopeB = formatOwnerDirectoryScopeKey("login-b", WS, 2);
  const seatId = "bbbb1111-1111-4111-8111-111111111111";
  const wakeSeatId = "cccc1111-1111-4111-8111-111111111111";
  const threadId = "thread-connecting-1";
  const binding = {
    bindingId: "aaaa1111-1111-4111-8111-111111111111",
    bindingEpoch: 2,
    principalId: seatId,
    primaryWorkspaceId: WS,
    ownerUserId: OWNER,
    deviceId: DEVICE_A,
    deviceGeneration: 3,
    inboundPolicy: "owner_only" as const,
    engineThreadId: threadId,
  };
  const wakeBinding = {
    bindingId: "aaaa2222-2222-4222-8222-222222222222",
    bindingEpoch: 1,
    principalId: wakeSeatId,
    primaryWorkspaceId: WS,
    ownerUserId: OWNER,
    deviceId: DEVICE_A,
    deviceGeneration: 3,
    inboundPolicy: "owner_only" as const,
    engineThreadId: "thread-wake-1",
    channelWakeOnly: true,
  };
  const device = {
    deviceId: DEVICE_A,
    deviceGeneration: 3,
    ownerUserId: OWNER,
    label: "Mac mini",
    identityPubEd25519: "ed",
    secretBoxPubX25519: "x",
    secretBoxPubSig: "sig",
    controlKeyEpoch: 1,
    lastSeenAt: new Date().toISOString(),
  };
  const relayConfig = {
    workspaceId: WS,
    deviceKeyId: DEVICE_A,
    expectedHostFingerprintSha384: "a".repeat(96),
    pinnedHostPublicKey: {
      suite: "ed25519+ml-dsa-65" as const,
      classicalPublicKey: new Uint8Array(),
      mlDsa65PublicKey: new Uint8Array(),
    },
    ownerSigner: {
      suite: "ecdsa-p256+ml-dsa-65" as const,
      clientKeyId: "k1",
      signClassical: () => new Uint8Array(),
      mlDsa65SecretKey: new Uint8Array(),
    },
  };
  const built = buildOwnerHostDirectory({
    scopeKey: scopeA,
    ownerUserId: OWNER,
    workspaceId: WS,
    devices: [device],
    bindings: [binding, wakeBinding],
    pairedConfigsByDeviceId: new Map([[DEVICE_A, relayConfig]]),
  });
  assert.equal(built.pairedTargets.length, 1, "channelWakeOnly binding must be excluded from pairedTargets");
  assert.equal(built.pairedTargets[0]?.binding.principalId, seatId);

  const envId = remoteStockEnvironmentId(binding.bindingId, binding.bindingEpoch, binding.deviceGeneration);
  const connectingCandidate = {
    id: envId,
    hostId: DEVICE_A,
    seatId,
    threadId,
    presence: "connecting" as const,
  };
  assert.equal(
    findConnectingRemoteStockCandidate({ scopeKey: scopeA, hostDirectory: built.snapshot, remote: [connectingCandidate], principalId: seatId }),
    connectingCandidate,
  );
  assert.equal(
    findConnectingRemoteStockCandidate({ scopeKey: scopeB, hostDirectory: built.snapshot, remote: [connectingCandidate], principalId: seatId }),
    null,
    "stale scope must fail closed",
  );
  assert.equal(
    findConnectingRemoteStockCandidate({
      scopeKey: scopeA,
      hostDirectory: built.snapshot,
      remote: [{ ...connectingCandidate, presence: "offline" }],
      principalId: seatId,
    }),
    null,
    "offline remote entry must not match connecting helper",
  );
  assert.equal(
    findConnectingRemoteStockCandidate({ scopeKey: scopeA, hostDirectory: built.snapshot, remote: [connectingCandidate], principalId: wakeSeatId }),
    null,
    "channelWakeOnly seat must not match connecting helper",
  );
});

test("canKeepActiveRemoteStockRoute preserves mounted paired remote thread across transient reconnect and fails closed on trust or scope loss", () => {
  const scopeA = formatOwnerDirectoryScopeKey("login-1", WS, 1);
  const scopeB = formatOwnerDirectoryScopeKey("login-1", WS, 2);
  const seatId = "cccc1111-1111-4111-8111-111111111111";
  const threadId = "dddd1111-1111-4111-8111-111111111111";
  const bindingId = "bbbb1111-1111-4111-8111-111111111111";
  const envId = remoteStockEnvironmentId(bindingId, 1, 1);
  const relayConfig = {
    workspaceId: WS,
    deviceKeyId: DEVICE_A,
    pinnedHostPublicKey: {
      suite: "ed25519+ml-dsa-65" as const,
      classicalPublicKey: new Uint8Array(),
      mlDsa65PublicKey: new Uint8Array(),
    },
    expectedHostFingerprintSha384: "a".repeat(96),
    ownerSigner: {
      suite: "ecdsa-p256+ml-dsa-65" as const,
      clientKeyId: "k1",
      signClassical: () => new Uint8Array(),
      mlDsa65SecretKey: new Uint8Array(),
    },
  };
  const device = {
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    ownerUserId: OWNER,
    label: "Mac mini",
    controlKeyEpoch: 1,
    lastSeenAt: new Date().toISOString(),
    identityPubEd25519: "pub",
    secretBoxPubX25519: "box",
    secretBoxPubSig: "sig",
  };
  const binding = {
    bindingId,
    bindingEpoch: 1,
    deviceId: DEVICE_A,
    deviceGeneration: 1,
    ownerUserId: OWNER,
    primaryWorkspaceId: WS,
    principalId: seatId,
    engineThreadId: threadId,
    inboundPolicy: "owner_only" as const,
  };
  const pairedBuilt = buildOwnerHostDirectory({
    scopeKey: scopeA,
    ownerUserId: OWNER,
    workspaceId: WS,
    devices: [device],
    bindings: [binding],
    pairedConfigsByDeviceId: new Map([[DEVICE_A, relayConfig]]),
  });

  const offlineCandidate: RemoteStockCandidate = {
    id: envId,
    hostId: DEVICE_A,
    seatId,
    threadId,
    presence: "offline",
  };
  const connectingCandidate: RemoteStockCandidate = {
    ...offlineCandidate,
    presence: "connecting",
  };

  // Initial navigation still fails closed when presence is offline/connecting.
  assert.equal(canNavigateToRemoteStockEntry({ scopeKey: scopeA, hostDirectory: pairedBuilt.snapshot, entry: offlineCandidate }), false);
  assert.equal(canNavigateToRemoteStockEntry({ scopeKey: scopeA, hostDirectory: pairedBuilt.snapshot, entry: connectingCandidate }), false);
  // Active mounted route stays admitted across transient offline/connecting presence so the thread is not yanked.
  assert.equal(canKeepActiveRemoteStockRoute({ scopeKey: scopeA, hostDirectory: pairedBuilt.snapshot, entry: offlineCandidate }), true);
  assert.equal(canKeepActiveRemoteStockRoute({ scopeKey: scopeA, hostDirectory: pairedBuilt.snapshot, entry: connectingCandidate }), true);
  // Fails closed immediately on scope change.
  assert.equal(canKeepActiveRemoteStockRoute({ scopeKey: scopeB, hostDirectory: pairedBuilt.snapshot, entry: offlineCandidate }), false);

  // Fails closed immediately on identity_changed / unpaired host.
  const identityChangedBuilt = buildOwnerHostDirectory({
    scopeKey: scopeA,
    ownerUserId: OWNER,
    workspaceId: WS,
    devices: [device],
    bindings: [binding],
    pairedConfigsByDeviceId: new Map(),
    pairingStatesByDeviceId: new Map([[DEVICE_A, "identity_changed"]]),
  });
  assert.equal(canKeepActiveRemoteStockRoute({ scopeKey: scopeA, hostDirectory: identityChangedBuilt.snapshot, entry: offlineCandidate }), false);

  // Fails closed immediately on revoked binding or channelWakeOnly binding.
  const revokedBuilt = buildOwnerHostDirectory({
    scopeKey: scopeA,
    ownerUserId: OWNER,
    workspaceId: WS,
    devices: [device],
    bindings: [{ ...binding, revokedAt: new Date().toISOString() }],
    pairedConfigsByDeviceId: new Map([[DEVICE_A, relayConfig]]),
  });
  assert.equal(canKeepActiveRemoteStockRoute({ scopeKey: scopeA, hostDirectory: revokedBuilt.snapshot, entry: offlineCandidate }), false);

  const wakeOnlyBuilt = buildOwnerHostDirectory({
    scopeKey: scopeA,
    ownerUserId: OWNER,
    workspaceId: WS,
    devices: [device],
    bindings: [{ ...binding, channelWakeOnly: true }],
    pairedConfigsByDeviceId: new Map([[DEVICE_A, relayConfig]]),
  });
  assert.equal(canKeepActiveRemoteStockRoute({ scopeKey: scopeA, hostDirectory: wakeOnlyBuilt.snapshot, entry: offlineCandidate }), false);
  assert.equal(
    canNavigateToRemoteStockEntry({ scopeKey: scopeA, hostDirectory: wakeOnlyBuilt.snapshot, entry: { ...offlineCandidate, presence: "connected" } }),
    false,
  );
});
