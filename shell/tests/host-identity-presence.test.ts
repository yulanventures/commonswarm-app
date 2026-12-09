/**
 * Remote pairing self-service, host identity and naming, host presence, Remove, and the Move
 * dialog disclosure. Behavior is asserted on the real functions; UI wiring that has no DOM
 * harness here is pinned by source contract.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import type { AgentWorkFacts } from "../../src/protocol/home-contract.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/index.ts";
import {
  MemoryControlKeyStore,
  SessionClientError,
  registerClientControlKey,
  revokeOwnerHostDevice,
  type HostDeviceDescriptor,
} from "../packages/session-client/src/index.ts";
import { agentStatusIndicator, workspaceOverviewFrom } from "../packages/runtime/src/index.ts";
import {
  HOST_CONNECTING_MAX_MS,
  hostPairedFact,
  isHostPresenceLive,
  resolveHostDevicePresence,
} from "../apps/web/src/agent-dm/model.ts";
import { OwnerSessionRegistry } from "../apps/web/src/agent-dm/owner-session-registry.ts";
import {
  formatHostRowMeta,
  orderHostRows,
  resolveHostDisplayLabels,
} from "../apps/web/src/agent-dm/host-row-format.ts";
import {
  hostBindingStatusOf,
  resolveAgentHostLocation,
  selectHandoffTargetHosts,
} from "../apps/web/src/agent-dm/thread-handoff-model.ts";
import {
  boundThreadFailureLabel,
  classifyBoundThreadFailure,
} from "../apps/web/src/agent-dm/native/bound-thread-failure.ts";
import {
  classifyLegacyHostLabelSource,
  renameEmbeddedLocalHost,
  resolveDistinctHostLabel,
  syncGenericEmbeddedHostLabelIfNeeded,
} from "../apps/desktop/src/local-host-onboarding.ts";
import { defaultCliHostLabel } from "../../src/host/cli/host-label.ts";
import { generateHostDeviceIdentity } from "../../src/host/broker/crypto.ts";
import {
  ensureHostStateDir,
  readHostEnrollmentFile,
  writeHostEnrollmentFile,
  writeHostIdentityFile,
} from "../../src/host/cli/state.ts";

const SHELL = resolve(import.meta.dirname, "..");
const API_URL = "https://api.commonswarm.example";
const ANON_KEY = "anon-key";
const OWNER = "10000000-0000-4000-8000-000000000001";
const WS = "20000000-0000-4000-8000-000000000001";
const NOW = Date.parse("2026-12-08T12:00:00.000Z");
const DAY = 24 * 60 * 60 * 1000;

function pinnedFor(userId: string) {
  let valid = true;
  const pinned: PinnedAccountContext = {
    loginId: `login-${userId}`,
    userId,
    workspaceId: WS,
    viewGeneration: 1,
    isCurrent: () => valid,
  };
  return { pinned, invalidate: () => (valid = false) };
}

function device(over: Partial<HostDeviceDescriptor> & { readonly deviceId: string }): HostDeviceDescriptor {
  return {
    deviceGeneration: 1,
    ownerUserId: OWNER,
    label: "Studio",
    identityPubEd25519: "ed25519-pub",
    secretBoxPubX25519: "x25519-pub",
    secretBoxPubSig: "sig",
    controlKeyEpoch: 1,
    lastSeenAt: new Date(NOW - 2 * DAY).toISOString(),
    ...over,
  } as HostDeviceDescriptor;
}

const noFetch: typeof fetch = async () => {
  throw new Error("the renderer must not post account commands over HTTP");
};

/* ---------------- Desktop registration through main ---------------- */

test("Desktop registers its remote key through the account port with no renderer token, and validates the answer", async () => {
  const { pinned } = pinnedFor(OWNER);
  const sent: Record<string, unknown>[] = [];
  const result = await registerClientControlKey({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS,
    controlKeyStore: new MemoryControlKeyStore(),
    clientKind: "desktop",
    label: "Desktop",
    fetchFn: noFetch,
    nowMs: () => NOW,
    accountCommand: async (command) => {
      sent.push(command);
      return {
        key: {
          key_id: command.key_id,
          user_id: OWNER,
          label: command.label,
          client_kind: command.client_kind,
          public_key_p256: command.public_key_p256,
          fingerprint_sha256: command.fingerprint_sha256,
          created_at: new Date(NOW).toISOString(),
          revoked_at: null,
        },
      };
    },
  });
  assert.equal(result.status, "created");
  assert.equal(sent.length, 1);
  assert.equal(sent[0]!.kind, "register_owner_control_key");

  // A forged answer for another owner is refused even though it came through main.
  await assert.rejects(
    registerClientControlKey({
      apiUrl: API_URL,
      anonKey: ANON_KEY,
      pinned,
      expectedWorkspaceId: WS,
      controlKeyStore: new MemoryControlKeyStore(),
      clientKind: "desktop",
      label: "Desktop",
      fetchFn: noFetch,
      nowMs: () => NOW,
      accountCommand: async (command) => ({
        key: { ...command, user_id: "10000000-0000-4000-8000-000000000099", created_at: null, revoked_at: null },
      }),
    }),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_crypto_key",
  );
});

test("An account switch during Desktop registration is denied", async () => {
  const { pinned, invalidate } = pinnedFor(OWNER);
  await assert.rejects(
    registerClientControlKey({
      apiUrl: API_URL,
      anonKey: ANON_KEY,
      pinned,
      expectedWorkspaceId: WS,
      controlKeyStore: new MemoryControlKeyStore(),
      clientKind: "desktop",
      label: "Desktop",
      fetchFn: noFetch,
      nowMs: () => NOW,
      accountCommand: async (command) => {
        invalidate();
        return { key: { ...command, user_id: OWNER, created_at: null, revoked_at: null } };
      },
    }),
    (err: unknown) => err instanceof SessionClientError && err.code === "stale_context",
  );
});

/* ---------------- Naming: label_source, CLI default, rename, duplicates ---------------- */

function seedEnrollment(label: string, labelSource?: "auto" | "user") {
  const stateDir = mkdtempSync(join(tmpdir(), "cs-host-identity-"));
  const paths = ensureHostStateDir(stateDir);
  const identity = generateHostDeviceIdentity({ deviceGeneration: 2 });
  writeHostIdentityFile(paths, identity);
  writeHostEnrollmentFile(paths, {
    version: 1,
    device_id: identity.deviceId,
    device_generation: identity.deviceGeneration,
    owner_user_id: OWNER,
    label,
    ...(labelSource ? { label_source: labelSource } : {}),
    cloud_url: API_URL,
    relay_url: "wss://api.commonswarm.example/relay/v1",
    engine_version: "0.3.19",
    enrolled_at: "2026-12-01T00:00:00.000Z",
    updated_at: "2026-12-01T00:00:00.000Z",
  });
  return { stateDir, paths, identity };
}

test("Legacy enrollments are classified once: placeholder, host name, or duplicate means auto; anything else is user", () => {
  assert.equal(classifyLegacyHostLabelSource({ label: "This Mac" }), "auto");
  assert.equal(classifyLegacyHostLabelSource({ label: "studio-mini", hostName: "studio-mini.local" }), "auto");
  assert.equal(classifyLegacyHostLabelSource({ label: "Studio", otherActiveLabels: ["Studio"] }), "auto");
  assert.equal(classifyLegacyHostLabelSource({ label: "Render box", hostName: "studio-mini" }), "user");
  assert.equal(resolveDistinctHostLabel({ existingLabel: "Old name", existingLabelSource: "auto", computerName: "New name" }), "New name");
  assert.equal(resolveDistinctHostLabel({ existingLabel: "Mine", existingLabelSource: "user", computerName: "New name" }), "Mine");
  assert.match(defaultCliHostLabel(), / \(CLI\)$/);
});

test("An auto label follows the computer name without rotating identity; a user label stays", async (t) => {
  const legacy = seedEnrollment("studio-mini");
  t.after(() => rmSync(legacy.stateDir, { recursive: true, force: true }));
  const sent: Record<string, unknown>[] = [];
  const synced = await syncGenericEmbeddedHostLabelIfNeeded({
    stateDir: legacy.stateDir,
    userId: OWNER,
    appVersion: "0.3.19",
    transport: {
      read: async () => ({ devices: [{ device_id: legacy.identity.deviceId, owner_user_id: OWNER, label: "studio-mini" }] }),
      command: async (req) => {
        sent.push(req.command);
        return {};
      },
    },
    assertCurrent: () => {},
    getHostname: () => "studio-mini",
    resolveComputerName: () => "Studio Mini",
  });
  assert.equal(synced.labelSource, "auto");
  assert.equal(synced.label, "Studio Mini");
  assert.equal(sent.length, 1);
  assert.equal(sent[0]!.device_id, legacy.identity.deviceId);
  assert.equal(sent[0]!.device_generation, 2);
  assert.equal(sent[0]!.identity_pubkey_ed25519, legacy.identity.identityPubEd25519);
  assert.equal(readHostEnrollmentFile(legacy.paths)!.label_source, "auto");

  const user = seedEnrollment("Render box", "user");
  t.after(() => rmSync(user.stateDir, { recursive: true, force: true }));
  const kept = await syncGenericEmbeddedHostLabelIfNeeded({
    stateDir: user.stateDir,
    userId: OWNER,
    appVersion: "0.3.19",
    transport: {
      read: async () => ({ devices: [{ device_id: user.identity.deviceId, owner_user_id: OWNER, label: "Render box" }] }),
      command: async () => {
        throw new Error("a user label must not be re-enrolled while listed");
      },
    },
    assertCurrent: () => {},
    resolveComputerName: () => "Studio Mini",
  });
  assert.equal(kept.label, "Render box");
  assert.equal(kept.updated, false);
});

test("Rename keeps the identity and marks the label as the user's", async (t) => {
  const seeded = seedEnrollment("Studio Mini", "auto");
  t.after(() => rmSync(seeded.stateDir, { recursive: true, force: true }));
  const sent: Record<string, unknown>[] = [];
  const renamed = await renameEmbeddedLocalHost({
    stateDir: seeded.stateDir,
    userId: OWNER,
    appVersion: "0.3.19",
    label: "Render box",
    transport: {
      command: async (req) => {
        sent.push(req.command);
        return {};
      },
    },
    assertCurrent: () => {},
  });
  assert.equal(renamed.label, "Render box");
  assert.equal(sent[0]!.kind, "enroll_host_device");
  assert.equal(sent[0]!.device_id, seeded.identity.deviceId);
  const saved = readHostEnrollmentFile(seeded.paths)!;
  assert.equal(saved.label, "Render box");
  assert.equal(saved.label_source, "user");
  assert.equal(saved.device_id, seeded.identity.deviceId);
});

test("Duplicate host labels get a stable (n) suffix by age", () => {
  const a = device({ deviceId: "30000000-0000-4000-8000-00000000000a", label: "MBP", createdAt: "2026-10-01T00:00:00Z" });
  const b = device({ deviceId: "30000000-0000-4000-8000-00000000000b", label: "MBP", createdAt: "2026-11-01T00:00:00Z" });
  const c = device({ deviceId: "30000000-0000-4000-8000-00000000000c", label: "Linux box" });
  const labels = resolveHostDisplayLabels([b, c, a]);
  assert.equal(labels[a.deviceId.toLowerCase()], "MBP");
  assert.equal(labels[b.deviceId.toLowerCase()], "MBP (2)");
  assert.equal(labels[c.deviceId.toLowerCase()], "Linux box");
});

test("Row meta replaces the UUID, and stale offline rows collapse under Inactive", () => {
  const recent = device({
    deviceId: "30000000-0000-4000-8000-000000000001",
    capabilities: { platform: "darwin" } as unknown as HostDeviceDescriptor["capabilities"],
    createdAt: "2026-12-02T12:00:00Z",
  });
  const old = device({ deviceId: "30000000-0000-4000-8000-000000000002", lastSeenAt: new Date(NOW - 45 * DAY).toISOString() });
  const offline = resolveHostDevicePresence({ device: recent, nowMs: NOW });
  const meta = formatHostRowMeta({ device: recent, agentCount: 3, presence: offline, nowMs: NOW });
  assert.match(meta, /3 agents/);
  assert.match(meta, /added 2 Dec/);
  assert.match(meta, /last seen 2 d ago/);
  assert.doesNotMatch(meta, /30000000/);

  const rows = [recent, old].map((d) => ({
    device: d,
    isLocalHost: false,
    presence: resolveHostDevicePresence({ device: d, nowMs: NOW }),
  }));
  const ordered = orderHostRows(rows, NOW);
  assert.deepEqual(ordered.visible.map((r) => r.device.deviceId), [recent.deviceId]);
  assert.deepEqual(ordered.inactive.map((r) => r.device.deviceId), [old.deviceId]);
});

/* ---------------- Remove and device_revoked ---------------- */

test("Remove sends revoke_host_device for that device and checks the answer", async () => {
  const { pinned } = pinnedFor(OWNER);
  const target = "30000000-0000-4000-8000-000000000003";
  const sent: Record<string, unknown>[] = [];
  const ok = await revokeOwnerHostDevice({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: WS,
    deviceId: target,
    fetchFn: noFetch,
    accountCommand: async (command) => {
      sent.push(command);
      return { device_id: target, revoked_at: new Date(NOW).toISOString() };
    },
  });
  assert.deepEqual(sent, [{ kind: "revoke_host_device", device_id: target }]);
  assert.equal(ok.deviceId, target);
  await assert.rejects(
    revokeOwnerHostDevice({
      apiUrl: API_URL,
      anonKey: ANON_KEY,
      pinned,
      expectedWorkspaceId: WS,
      deviceId: target,
      fetchFn: noFetch,
      accountCommand: async () => ({ device_id: "30000000-0000-4000-8000-000000000004" }),
    }),
  );

  // Remove is blocked while the host is Online or Connecting.
  const live = device({ deviceId: target, lastSeenAt: new Date(NOW).toISOString() });
  assert.equal(isHostPresenceLive(resolveHostDevicePresence({ device: live, nowMs: NOW, loaded: false }).kind), true);
  assert.equal(
    isHostPresenceLive(resolveHostDevicePresence({ device: live, nowMs: NOW, shell: { mode: "live_owner", hostOnline: true, lastError: null } }).kind),
    true,
  );

  const registry = readFileSync(join(SHELL, "apps/web/src/agent-dm/owner-session-registry.ts"), "utf8");
  assert.match(registry, /async removeHostDevice[\s\S]*if \(this\.directoryStale \|\| !this\.lastDirectory\)[\s\S]*isHostPresenceLive\(presence\.kind\)[\s\S]*revokeOwnerHostDevice/);

  const settings = readFileSync(join(SHELL, "apps/web/src/settings/HostPairingSection.tsx"), "utf8");
  assert.match(settings, /directoryUncertain = Boolean\(pairing\.directoryStale\) \|\| pairing\.directoryLoaded === false/);
  assert.match(settings, /removeBlocked = directoryUncertain \|\| isHostPresenceLive\(reachability\.kind\)/);
  assert.match(settings, /\{isRemoving && !removeBlocked \?/);
});

test("Refresh failure on a previously online host blocks Remove with zero revoke commands until fresh offline evidence", async () => {
  const { pinned } = pinnedFor(OWNER);
  const remoteId = "30000000-0000-4000-8000-000000000099";
  const sent: Record<string, unknown>[] = [];
  const registry = new OwnerSessionRegistry({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    workspaceId: WS,
    pinned,
    getAccessToken: async () => {
      throw new Error("no renderer token");
    },
    controlKeyStore: new MemoryControlKeyStore(),
    fetchFn: noFetch,
    nowMs: () => NOW,
    accountCommand: async (command) => {
      sent.push(command);
      return { device_id: remoteId, revoked_at: new Date(NOW).toISOString() };
    },
  });

  // 1. Before any directory load, Remove is refused with zero revoke commands.
  await assert.rejects(
    registry.removeHostDevice(remoteId),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_request",
  );
  assert.equal(sent.length, 0);

  // 2. Load an online remote host.
  const onlineRemote = device({
    deviceId: remoteId,
    label: "MacBook Pro",
    lastSeenAt: new Date(NOW - 5_000).toISOString(),
  });
  registry.applyDirectoryResult({
    kind: "ok",
    directory: { devices: [onlineRemote], bindings: [], hostFingerprints: {} },
  });
  await assert.rejects(
    registry.removeHostDevice(remoteId),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_request",
  );
  assert.equal(sent.length, 0);

  // 3. Directory refresh fails transiently while account commands still work.
  // Row is retained as stale, and Remove must stay blocked with zero revoke commands.
  registry.applyDirectoryResult({
    kind: "transient_error",
    message: "directory 503",
  });
  assert.equal(registry.getSnapshot().directoryStale, true);
  await assert.rejects(
    registry.removeHostDevice(remoteId),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_request",
  );
  assert.equal(sent.length, 0);

  // 4. Fresh directory answer proves the host is offline -> Remove succeeds.
  const offlineRemote = device({
    deviceId: remoteId,
    label: "MacBook Pro",
    lastSeenAt: new Date(NOW - 2 * DAY).toISOString(),
  });
  registry.applyDirectoryResult({
    kind: "ok",
    directory: { devices: [offlineRemote], bindings: [], hostFingerprints: {} },
  });
  assert.equal(registry.getSnapshot().directoryStale, false);
  const removed = await registry.removeHostDevice(remoteId);
  assert.equal(removed.deviceId, remoteId);
  assert.deepEqual(sent, [{ kind: "revoke_host_device", device_id: remoteId }]);

  registry.dispose();
});

test("An explicit device_revoked marks This Mac as Removed; Set up again gets a fresh identity", async (t) => {
  const seeded = seedEnrollment("Studio Mini", "user");
  t.after(() => rmSync(seeded.stateDir, { recursive: true, force: true }));
  const revoked = await syncGenericEmbeddedHostLabelIfNeeded({
    stateDir: seeded.stateDir,
    userId: OWNER,
    appVersion: "0.3.19",
    transport: {
      read: async () => ({ devices: [] }),
      command: async () => {
        throw Object.assign(new Error("Device revoked"), { code: "device_revoked", status: 403 });
      },
    },
    assertCurrent: () => {},
  });
  assert.equal(revoked.revoked, true);

  // An unrelated failure is never reported as a removal.
  await assert.rejects(
    syncGenericEmbeddedHostLabelIfNeeded({
      stateDir: seeded.stateDir,
      userId: OWNER,
      appVersion: "0.3.19",
      transport: {
        read: async () => ({ devices: [] }),
        command: async () => {
          throw Object.assign(new Error("Unavailable"), { code: "network_error" });
        },
      },
      assertCurrent: () => {},
    }),
  );

  const main = readFileSync(join(SHELL, "apps/desktop/src/desktop-host.ts"), "utf8");
  assert.match(main, /if \(result\.revoked\) \{[\s\S]*markLocalEnrollmentRevoked/);
  assert.match(main, /req\.freshIdentity && !this\.isLocalEnrollmentRevoked\(null\)/);
  const settings = readFileSync(join(SHELL, "apps/web/src/settings/HostPairingSection.tsx"), "utf8");
  assert.match(settings, /pairing\.localHostRemoved[\s\S]*Removed[\s\S]*Set up again/);
});

/* ---------------- Presence: Connecting, Not paired, Not verified ---------------- */

test("Hosts read Connecting until there is a definite answer, never an Offline flash", () => {
  const d = device({ deviceId: "30000000-0000-4000-8000-000000000005", lastSeenAt: null });
  assert.equal(resolveHostDevicePresence({ device: d, nowMs: NOW, loaded: false }).kind, "checking");
  assert.equal(resolveHostDevicePresence({ device: d, nowMs: NOW, loaded: false }).label, "Connecting");
  const connecting = { mode: "connecting" as const, hostOnline: false, lastError: null, connectingSinceMs: NOW - 1000 };
  assert.equal(resolveHostDevicePresence({ device: d, nowMs: NOW, shell: connecting }).kind, "checking");
  const lapsed = { ...connecting, connectingSinceMs: NOW - HOST_CONNECTING_MAX_MS - 1 };
  assert.equal(resolveHostDevicePresence({ device: d, nowMs: NOW, shell: lapsed }).kind, "offline");

  assert.equal(hostPairedFact({ hasClientKey: false }), false);
  assert.equal(hostPairedFact({ hasClientKey: null }), undefined);
  assert.equal(hostPairedFact({ shell: { lastError: { code: "untrusted_control_key", message: "" } } }), false);
  const notPaired = resolveHostDevicePresence({ device: d, nowMs: NOW, paired: false });
  assert.equal(notPaired.kind, "not_paired");
  assert.equal(notPaired.action, "pair");
  const notVerified = resolveHostDevicePresence({ device: d, nowMs: NOW, verified: false });
  assert.equal(notVerified.kind, "not_verified");
  assert.equal(notVerified.action, "verify");

  for (const file of ["apps/web/src/agent-dm/thread-handoff-model.ts", "apps/web/src/shell/NavColumn.tsx", "apps/web/src/agent-dm/AgentHostBadge.tsx"]) {
    assert.doesNotMatch(readFileSync(join(SHELL, file), "utf8"), /Boolean\(device\.lastSeenAt\)/, file);
  }
});

test("A host-bound seat takes its status from host presence, never key_off or key_ended", () => {
  const at = (m: number) => new Date(NOW - m * 60_000).toISOString();
  const facts = (connection: AgentWorkFacts["connection"]): AgentWorkFacts => ({
    transport: "local",
    turn_only: false,
    connection,
    last_activity_at: at(600),
    messages_waiting_since: null,
    messages_waiting_count: 0,
    wake: { watcher_at: null, channel_at: null, listener_at: null, turn_at: null },
    doing: null,
    working_on: null,
  });
  const seat = (n: number, connection: AgentWorkFacts["connection"]) => ({
    principal_id: `40000000-0000-4000-8000-00000000000${n}`,
    name: `Seat ${n}`,
    queue: { working: 0, up_next: 0, not_yet: 0, requests: 0 },
    status: { work: "disconnected" as const, facts: facts(connection) },
  });
  const overview = workspaceOverviewFrom(
    {
      viewer_user_id: OWNER,
      generated_at: at(0),
      workspaces: [
        {
          workspace_id: WS,
          name: "Northwind",
          role: "owner",
          last_seen_at: at(5),
          new_messages: 0,
          content: null,
          needs_you: { asks: [], assigned: [], waiting: [] },
          people: [
            {
              user_id: OWNER,
              display_name: "Owner",
              role: "owner",
              is_viewer: true,
              agents: [seat(1, "key_off"), seat(2, "key_ended")],
            },
          ],
        },
      ],
    } as never,
    WS,
    NOW,
  );
  const ids = ["40000000-0000-4000-8000-000000000001", "40000000-0000-4000-8000-000000000002"];
  for (const id of ids) {
    assert.match(agentStatusIndicator(overview, id, NOW)?.kind ?? "", /^key_(off|ended)$/, "unbound seats keep key states");
  }

  const hostDevice = device({ deviceId: "30000000-0000-4000-8000-000000000006", lastSeenAt: at(90) });
  const binding = {
    bindingId: "50000000-0000-4000-8000-000000000001",
    bindingEpoch: 1,
    principalId: ids[0]!,
    ownerUserId: OWNER,
    deviceId: hostDevice.deviceId,
    deviceGeneration: 1,
    primaryWorkspaceId: WS,
    revokedAt: null,
  };
  const states = new Map<string, string>();
  const cases = [
    { name: "connecting", input: { directoryLoaded: false } },
    { name: "online", input: { hostShellStatesByDeviceId: { [hostDevice.deviceId]: { mode: "live_owner", hostOnline: true, lastError: null } } } },
    { name: "offline", input: {} },
    { name: "not paired", input: { hasClientKey: false } },
    { name: "not verified", input: { pinnedHostFingerprints: {} } },
  ];
  for (const c of cases) {
    const location = resolveAgentHostLocation({
      principalId: ids[0]!,
      viewerUserId: OWNER,
      workspaceId: WS,
      bindings: [binding],
      devices: [hostDevice],
      nowMs: NOW,
      ...c.input,
    } as never);
    assert.ok(location, c.name);
    for (const id of ids) {
      const indicator = agentStatusIndicator(overview, id, NOW, {}, undefined, null, undefined, hostBindingStatusOf(location));
      assert.ok(indicator, c.name);
      assert.notEqual(indicator.kind, "key_off", c.name);
      assert.notEqual(indicator.kind, "key_ended", c.name);
      states.set(c.name, indicator.inlineLabel ?? indicator.detail);
      if (c.name === "not paired") assert.equal(indicator.action, "pair");
      if (c.name === "not verified") assert.equal(indicator.action, "verify");
    }
  }
  assert.equal(states.get("connecting"), "Connecting");
  assert.match(states.get("online") ?? "", /^Online on /);
  assert.equal(states.get("offline"), "Offline");
  assert.equal(states.get("not paired"), "Not paired");
  assert.equal(states.get("not verified"), "Not verified");

  const app = readFileSync(join(SHELL, "apps/web/src/App.tsx"), "utf8");
  assert.match(app, /hostBinding: hostBindingStatusOf\(agentHostFor\(principalId\)\)/);
});

/* ---------------- Move dialog ---------------- */

test("Move dialog lists eligible hosts, collapses the rest under n unavailable, and offers Verify inline", () => {
  const src = readFileSync(join(SHELL, "apps/web/src/agent-dm/ThreadHandoffDialog.tsx"), "utf8");
  assert.doesNotMatch(src, /DialogDescription/);
  assert.match(src, /data-slot="agent-handoff-unavailable"/);
  assert.match(src, /unavailable/);
  assert.match(src, /data-handoff-verify/);
  assert.match(src, /onOpenPairing\??\.?\(?[\s\S]*deviceId/);

  const app = readFileSync(join(SHELL, "apps/web/src/App.tsx"), "utf8");
  assert.match(app, /UUID_TEXT_RE\.test\(deviceId\)/, "Verify deep-link accepts only a device id");
  const settings = readFileSync(join(SHELL, "apps/web/src/settings/HostPairingSection.tsx"), "utf8");
  assert.doesNotMatch(settings, /Pin host|Pin SAS/);
  const agents = readFileSync(join(SHELL, "apps/web/src/agents/AgentsView.tsx"), "utf8");
  assert.doesNotMatch(agents, /Pin SAS/);
  const badge = readFileSync(join(SHELL, "apps/web/src/agent-dm/AgentHostBadge.tsx"), "utf8");
  assert.doesNotMatch(badge, /data-slot="agent-host-fingerprint"|sasFingerprint\}/);
});

test("An unpinned host is Not verified with a Verify action in the handoff options", () => {
  const options = selectHandoffTargetHosts({
    viewerUserId: OWNER,
    sourceDeviceId: "30000000-0000-4000-8000-0000000000ff",
    devices: [device({ deviceId: "30000000-0000-4000-8000-000000000007" })],
    pinnedHostFingerprints: {},
    requirePinned: true,
    nowMs: NOW,
  } as never);
  const option = options.find((o) => o.deviceId === "30000000-0000-4000-8000-000000000007");
  assert.ok(option);
  assert.equal(option.eligible, false);
  assert.equal(option.reason, "Not verified");
  assert.equal(option.presence.action, "verify");
});

/* ---------------- Bound-thread failure allowlist ---------------- */

test("Bound-thread failures map through a closed allowlist; raw host text never shows", () => {
  const notApproved = new SessionClientError("command_rejected", "host says: key abc123 untrusted", 403, "untrusted_control_key");
  const f1 = classifyBoundThreadFailure(notApproved, "authorize", 1234, "a1b2c3d4");
  assert.deepEqual({ code: f1.code, action: f1.action, stage: f1.stage, elapsedMs: f1.elapsedMs }, {
    code: "not_paired",
    action: "pair",
    stage: "authorize",
    elapsedMs: 1234,
  });
  assert.doesNotMatch(boundThreadFailureLabel(f1), /abc123|untrusted/);

  const weird = classifyBoundThreadFailure({ code: "<script>", serverCode: "rm -rf", message: "secret" }, "stream", 5, "ref");
  assert.equal(weird.code, "unavailable");
  assert.equal(weird.action, "reconnect");
  assert.equal(boundThreadFailureLabel(weird), "Could not open this thread on the host.");

  assert.equal(classifyBoundThreadFailure(new SessionClientError("forbidden", "lane"), "connect", 0, "r").code, "host_offline");
  assert.equal(classifyBoundThreadFailure({ _tag: "ConnectionTransientError", reason: "timeout", detail: "x" }, "connect", 0, "r").code, "timeout");
  assert.equal(classifyBoundThreadFailure(new SessionClientError("stale_context", "x"), "connect", 0, "r").action, "refresh");

  const view = readFileSync(join(SHELL, "apps/web/src/agent-dm/AgentThreadView.tsx"), "utf8");
  assert.match(view, /<BoundThreadFailureNotice failure=\{native\.failure\}/);
  const rpc = readFileSync(join(SHELL, "apps/web/src/agent-dm/native/thread-rpc-session.ts"), "utf8");
  assert.doesNotMatch(rpc, /error\?\.code \?\? error\?\.name/);
});
