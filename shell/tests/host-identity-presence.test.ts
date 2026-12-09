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
});
