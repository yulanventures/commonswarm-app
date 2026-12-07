import { createServer } from "node:http";
import { BrokerIpcClient } from "../../src/host/broker/ipc.ts";
import { normalizeHostVcsRefs } from "../packages/session-client/src/orchestration-v2-projection.ts";
import { execFileSync } from "node:child_process";
import { InstallationControlKeys } from "../apps/desktop/src/installation-control-key.ts";
import { EncryptedDesktopCredentialStore } from "../apps/desktop/src/safe-storage.ts";
import { ensureHostStateDir, writeHostIdentityFile, writeHostEnrollmentFile } from "../../src/host/cli/state.ts";
import { readLocalEngineProjects } from "../../src/host/engine-adapter/local-project.ts";
import { localHostDiagnostic } from "../apps/web/src/agents/desktop-onboarding.ts";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { test } from "node:test";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_IPC_CHANNELS,
} from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { EmbeddedHostSupervisor } from "../apps/desktop/src/embedded-host.ts";
import {
  LocalHostOnboardingError,
  defaultBrokerOwnerIpcPort,
  detectInstalledLocalProviders,
  formatLocalHostConfirmationDialog,
  launchNativeLocalAgent,
  pairLocalHostControlKey,
  setupEmbeddedLocalHost,
  type BrokerOwnerIpcPort,
  type LocalHostConfirmationRequest,
  type OnboardingCommandPort,
} from "../apps/desktop/src/local-host-onboarding.ts";
import {
  detectDesktopOnboardingBridge,
  pinVerifiedLocalHostIdentity,
  selectDefaultInstalledProvider,
  shouldAutoOpenLocalHostOnboarding,
} from "../apps/web/src/agents/desktop-onboarding.ts";
import { CloudTransportAdapter } from "../packages/cloud-transport/src/index.ts";
import { MemoryControlKeyStore, resolveControlKeyScope } from "../packages/session-client/src/index.ts";
import { BrokerPolicyError, createDefaultHostPolicy, writePrivateBrokerJsonSync } from "../../src/host/broker/policy.ts";
import { ensureHostStateDir, writeHostEnrollmentFile, writeHostIdentityFile } from "../../src/host/cli/state.ts";
import type { EngineTransport } from "../../src/host/engine-adapter/client.ts";
import { generateHostDeviceIdentity, generateRelayTicketSigningKey } from "../../src/host/broker/crypto.ts";
import { deriveHostIdentityFingerprints } from "../../src/host/cli/fingerprints.ts";

function makePrivateTempDir(prefix: string): string {
  const base = existsSync("/private/tmp") ? "/private/tmp" : "/tmp";
  return mkdtempSync(join(base, prefix));
}

const USER_ID = "11111111-1111-4111-8111-111111111111";
const OTHER_USER_ID = "22222222-2222-4222-8222-222222222222";
const WORKSPACE_ID = "33333333-3333-4333-8333-333333333333";

test("detectInstalledLocalProviders checks executable availability without leaking filesystem paths", () => {
  const providers = detectInstalledLocalProviders({
    env: { PATH: "/opt/homebrew/bin:/usr/bin" },
    userHome: "/home/demo-user",
    isExecutableFn: (p) => p === "/opt/homebrew/bin/codex" || p === "/home/demo-user/.local/bin/claude",
  });
  const byId = new Map(providers.map((p) => [p.id, p]));
  assert.equal(byId.get("codex")?.installed, true);
  assert.equal(byId.get("claude")?.installed, true);
  assert.equal(byId.get("gemini")?.installed, false);
  assert.equal(selectDefaultInstalledProvider(providers), "codex");

  const serialized = JSON.stringify(providers);
  assert.equal(serialized.includes("/opt/homebrew"), false);
  assert.equal(serialized.includes("/home/demo-user"), false);
});

test("setupEmbeddedLocalHost requires explicit confirmation, embedded mode, exact Ed25519/owner match, and account-generation fencing across awaits", async (t) => {
  const root = makePrivateTempDir("cs-onb-setup-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const stateDir = join(root, "host-state");
  let running = false;
  let capturedDevice: Record<string, unknown> | null = null;
  let ownerStatusOverride: Partial<{
    device_id: string;
    device_generation: number;
    owner_user_id: string;
    identity_pubkey_ed25519: string;
  }> = {};

  const fakeSupervisor = {
    stateDir,
    getStatus: () => ({
      mode: "embedded" as const,
      state: running ? ("running" as const) : ("needs_setup" as const),
      engineBundled: true,
      bundledEngineSha256: "a".repeat(64),
      appVersion: "0.3.0",
      deviceId: capturedDevice ? String(capturedDevice.device_id) : null,
      deviceGeneration: 1,
      ownerUserId: USER_ID,
      engineReady: running,
      brokerReady: running,
      relayReady: running,
      upgradeApplied: false,
      errorCode: null,
      errorMessage: null,
    }),
    start: async () => {
      running = true;
      return fakeSupervisor.getStatus();
    },
    getVerifiedOwnerSocketPath: () => (running ? join(stateDir, "owner.sock") : null),
    getOwnerAuthToken: () => "owner-auth-token-" + "b".repeat(32),
  } as unknown as EmbeddedHostSupervisor;

  let currentGen = 1;
  const makeAssertCurrent = (expectedGen: number) => () => {
    if (currentGen !== expectedGen) {
      throw new Error("stale_context");
    }
  };

  let tamperCloudKey = false;
  const transport: OnboardingCommandPort = {
    command: async ({ command }) => {
      assert.equal(command.kind, "enroll_host_device");
      capturedDevice = {
        device_id: command.device_id,
        owner_user_id: USER_ID,
        label: command.label,
        device_generation: command.device_generation,
        identity_pubkey_ed25519: tamperCloudKey
          ? Buffer.alloc(32, 9).toString("base64")
          : command.identity_pubkey_ed25519,
      };
      return { status: "accepted", ok: true, device: capturedDevice };
    },
    read: async () => ({}),
  };

  const brokerIpc: BrokerOwnerIpcPort = {
    getStatus: async () => ({
      device_id: ownerStatusOverride.device_id ?? String(capturedDevice!.device_id),
      device_generation: ownerStatusOverride.device_generation ?? 1,
      owner_user_id: ownerStatusOverride.owner_user_id ?? USER_ID,
      identity_pubkey_ed25519:
        ownerStatusOverride.identity_pubkey_ed25519 ?? String(capturedDevice!.identity_pubkey_ed25519),
      identity_sas: "0000:0000",
      policy: {} as never,
      bindings: [],
      trusted_control_keys: [],
    }),
    approveControlKey: async () => ({}) as never,
    addOrUpdateBinding: async () => ({}) as never,
  };

  const confirmCalls: LocalHostConfirmationRequest[] = [];
  const acceptConfirm = async (req: LocalHostConfirmationRequest) => {
    confirmCalls.push(req);
    return true;
  };
  const rejectConfirm = async (req: LocalHostConfirmationRequest) => {
    confirmCalls.push(req);
    return false;
  };

  // 1. Refuses when main-process confirmAction declines (before touching identity/cloud!).
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: rejectConfirm,
        label: "Declined Mac",
        userId: USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "confirmation_required",
  );
  assert.equal(capturedDevice, null);
  assert.deepEqual(confirmCalls[0], {
    kind: "setup_local_host",
    maxRuntimeMode: "auto",
    userId: USER_ID,
    label: "Declined Mac",
    apiUrl: "https://api.commonswarm.com",
  });
  const freshSetupDialog = formatLocalHostConfirmationDialog(confirmCalls[0]!);
  assert.match(freshSetupDialog.detail, /Runtime limit: Auto \(Full access still requires explicit opt-in; change anytime in Settings\)\./);

  // Existing host with saved `approval-required` policy.json keeps its ceiling (never silently escalated on setup/upgrade).
  const legacyStateDir = mkdtempSync(join(tmpdir(), "cs-desktop-legacy-policy-"));
  t.after(() => rmSync(legacyStateDir, { recursive: true, force: true }));
  writePrivateBrokerJsonSync(join(legacyStateDir, "policy.json"), {
    ...createDefaultHostPolicy(),
    max_runtime_mode: "approval-required",
  });
  const legacySupervisor = {
    ...fakeSupervisor,
    stateDir: legacyStateDir,
    getStatus: () => ({ ...fakeSupervisor.getStatus() }),
  } as unknown as EmbeddedHostSupervisor;
  let legacyConfirmReq: LocalHostConfirmationRequest | null = null;
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: async (req) => {
          legacyConfirmReq = req;
          return false;
        },
        label: "Existing Mac",
        userId: USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: legacySupervisor,
        transport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "confirmation_required",
  );
  assert.equal(legacyConfirmReq?.kind, "setup_local_host");
  assert.equal((legacyConfirmReq as Extract<LocalHostConfirmationRequest, { kind: "setup_local_host" }>).maxRuntimeMode, "approval-required");
  assert.match(
    formatLocalHostConfirmationDialog(legacyConfirmReq!).detail,
    /Runtime limit: Ask permission \(Full access still requires explicit opt-in; change anytime in Settings\)\./,
  );
  const legacyPolicyAfter = JSON.parse(readFileSync(join(legacyStateDir, "policy.json"), "utf8")) as Record<string, unknown>;
  assert.equal(legacyPolicyAfter.max_runtime_mode, "approval-required", "existing policy.json must never be silently escalated");

  // Existing enrolled Mac with identity + enrollment preserved but policy.json missing must fail closed
  // (never prompt with auto or synthesize an auto policy.json).
  const restoredStateDir = mkdtempSync(join(tmpdir(), "cs-desktop-missing-policy-"));
  t.after(() => rmSync(restoredStateDir, { recursive: true, force: true }));
  const restoredPaths = ensureHostStateDir(restoredStateDir);
  const restoredIdentity = generateHostDeviceIdentity({ deviceGeneration: 1 });
  writeHostIdentityFile(restoredPaths, restoredIdentity);
  writeHostEnrollmentFile(restoredPaths, {
    version: 1,
    device_id: restoredIdentity.deviceId,
    device_generation: 1,
    owner_user_id: USER_ID,
    label: "Restored Mac",
    cloud_url: "https://api.commonswarm.com",
    relay_url: null,
    engine_version: "0.3.14",
    enrolled_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });
  let restoredConfirmCalled = false;
  const restoredSupervisor = {
    ...fakeSupervisor,
    stateDir: restoredStateDir,
    getStatus: () => ({ ...fakeSupervisor.getStatus() }),
  } as unknown as EmbeddedHostSupervisor;
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: async () => {
          restoredConfirmCalled = true;
          return true;
        },
        label: "Restored Mac",
        userId: USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: restoredSupervisor,
        transport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    (err: unknown) => err instanceof BrokerPolicyError && err.code === "missing_policy",
  );
  assert.equal(restoredConfirmCalled, false);
  assert.equal(existsSync(restoredPaths.policyPath), false);

  // Paused confirmation dialog regression 1: preprovisioned approval-required policy.json (no enrollment)
  // removed while dialog is open must fail closed (missing_policy) and never synthesize auto.
  const removedDuringConfirmDir = mkdtempSync(join(tmpdir(), "cs-desktop-removed-policy-"));
  t.after(() => rmSync(removedDuringConfirmDir, { recursive: true, force: true }));
  const removedPaths = ensureHostStateDir(removedDuringConfirmDir);
  writePrivateBrokerJsonSync(removedPaths.policyPath, {
    ...createDefaultHostPolicy(),
    max_runtime_mode: "approval-required",
  });
  let removedSeenMode: string | undefined;
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: async (req) => {
          removedSeenMode = req.kind === "setup_local_host" ? req.maxRuntimeMode : undefined;
          rmSync(removedPaths.policyPath);
          return true;
        },
        label: "Preprovisioned Mac",
        userId: USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: {
          ...fakeSupervisor,
          stateDir: removedDuringConfirmDir,
          getStatus: () => ({ ...fakeSupervisor.getStatus() }),
        } as unknown as EmbeddedHostSupervisor,
        transport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    (err: unknown) => err instanceof BrokerPolicyError && err.code === "missing_policy",
  );
  assert.equal(removedSeenMode, "approval-required");
  assert.equal(existsSync(removedPaths.policyPath), false, "must never synthesize auto after preprovisioned policy removal");
  assert.equal(existsSync(removedPaths.identityPath), false);
  assert.equal(capturedDevice, null);

  // Paused confirmation dialog regression 2: preprovisioned approval-required policy.json replaced
  // with a different ceiling (auto) while dialog is open must reject with policy_changed before setup.
  const replacedDuringConfirmDir = mkdtempSync(join(tmpdir(), "cs-desktop-replaced-policy-"));
  t.after(() => rmSync(replacedDuringConfirmDir, { recursive: true, force: true }));
  const replacedPaths = ensureHostStateDir(replacedDuringConfirmDir);
  writePrivateBrokerJsonSync(replacedPaths.policyPath, {
    ...createDefaultHostPolicy(),
    max_runtime_mode: "approval-required",
  });
  let replacedSeenMode: string | undefined;
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: async (req) => {
          replacedSeenMode = req.kind === "setup_local_host" ? req.maxRuntimeMode : undefined;
          writePrivateBrokerJsonSync(replacedPaths.policyPath, {
            ...createDefaultHostPolicy(),
            max_runtime_mode: "auto",
          });
          return true;
        },
        label: "Replaced Policy Mac",
        userId: USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: {
          ...fakeSupervisor,
          stateDir: replacedDuringConfirmDir,
          getStatus: () => ({ ...fakeSupervisor.getStatus() }),
        } as unknown as EmbeddedHostSupervisor,
        transport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "policy_changed",
  );
  assert.equal(replacedSeenMode, "approval-required");
  assert.equal(existsSync(replacedPaths.identityPath), false);
  assert.equal(capturedDevice, null);

  // Paused confirmation dialog regression 3: concurrent first creation of a stricter policy.json
  // during fresh-setup confirmation must preserve the stricter policy untouched and reject setup.
  const concurrentCreateDir = mkdtempSync(join(tmpdir(), "cs-desktop-concurrent-policy-"));
  t.after(() => rmSync(concurrentCreateDir, { recursive: true, force: true }));
  const concurrentPaths = ensureHostStateDir(concurrentCreateDir);
  let concurrentSeenMode: string | undefined;
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: async (req) => {
          concurrentSeenMode = req.kind === "setup_local_host" ? req.maxRuntimeMode : undefined;
          writePrivateBrokerJsonSync(concurrentPaths.policyPath, {
            ...createDefaultHostPolicy(),
            max_runtime_mode: "approval-required",
          });
          return true;
        },
        label: "Concurrent Policy Mac",
        userId: USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: {
          ...fakeSupervisor,
          stateDir: concurrentCreateDir,
          getStatus: () => ({ ...fakeSupervisor.getStatus() }),
        } as unknown as EmbeddedHostSupervisor,
        transport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "policy_changed",
  );
  assert.equal(concurrentSeenMode, "auto");
  const concurrentDiskPolicy = JSON.parse(readFileSync(concurrentPaths.policyPath, "utf8")) as Record<string, unknown>;
  assert.equal(
    concurrentDiskPolicy.max_runtime_mode,
    "approval-required",
    "concurrently created stricter policy must never be overwritten by auto",
  );
  assert.equal(existsSync(concurrentPaths.identityPath), false);
  assert.equal(capturedDevice, null);

  // 1b. Aborts if account changes DURING confirmAction wait!
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: async () => {
          currentGen = 2;
          return true;
        },
        label: "Race Mac",
        userId: USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    /stale_context/,
  );
  assert.equal(capturedDevice, null);
  currentGen = 1;

  // 2. Refuses hardened mode.
  const hardenedSupervisor = {
    ...fakeSupervisor,
    getStatus: () => ({ ...fakeSupervisor.getStatus(), mode: "hardened" as const }),
  } as unknown as EmbeddedHostSupervisor;
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: acceptConfirm,
        userId: USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: hardenedSupervisor,
        transport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "embedded_mode_required",
  );

  // 3. Refuses tampered cloud Ed25519 key.
  tamperCloudKey = true;
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: acceptConfirm,
        userId: USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "identity_key_mismatch",
  );
  tamperCloudKey = false;

  // 4. Aborts if account generation changes during enroll await!
  const raceTransport: OnboardingCommandPort = {
    command: async (input) => {
      const res = await transport.command(input);
      currentGen = 2; // Account switched mid-flight!
      return res;
    },
    read: async () => ({}),
  };
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: acceptConfirm,
        userId: USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: fakeSupervisor,
        transport: raceTransport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    /stale_context/,
  );
  assert.equal(running, false);

  // 5. Refuses mismatched local owner.sock identity!
  currentGen = 1;
  ownerStatusOverride = { owner_user_id: OTHER_USER_ID };
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: acceptConfirm,
        userId: USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "local_endpoint_identity_mismatch",
  );

  // 6. Honest flow succeeds and returns exact verified Ed25519 + SAS fingerprint.
  running = false;
  ownerStatusOverride = {};
  const result = await setupEmbeddedLocalHost({
    confirmAction: acceptConfirm,
    label: "Studio Mac",
    userId: USER_ID,
    apiUrl: "https://api.commonswarm.com",
    embeddedHost: fakeSupervisor,
    transport,
    assertCurrent: makeAssertCurrent(1),
    brokerIpc,
  });
  assert.equal(result.label, "Studio Mac");
  assert.equal(JSON.parse(readFileSync(join(stateDir, "host_enrollment.json"), "utf8")).relay_url, "wss://api.commonswarm.com/relay/v1");
  assert.equal(result.ownerUserId, USER_ID);
  assert.equal(result.deviceGeneration, 1);
  assert.match(result.identitySasFingerprint, /^[0-9a-f]{4}(:[0-9a-f]{4}){7}$/);

  const alreadyEnrolled = await setupEmbeddedLocalHost({
    confirmAction: acceptConfirm,
    pairDesktop: true,
    userId: USER_ID,
    apiUrl: "https://api.commonswarm.com",
    embeddedHost: fakeSupervisor,
    transport: {
      command: async () => { throw new Error("Unexpected re-enrollment"); },
      read: async () => ({ devices: [capturedDevice] }),
    },
    assertCurrent: makeAssertCurrent(1),
    brokerIpc,
  });
  assert.equal(alreadyEnrolled.deviceId, result.deviceId);
  assert.equal(alreadyEnrolled.label, "Studio Mac");

  // 7. Refuses to overwrite an existing enrollment owned by a different cloud account!
  await assert.rejects(
    () =>
      setupEmbeddedLocalHost({
        confirmAction: acceptConfirm,
        userId: OTHER_USER_ID,
        apiUrl: "https://api.commonswarm.com",
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: makeAssertCurrent(1),
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "account_mismatch",
  );
});

test("pairLocalHostControlKey verifies exact cloud/local Ed25519/account identity, active cloud key, and account-generation fencing before approving on owner.sock", async () => {
  const hostId = generateHostDeviceIdentity({ deviceGeneration: 2 });
  const keyId = randomUUID();
  const realKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const otherKey = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const publicKeyP256 = (realKey.publicKey.export({ format: "der", type: "spki" }) as Buffer).toString("base64");
  const otherPublicKeyP256 = (otherKey.publicKey.export({ format: "der", type: "spki" }) as Buffer).toString("base64");
  const ownerAuthToken = randomBytes(32).toString("hex");

  let approvedCalls: Array<{ token: string | null; keyId: string }> = [];
  let cloudDevices: Array<Record<string, unknown>> = [
    {
      device_id: hostId.deviceId,
      device_generation: hostId.deviceGeneration,
      owner_user_id: USER_ID,
      identity_pubkey_ed25519: hostId.identityPubEd25519,
      revoked_at: null,
    },
  ];
  let cloudKeys: Array<Record<string, unknown>> = [
    {
      key_id: keyId,
      user_id: USER_ID,
      public_key_p256: publicKeyP256,
      revoked_at: null,
    },
  ];
  let brokerStatus = {
    device_id: hostId.deviceId,
    device_generation: hostId.deviceGeneration,
    owner_user_id: USER_ID,
    identity_pubkey_ed25519: hostId.identityPubEd25519,
    identity_sas: "0000:0000",
    policy: {} as never,
    bindings: [],
    trusted_control_keys: [],
  };

  const fakeSupervisor = {
    getVerifiedOwnerSocketPath: () => "/tmp/verified-owner.sock",
    getOwnerAuthToken: () => ownerAuthToken,
  } as unknown as EmbeddedHostSupervisor;

  let gen = 1;
  const transport: OnboardingCommandPort = {
    command: async () => ({}),
    read: async ({ resource }) =>
      resource === "my_host_devices" ? { devices: cloudDevices } : { keys: cloudKeys },
  };
  const brokerIpc: BrokerOwnerIpcPort = {
    getStatus: async () => brokerStatus,
    approveControlKey: async (_sock, token, key) => {
      approvedCalls.push({ token, keyId: key.key_id });
      return { ...key, approved_at: new Date().toISOString(), revoked_at: null };
    },
    addOrUpdateBinding: async () => ({}) as never,
  };

  const pairConfirmRequests: LocalHostConfirmationRequest[] = [];
  const baseParams = {
    confirmAction: async (req: LocalHostConfirmationRequest) => {
      pairConfirmRequests.push(req);
      return true;
    },
    userId: USER_ID,
    expectedDeviceId: hostId.deviceId,
    expectedDeviceGeneration: hostId.deviceGeneration,
    expectedIdentityPubEd25519: hostId.identityPubEd25519,
    keyId,
    publicKeyP256,
    label: "CommonSwarm Desktop",
    clientKind: "desktop" as const,
    embeddedHost: fakeSupervisor,
    transport,
    assertCurrent: () => {
      if (gen !== 1) throw new Error("stale_context");
    },
    brokerIpc,
  };

  // 1. Wrong Ed25519 key on local endpoint -> refused, zero approve calls!
  await assert.rejects(
    () => pairLocalHostControlKey({ ...baseParams, expectedIdentityPubEd25519: Buffer.alloc(32, 3).toString("base64") }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "local_endpoint_identity_mismatch",
  );
  assert.equal(approvedCalls.length, 0);

  // 2. Wrong owner account on local endpoint -> refused!
  brokerStatus = { ...brokerStatus, owner_user_id: OTHER_USER_ID };
  await assert.rejects(
    () => pairLocalHostControlKey(baseParams),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "account_mismatch",
  );
  brokerStatus = { ...brokerStatus, owner_user_id: USER_ID };

  // 3. Revoked or mismatched host device in cloud `my_host_devices` -> refused!
  cloudDevices = [
    {
      device_id: hostId.deviceId,
      device_generation: hostId.deviceGeneration,
      owner_user_id: USER_ID,
      identity_pubkey_ed25519: hostId.identityPubEd25519,
      revoked_at: "2026-12-04T00:00:00Z",
    },
  ];
  await assert.rejects(
    () => pairLocalHostControlKey(baseParams),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "cloud_host_revoked",
  );
  cloudDevices = [
    {
      device_id: hostId.deviceId,
      device_generation: hostId.deviceGeneration,
      owner_user_id: USER_ID,
      identity_pubkey_ed25519: hostId.identityPubEd25519,
      revoked_at: null,
    },
  ];

  // 4. Revoked or spoofed control key in cloud -> refused!
  cloudKeys = [{ key_id: keyId, user_id: USER_ID, public_key_p256: publicKeyP256, revoked_at: "2026-12-04T00:00:00Z" }];
  await assert.rejects(
    () => pairLocalHostControlKey(baseParams),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "control_key_revoked",
  );
  cloudKeys = [{ key_id: keyId, user_id: USER_ID, public_key_p256: otherPublicKeyP256, revoked_at: null }];
  await assert.rejects(
    () => pairLocalHostControlKey(baseParams),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "control_key_mismatch",
  );
  cloudKeys = [{ key_id: keyId, user_id: USER_ID, public_key_p256: "wrong-key-bytes", revoked_at: null }];
  await assert.rejects(
    () => pairLocalHostControlKey(baseParams),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "control_key_invalid",
  );
  cloudKeys = [{ key_id: keyId, user_id: USER_ID, public_key_p256: publicKeyP256, revoked_at: null }];

  // 5. Account switch mid-flight during cloud key read -> refused BEFORE approveControlKey!
  const raceTransport: OnboardingCommandPort = {
    command: async () => ({}),
    read: async ({ resource }) => {
      if (resource === "my_host_devices") return { devices: cloudDevices };
      gen = 2;
      return { keys: cloudKeys };
    },
  };
  await assert.rejects(
    () => pairLocalHostControlKey({ ...baseParams, transport: raceTransport }),
    /stale_context/,
  );
  assert.equal(approvedCalls.length, 0);

  // 6. Declined main-process confirmation -> zero approve calls!
  gen = 1;
  await assert.rejects(
    () => pairLocalHostControlKey({ ...baseParams, confirmAction: async () => false }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "confirmation_required",
  );
  assert.equal(approvedCalls.length, 0);

  // 7. Broker identity drift DURING confirmation dialog -> refused BEFORE approveControlKey!
  await assert.rejects(
    () =>
      pairLocalHostControlKey({
        ...baseParams,
        confirmAction: async () => {
          brokerStatus = { ...brokerStatus, device_generation: 99 };
          return true;
        },
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "local_endpoint_identity_mismatch",
  );
  assert.equal(approvedCalls.length, 0);
  brokerStatus = { ...brokerStatus, device_generation: hostId.deviceGeneration };

  // 8. Honest direct local pairing binds exact host SAS + client SAS + P-256 SHA-256 in confirmAction and approves with ownerAuthToken!
  gen = 1;
  pairConfirmRequests.length = 0;
  const paired = await pairLocalHostControlKey(baseParams);
  assert.equal(paired.paired, true);
  assert.equal(paired.approvedKeyId, keyId.toLowerCase());
  assert.equal(pairConfirmRequests.length, 1);
  assert.equal(pairConfirmRequests[0]?.kind, "pair_local_host");
  if (pairConfirmRequests[0]?.kind === "pair_local_host") {
    assert.equal(pairConfirmRequests[0].hostSasFingerprint, paired.identitySasFingerprint);
    assert.equal(pairConfirmRequests[0].keyId, keyId.toLowerCase());
    assert.match(pairConfirmRequests[0].keyFingerprintSha256, /^[0-9a-f]{64}$/);
    assert.match(pairConfirmRequests[0].clientSasFingerprint, /^[0-9a-f]{4}(?::[0-9a-f]{4}){7}$/);
    // Cloud key omitted client_kind -> dialog MUST label it as "(claimed)".
    assert.equal(pairConfirmRequests[0].clientKindAuthoritative, false);
    const dlg = formatLocalHostConfirmationDialog(pairConfirmRequests[0]);
    assert.equal(dlg.detail.includes(paired.identitySasFingerprint), true);
    assert.equal(dlg.detail.includes(pairConfirmRequests[0].clientSasFingerprint), true);
    assert.equal(dlg.detail.includes(pairConfirmRequests[0].keyFingerprintSha256), true);
    assert.equal(dlg.detail.includes("desktop (claimed)"), true);
    assert.equal(dlg.detail.includes("Compare the Client SAS"), true);
  }
  assert.deepEqual(approvedCalls, [{ token: ownerAuthToken, keyId: keyId.toLowerCase() }]);

  // 9. Remote "web" client key with authoritative cloud `client_kind` -> dialog labels authoritative kind (not claimed) and approves!
  approvedCalls = [];
  pairConfirmRequests.length = 0;
  cloudKeys = [{ key_id: keyId, user_id: USER_ID, public_key_p256: publicKeyP256, client_kind: "web", revoked_at: null }];
  // Conflicting clientKind vs authoritative cloud client_kind -> refused!
  await assert.rejects(
    () => pairLocalHostControlKey({ ...baseParams, clientKind: "desktop" }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "control_key_client_kind_mismatch",
  );
  assert.equal(approvedCalls.length, 0);

  const webPaired = await pairLocalHostControlKey({
    ...baseParams,
    label: "Laptop Chrome",
    clientKind: "web",
  });
  assert.equal(webPaired.paired, true);
  assert.equal(pairConfirmRequests.length, 1);
  if (pairConfirmRequests[0]?.kind === "pair_local_host") {
    assert.equal(pairConfirmRequests[0].clientKind, "web");
    assert.equal(pairConfirmRequests[0].clientKindAuthoritative, true);
    const dlg = formatLocalHostConfirmationDialog(pairConfirmRequests[0]);
    assert.equal(dlg.message.includes("(web)"), true);
    assert.equal(dlg.detail.includes("claimed"), false);
    assert.equal(dlg.detail.includes(`Client SAS: ${pairConfirmRequests[0].clientSasFingerprint}`), true);
    assert.equal(dlg.detail.includes(`Host SAS: ${webPaired.identitySasFingerprint}`), true);
  }
  assert.deepEqual(approvedCalls, [{ token: ownerAuthToken, keyId: keyId.toLowerCase() }]);

  // 10. Post-dialog revocation regression: key active pre-dialog, revoked DURING confirmation dialog -> refused, ZERO approve calls!
  approvedCalls = [];
  cloudKeys = [{ key_id: keyId, user_id: USER_ID, public_key_p256: publicKeyP256, client_kind: "web", revoked_at: null }];
  await assert.rejects(
    () =>
      pairLocalHostControlKey({
        ...baseParams,
        clientKind: "web",
        confirmAction: async () => {
          cloudKeys = [
            {
              key_id: keyId,
              user_id: USER_ID,
              public_key_p256: publicKeyP256,
              client_kind: "web",
              revoked_at: "2026-12-04T20:55:00Z",
            },
          ];
          return true;
        },
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "control_key_revoked",
  );
  assert.equal(approvedCalls.length, 0);

  // 11. Post-dialog key byte mutation regression: cloud key bytes swap during dialog -> refused, ZERO approve calls!
  cloudKeys = [{ key_id: keyId, user_id: USER_ID, public_key_p256: publicKeyP256, client_kind: "web", revoked_at: null }];
  await assert.rejects(
    () =>
      pairLocalHostControlKey({
        ...baseParams,
        clientKind: "web",
        confirmAction: async () => {
          cloudKeys = [
            {
              key_id: keyId,
              user_id: USER_ID,
              public_key_p256: otherPublicKeyP256,
              client_kind: "web",
              revoked_at: null,
            },
          ];
          return true;
        },
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "control_key_mismatch",
  );
  assert.equal(approvedCalls.length, 0);

  // 12. Post-dialog cloud host revocation regression -> refused, ZERO approve calls!
  cloudKeys = [{ key_id: keyId, user_id: USER_ID, public_key_p256: publicKeyP256, client_kind: "web", revoked_at: null }];
  await assert.rejects(
    () =>
      pairLocalHostControlKey({
        ...baseParams,
        clientKind: "web",
        confirmAction: async () => {
          cloudDevices = [
            {
              device_id: hostId.deviceId,
              device_generation: hostId.deviceGeneration,
              owner_user_id: USER_ID,
              identity_pubkey_ed25519: hostId.identityPubEd25519,
              revoked_at: "2026-12-04T20:56:00Z",
            },
          ];
          return true;
        },
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "cloud_host_revoked",
  );
  assert.equal(approvedCalls.length, 0);
});

test("launchNativeLocalAgent validates cwd/provider, enforces main-owned confirmation + account fencing, and resumes retries without duplicating seats", async (t) => {
  const root = makePrivateTempDir("cs-onb-agent-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const stateDir = join(root, "host-state");
  mkdirSync(stateDir, { recursive: true });
  const projectDir = join(root, "project");
  mkdirSync(projectDir, { recursive: true });
  const symlinkDir = join(root, "sym-project");
  symlinkSync(projectDir, symlinkDir);

  const hostId = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const ownerAuthToken = randomBytes(32).toString("hex");
  const createdPrincipalId = randomUUID();
  const commandsSent: Array<{ commandId: string; command: Record<string, unknown> }> = [];
  const localBindings: Array<{ token: string | null; principalId: string; bindingId: string; provider: string }> = [];

  let failCloudBind = false;
  let failLocalBind = false;

  const fakeSupervisor = {
    stateDir,
    getVerifiedOwnerSocketPath: () => "/tmp/verified-owner.sock",
    getOwnerAuthToken: () => ownerAuthToken,
  } as unknown as EmbeddedHostSupervisor;

  const transport: OnboardingCommandPort = {
    command: async ({ commandId, command }) => {
      commandsSent.push({ commandId, command: { ...command } });
      if (command.kind === "create_agent_principal") {
        return { status: "accepted", ok: true, principal: { principal_id: createdPrincipalId } };
      }
      if (command.kind === "bind_agent_thread") {
        if (failCloudBind) {
          throw new Error("transient_cloud_bind_failure");
        }
        return {
          status: "accepted",
          ok: true,
          binding: { binding_id: command.binding_id, binding_epoch: 1 },
        };
      }
      throw new Error(`Unexpected command ${String(command.kind)}`);
    },
    read: async () => ({}),
  };

  const brokerIpc: BrokerOwnerIpcPort = {
    getStatus: async () => ({
      device_id: hostId.deviceId,
      device_generation: 1,
      owner_user_id: USER_ID,
      identity_pubkey_ed25519: hostId.identityPubEd25519,
      identity_sas: "0000:0000",
      policy: {} as never,
      bindings: [],
      trusted_control_keys: [],
    }),
    approveControlKey: async () => ({}) as never,
    addOrUpdateBinding: async (_sock, token, binding) => {
      if (failLocalBind) {
        throw new Error("transient_local_bind_failure");
      }
      localBindings.push({
        token,
        principalId: binding.principal_id,
        bindingId: binding.binding_id,
        provider: binding.provider,
      });
      return binding;
    },
  };

  const acceptConfirm = async () => true;

  // Refuses symlink cwd and unsupported provider.
  await assert.rejects(
    () =>
      launchNativeLocalAgent({
        confirmAction: acceptConfirm,
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        name: "Builder",
        provider: "codex",
        cwd: symlinkDir,
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: () => undefined,
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "invalid_cwd",
  );
  await assert.rejects(
    () =>
      launchNativeLocalAgent({
        confirmAction: acceptConfirm,
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        name: "Builder",
        provider: "evil-shell",
        cwd: projectDir,
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: () => undefined,
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "invalid_provider",
  );

  // Retry consistency: fail cloud bind on attempt 1, fail local bind on attempt 2, succeed on attempt 3.
  // Must create EXACTLY ONE agent seat and reuse the exact same bindingId!
  const operationId = randomUUID();
  failCloudBind = true;
  await assert.rejects(
    () =>
      launchNativeLocalAgent({
        confirmAction: acceptConfirm,
        operationId,
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        name: "Dogfood Builder",
        provider: "codex",
        cwd: projectDir,
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: () => undefined,
        brokerIpc,
      }),
    /transient_cloud_bind_failure/,
  );
  assert.equal(commandsSent.filter((c) => c.command.kind === "create_agent_principal").length, 1);

  // Reusing the same operationId for a different agent target must be refused!
  await assert.rejects(
    () =>
      launchNativeLocalAgent({
        confirmAction: acceptConfirm,
        operationId,
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        name: "Different Name",
        provider: "codex",
        cwd: projectDir,
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: () => undefined,
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "operation_mismatch",
  );

  // Attempt 2: cloud bind succeeds, local bind fails -> STILL 0 new create_agent_principal calls!
  failCloudBind = false;
  failLocalBind = true;
  await assert.rejects(
    () =>
      launchNativeLocalAgent({
        confirmAction: acceptConfirm,
        operationId,
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        name: "Dogfood Builder",
        provider: "codex",
        cwd: projectDir,
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: () => undefined,
        brokerIpc,
      }),
    /transient_local_bind_failure/,
  );
  assert.equal(commandsSent.filter((c) => c.command.kind === "create_agent_principal").length, 1);
  assert.equal(commandsSent.filter((c) => c.command.kind === "bind_agent_thread").length, 2);
  const firstBindCmd = commandsSent.filter((c) => c.command.kind === "bind_agent_thread")[0]!;
  const secondBindCmd = commandsSent.filter((c) => c.command.kind === "bind_agent_thread")[1]!;
  assert.equal(firstBindCmd.commandId, secondBindCmd.commandId);
  assert.equal(firstBindCmd.command.binding_id, secondBindCmd.command.binding_id);

  // Attempt 3: resumes directly to local bind -> skips BOTH cloud steps, succeeds, and clears journal!
  failLocalBind = false;
  const launched = await launchNativeLocalAgent({
    confirmAction: acceptConfirm,
    operationId,
    userId: USER_ID,
    workspaceId: WORKSPACE_ID,
    name: "Dogfood Builder",
    provider: "codex",
    cwd: projectDir,
    embeddedHost: fakeSupervisor,
    transport,
    assertCurrent: () => undefined,
    brokerIpc,
  });
  assert.equal(launched.operationId, operationId.toLowerCase());
  assert.equal(launched.principalId, createdPrincipalId.toLowerCase());
  assert.equal(launched.provider, "codex");
  assert.equal(commandsSent.filter((c) => c.command.kind === "create_agent_principal").length, 1);
  assert.equal(commandsSent.filter((c) => c.command.kind === "bind_agent_thread").length, 2);
  assert.deepEqual(localBindings, [
    {
      token: ownerAuthToken,
      principalId: createdPrincipalId.toLowerCase(),
      bindingId: launched.bindingId,
      provider: "codex",
    },
  ]);

  // Concurrent same-operation regression: while Call A awaits confirmation, Call B for the same
  // operationId MUST be rejected with operation_in_progress so two seats can never be created.
  const concurrentOpId = randomUUID();
  const seatCountBefore = commandsSent.filter((c) => c.command.kind === "create_agent_principal").length;
  let releaseConfirm!: (approved: boolean) => void;
  let confirmCalls = 0;
  let confirmEntered!: () => void;
  const confirmEnteredPromise = new Promise<void>((resolve) => {
    confirmEntered = resolve;
  });

  const callA = launchNativeLocalAgent({
    confirmAction: async () => {
      confirmCalls += 1;
      confirmEntered();
      return await new Promise<boolean>((resolve) => {
        releaseConfirm = resolve;
      });
    },
    operationId: concurrentOpId,
    userId: USER_ID,
    workspaceId: WORKSPACE_ID,
    name: "Concurrent Builder",
    provider: "codex",
    cwd: projectDir,
    embeddedHost: fakeSupervisor,
    transport,
    assertCurrent: () => undefined,
    brokerIpc,
  });

  await confirmEnteredPromise;

  await assert.rejects(
    () =>
      launchNativeLocalAgent({
        confirmAction: async () => {
          confirmCalls += 1;
          return true;
        },
        operationId: concurrentOpId,
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        name: "Concurrent Builder",
        provider: "codex",
        cwd: projectDir,
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: () => undefined,
        brokerIpc,
      }),
    (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "operation_in_progress",
  );

  releaseConfirm(true);
  const launchedConcurrent = await callA;
  assert.equal(launchedConcurrent.operationId, concurrentOpId.toLowerCase());
  assert.equal(confirmCalls, 1);
  assert.equal(
    commandsSent.filter((c) => c.command.kind === "create_agent_principal").length,
    seatCountBefore + 1,
  );
});

test("DesktopHost IPC onboarding channels enforce sender trust + main-owned confirmation and web onboarding helpers pin verified Ed25519 identity", async (t) => {
  const root = makePrivateTempDir("cs-onb-ipc-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/`, top: null as unknown };
  mainFrame.top = mainFrame;

  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s: string) => Buffer.from(s, "utf8"),
      decryptString: (b: Buffer) => b.toString("utf8"),
    },
    dataDir: join(root, "desktop-data"),
    platform: "darwin",
    getMainFrame: () => mainFrame as never,
    openExternal: () => undefined,
    detectLocalProvidersFn: () => [
      { id: "codex", label: "Codex", engineProvider: "codex", installed: true },
    ],
  });

  // Untrusted origin refused on HOST_DETECT_PROVIDERS.
  const evil = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_DETECT_PROVIDERS,
    { senderFrame: { url: "https://evil.example/", top: mainFrame } } as never,
    undefined,
  );
  assert.equal(evil.ok, false);

  // Trusted frame succeeds on HOST_DETECT_PROVIDERS.
  const okDetect = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_DETECT_PROVIDERS,
    { senderFrame: mainFrame } as never,
    undefined,
  );
  assert.equal(okDetect.ok, true);

  const context = { loginId: "l1", workspaceId: null, viewGeneration: 0 };
  for (const extra of [{ confirmed: true }, { selfKey: { keyId: randomUUID(), publicKeyP256: "foreign" } }]) {
    const forged = await host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_SETUP_LOCAL,
      { senderFrame: mainFrame } as never, { context, ...extra });
    assert.equal(forged.ok, false);
    if (!forged.ok) assert.equal(forged.error.code, "unknown_field");
  }
  const forgedPair = await host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_PAIR_LOCAL,
    { senderFrame: mainFrame } as never, { context, setupSignature: "renderer proof" });
  assert.equal(forgedPair.ok, false);
  if (!forgedPair.ok) assert.equal(forgedPair.error.code, "unknown_field");

  // Pin the host identity returned by the main-process setup.
  const store = new MemoryControlKeyStore();
  const pinnedCtx = {
    loginId: "login-1",
    userId: USER_ID,
    workspaceId: WORKSPACE_ID,
    viewGeneration: 1,
    isCurrent: () => true,
  };
  const hostIdentity = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const hostFp = deriveHostIdentityFingerprints(hostIdentity.identityPubEd25519);
  const pinnedHost = await pinVerifiedLocalHostIdentity({
    apiUrl: "https://api.commonswarm.com",
    pinned: pinnedCtx,
    controlKeyStore: store,
    setup: {
      deviceId: hostIdentity.deviceId,
      deviceGeneration: 1,
      label: "This Mac",
      ownerUserId: USER_ID,
      identityPubEd25519: hostIdentity.identityPubEd25519,
      identitySasFingerprint: hostFp.sasFingerprint,
      secretBoxPubX25519: hostIdentity.secretBoxPubX25519,
      secretBoxPubSig: hostIdentity.secretBoxPubSig,
      status: {} as never,
    },
    pair: {
      paired: true,
      deviceId: hostIdentity.deviceId,
      deviceGeneration: 1,
      identityPubEd25519: hostIdentity.identityPubEd25519,
      identitySasFingerprint: hostFp.sasFingerprint,
      approvedKeyId: randomUUID(),
    },
  });
  const storedPin = await store.getPinnedHost(
    resolveControlKeyScope("https://api.commonswarm.com", USER_ID),
    hostIdentity.deviceId,
  );
  assert.equal(storedPin?.identityPubEd25519, hostIdentity.identityPubEd25519);
  assert.equal(storedPin?.identitySasFingerprint, pinnedHost.identitySasFingerprint);

  assert.equal(
    shouldAutoOpenLocalHostOnboarding(
      { mode: "embedded", state: "needs_setup", engineBundled: true } as never,
      false,
    ),
    true,
  );
  assert.equal(
    shouldAutoOpenLocalHostOnboarding(
      { mode: "hardened", state: "needs_setup", engineBundled: true } as never,
      false,
    ),
    false,
  );
  assert.equal(detectDesktopOnboardingBridge({}), null);

  // CloudTransportAdapter routes host directory RPCs to /rest/v1/rpc/* with swarm_read profile
  // and omits workspace_id/stream on account-scoped commands.
  const seenRequests: Array<{ url: string; headers: Record<string, string>; body: Record<string, unknown> }> = [];
  const adapter = new CloudTransportAdapter({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
    getAccessToken: async () => "test-access-token",
    fetcher: (async (url: URL | string, init?: RequestInit) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      seenRequests.push({ url: String(url), headers, body });
      return new Response(JSON.stringify({ ok: true, status: "accepted", devices: [], keys: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch,
  });
  await adapter.read(pinnedCtx, { resource: "my_host_devices" });
  await adapter.read(pinnedCtx, { resource: "my_owner_control_keys" });
  await adapter.command(pinnedCtx, {
    commandId: randomUUID(),
    workspaceId: "account",
    scope: "account",
    command: { kind: "enroll_host_device" },
  });
  assert.equal(seenRequests[0]?.url, "https://api.commonswarm.com/rest/v1/rpc/my_host_devices");
  assert.equal(seenRequests[0]?.headers["accept-profile"], "swarm_read");
  assert.equal(seenRequests[1]?.url, "https://api.commonswarm.com/rest/v1/rpc/my_owner_control_keys");
  assert.equal(seenRequests[2]?.url, "https://api.commonswarm.com/functions/v1/command");
  assert.equal("workspace_id" in (seenRequests[2]?.body ?? {}), false);
  assert.equal("stream" in (seenRequests[2]?.body ?? {}), false);
});

test("DesktopHost host:getStatus fences Host SAS and approvedControlKeyIds strictly to current account generation and owner match", async (t) => {
  const root = makePrivateTempDir("cs-onb-status-fence-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/`, top: null as unknown };
  mainFrame.top = mainFrame;

  const hostIdentity = generateHostDeviceIdentity({ deviceGeneration: 3 });
  const expectedHostSas = deriveHostIdentityFingerprints(hostIdentity.identityPubEd25519).sasFingerprint;
  const activeKeyId = randomUUID().toUpperCase();
  const revokedKeyId = randomUUID();
  let brokerOwnerUserId = USER_ID;
  let onBeforeBrokerStatus: (() => Promise<void> | void) | null = null;

  const fakeEmbeddedHost = {
    getStatus: () =>
      Object.freeze({
        mode: "embedded" as const,
        state: "running" as const,
        engineBundled: true,
        bundledEngineSha256: "a".repeat(64),
        appVersion: "0.3.1",
        deviceId: hostIdentity.deviceId,
        deviceGeneration: hostIdentity.deviceGeneration,
        ownerUserId: brokerOwnerUserId,
        engineReady: true,
        brokerReady: true,
        relayReady: true,
        upgradeApplied: false,
        errorCode: null,
        errorMessage: null,
        identityPubEd25519: null,
        identitySasFingerprint: null,
        approvedControlKeyIds: Object.freeze([]),
      }),
    getVerifiedOwnerSocketPath: () => "/tmp/verified-status-owner.sock",
    getOwnerAuthToken: () => "token",
    onStatusChanged: () => () => {},
    stop: async () => {},
  } as unknown as EmbeddedHostSupervisor;

  const fakeBrokerIpc: BrokerOwnerIpcPort = {
    getStatus: async () => {
      await onBeforeBrokerStatus?.();
      return {
        device_id: hostIdentity.deviceId,
        device_generation: hostIdentity.deviceGeneration,
        owner_user_id: brokerOwnerUserId,
        identity_pubkey_ed25519: hostIdentity.identityPubEd25519,
        identity_sas: expectedHostSas,
        policy: {} as never,
        bindings: [],
        trusted_control_keys: [
          {
            key_id: activeKeyId,
            algorithm: "ecdsa-p256",
            public_key: "pub",
            fingerprint_sha256: "b".repeat(64),
            label: "Laptop Chrome",
            approved_at: "2026-12-04T00:00:00Z",
            revoked_at: null,
          },
          {
            key_id: revokedKeyId,
            algorithm: "ecdsa-p256",
            public_key: "pub2",
            fingerprint_sha256: "c".repeat(64),
            label: "Old Phone",
            approved_at: "2026-12-01T00:00:00Z",
            revoked_at: "2026-12-02T00:00:00Z",
          },
        ],
      };
    },
    approveControlKey: async () => ({}) as never,
    addOrUpdateBinding: async () => ({}) as never,
  };

  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s: string) => Buffer.from(s, "utf8"),
      decryptString: (b: Buffer) => b.toString("utf8"),
    },
    dataDir: join(root, "desktop-data"),
    platform: "darwin",
    getMainFrame: () => mainFrame as never,
    openExternal: () => undefined,
    embeddedHost: fakeEmbeddedHost,
    onboardingBrokerIpc: fakeBrokerIpc,
  });

  // 1. Unfenced zero-arg HOST_GET_STATUS NEVER discloses identitySasFingerprint or approvedControlKeyIds.
  const unfenced = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_GET_STATUS,
    { senderFrame: mainFrame } as never,
    undefined,
  );
  assert.equal(unfenced.ok, true);
  if (unfenced.ok) {
    const data = unfenced.data as {
      identitySasFingerprint?: string | null;
      approvedControlKeyIds?: readonly string[];
    };
    assert.equal(data.identitySasFingerprint, null);
    assert.deepEqual(data.approvedControlKeyIds, []);
  }

  // Sign in an active account on the DesktopHost account manager.
  await host.accounts.commitSignedInSession({
    accessToken: "tok-1",
    refreshToken: "ref-1",
    expiresAt: Math.floor(Date.now() / 1000) + 3_600,
    user: {
      id: USER_ID,
      email: "owner@example.com",
      label: "Owner",
    },
  });
  const snap1 = host.getAuthStateSnapshot();
  assert.ok(snap1.activeAccount);
  const validClaim = {
    loginId: snap1.activeAccount.loginId,
    workspaceId: snap1.activeWorkspaceId,
    viewGeneration: snap1.viewGeneration,
  };

  // 2. Current matching account claim receives verified Host SAS and ONLY unrevoked lowercase key IDs.
  const fencedOk = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_GET_STATUS,
    { senderFrame: mainFrame } as never,
    { context: validClaim },
  );
  assert.equal(fencedOk.ok, true);
  if (fencedOk.ok) {
    const data = fencedOk.data as {
      identityPubEd25519?: string | null;
      identitySasFingerprint?: string | null;
      approvedControlKeyIds?: readonly string[];
    };
    assert.equal(data.identityPubEd25519, hostIdentity.identityPubEd25519);
    assert.equal(data.identitySasFingerprint, expectedHostSas);
    assert.deepEqual(data.approvedControlKeyIds, [activeKeyId.toLowerCase()]);
  }

  // 3. Stale viewGeneration -> rejected!
  const staleRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_GET_STATUS,
    { senderFrame: mainFrame } as never,
    { context: { ...validClaim, viewGeneration: validClaim.viewGeneration + 99 } },
  );
  assert.equal(staleRes.ok, false);

  // 4. Different host owner_user_id -> fails closed with null SAS and empty approvedControlKeyIds!
  brokerOwnerUserId = OTHER_USER_ID;
  const wrongOwnerRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_GET_STATUS,
    { senderFrame: mainFrame } as never,
    { context: validClaim },
  );
  assert.equal(wrongOwnerRes.ok, true);
  if (wrongOwnerRes.ok) {
    const data = wrongOwnerRes.data as {
      identitySasFingerprint?: string | null;
      approvedControlKeyIds?: readonly string[];
    };
    assert.equal(data.identitySasFingerprint, null);
    assert.deepEqual(data.approvedControlKeyIds, []);
  }
  brokerOwnerUserId = USER_ID;

  // 5. Account switch DURING async owner.sock getStatus await -> fails closed, zero disclosure!
  onBeforeBrokerStatus = async () => {
    await host.accounts.commitSignedInSession({
      accessToken: "tok-2",
      refreshToken: "ref-2",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: {
        id: OTHER_USER_ID,
        email: "other@example.com",
        label: "Other",
      },
    });
  };
  const raceRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.HOST_GET_STATUS,
    { senderFrame: mainFrame } as never,
    { context: validClaim },
  );
  assert.equal(raceRes.ok, false);

  await host.destroy();
});

test("native project picker enforces current workspace roots before creating a project and saving its grant", async (t) => {
  const root = makePrivateTempDir("cs-project-picker-");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const stateDir = join(root, "host-state");
  const projects = join(root, "projects");
  const selected = join(projects, "selected");
  const other = join(root, "other");
  mkdirSync(stateDir, { mode: 0o700 });
  mkdirSync(selected, { recursive: true });
  mkdirSync(other);
  const setRoots = (roots: string[]) => writePrivateBrokerJsonSync(join(stateDir, "policy.json"), {
    ...createDefaultHostPolicy(), allowed_workspace_roots: roots,
  });

  const deviceId = randomUUID();
  const paths = ensureHostStateDir(stateDir);
  const keyId = randomUUID();
  const now = new Date().toISOString();
  writeHostEnrollmentFile(paths, { version: 1, owner_user_id: USER_ID, device_id: deviceId, device_generation: 1,
    label: "Local", cloud_url: "https://api.commonswarm.example", relay_url: null, engine_version: null, enrolled_at: now, updated_at: now });
  writePrivateBrokerJsonSync(paths.trustedControlKeysPath, [{ key_id: keyId, revoked_at: null }]);
  let mutations = 0;
  let afterList = () => {};
  let afterCreate = () => {};
  const transport: EngineTransport = {
    async subscribe(method, _input, handlers) {
      assert.equal(method, "orchestration.subscribeShell");
      afterList();
      handlers.onItem({ kind: "snapshot", snapshot: { projects: [] } });
      return () => {};
    },
    async call<TResult>(method: string, input: Record<string, unknown>) {
      assert.equal(method, "projects.mutate");
      mutations++;
      afterCreate();
      return { id: input.projectId, workspaceRoot: input.workspaceRoot } as TResult;
    },
  };
  const frame = { url: `${DESKTOP_APP_ORIGIN}/` };
  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.example", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (s) => Buffer.from(s),
      decryptString: (b) => b.toString(),
    },
    dataDir: join(root, "desktop-data"),
    platform: "darwin",
    getMainFrame: () => frame,
    openExternal: () => {},
    pickProjectDirectory: async () => selected,
    embeddedHost: {
      stateDir,
      stop: async () => {},
      getOwnerAuthToken: () => "test-owner",
      withOwnerEngineTransport: (_scopes: readonly string[], action: (engine: EngineTransport) => Promise<unknown>) => action(transport),
    } as unknown as EmbeddedHostSupervisor,
  });
  t.after(() => host.destroy());
  // Pairing is covered by the host status tests. Exercise the real picker IPC with a paired owner.
  t.mock.method(host, "getAuthorizedLocalHostStatus", async () => ({
    mode: "embedded", state: "running", deviceId, deviceGeneration: 1, ownerUserId: USER_ID,
    installationKey: { keyId },
  }));
  await host.accounts.commitSignedInSession({
    accessToken: "test-token", refreshToken: "test-refresh", expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: USER_ID, email: null, displayName: "Owner" },
  });
  host.accounts.setActiveWorkspace(WORKSPACE_ID);
  const { activeAccount, activeWorkspaceId, viewGeneration } = host.getAuthStateSnapshot();
  const context = { loginId: activeAccount!.loginId, workspaceId: activeWorkspaceId, viewGeneration };
  const pick = () => host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_PICK_PROJECT, { senderFrame: frame }, { context, deviceId, deviceGeneration: 1 });
  const expectDenied = async (expectedMutations: number) => {
    const result = await pick();
    assert.equal(result.ok, false);
    if (!result.ok) assert.equal(result.error.code, "workspace_path_outside_roots");
    assert.equal(mutations, expectedMutations);
    assert.equal(readdirSync(stateDir).some(file => file.startsWith("desktop-project-")), false);
  };

  setRoots([other]);
  await expectDenied(0);

  setRoots([projects]);
  afterList = () => setRoots([other]);
  await expectDenied(0);

  setRoots([projects]);
  afterList = () => {};
  afterCreate = () => setRoots([other]);
  await expectDenied(1);

  afterCreate = () => {};
  for (const roots of [[projects], []]) {
    setRoots(roots);
    assert.equal((await pick()).ok, true);
  }
  assert.equal(mutations, 3);
  assert.equal(readdirSync(stateDir).filter((name) => name.startsWith("desktop-project-")).length, 2);
});

test("paired desktop can close and reopen a project after a cold engine and broker restart", {
  skip: !process.env.CS_TEST_ENGINE_DIR && "Set CS_TEST_ENGINE_DIR to the pinned bundle and run npm run build",
  timeout: 90_000,
}, async t => {
  const root = makePrivateTempDir("cs-projects-");
  const stateDir = join(root, "host");
  const dataDir = join(root, "desktop");
  const projects = join(root, "Projects");
  const project = join(projects, "Field Notes");
  const outside = join(root, "Outside");
  const partialDestination = join(root, "Scoped checkouts");
  const permittedParent = join(partialDestination, basename(project));
  mkdirSync(permittedParent, { recursive: true });
  mkdirSync(project, { recursive: true });
  mkdirSync(outside);
  execFileSync("git", ["init", "-qb", "main", project]);
  execFileSync("git", ["-C", project, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
    "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "initial"]);
  execFileSync("git", ["-C", project, "branch", "release"]);
  const paths = ensureHostStateDir(stateDir);
  const identity = generateHostDeviceIdentity();
  writeHostIdentityFile(paths, identity);
  const now = new Date().toISOString();
  const jwks = { keys: [generateRelayTicketSigningKey().publicJwk] };
  const api = createServer((req, res) => {
    if (!req.url?.endsWith("/.well-known/jwks.json")) { res.writeHead(404).end(); return; }
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify(jwks));
  });
  await new Promise<void>(done => api.listen(0, "127.0.0.1", done));
  t.after(() => api.close());
  const address = api.address();
  assert.ok(address && typeof address === "object");
  const config = { apiUrl: "https://api.commonswarm.example", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" };
  writeHostEnrollmentFile(paths, { version: 1, device_id: identity.deviceId, device_generation: identity.deviceGeneration,
    owner_user_id: USER_ID, label: "This Mac", cloud_url: config.apiUrl, relay_url: null,
    engine_version: null, enrolled_at: now, updated_at: now });
  writePrivateBrokerJsonSync(paths.policyPath, { ...createDefaultHostPolicy(), allowed_workspace_roots: [projects, permittedParent] });
  const supervisor = new EmbeddedHostSupervisor({ stateDir, appVersion: "0.3.6", apiUrl: `http://127.0.0.1:${address.port}`,
    engineDir: process.env.CS_TEST_ENGINE_DIR, expectedEngineCommit: "1cf91f7c89ce7e3f444b3119dfeec6afc9f529b1",
    workerEntryPath: join(import.meta.dirname, "../../dist/host/cli/embedded-worker.js"),
    runAsNode: false, nodeExecPath: process.execPath, userHome: root, env: { PATH: process.env.PATH } });
  const frame = { url: DESKTOP_APP_ORIGIN + "/" };
  const safeStorage = { isEncryptionAvailable: () => true, encryptString: (s: string) => Buffer.from(s), decryptString: (b: Buffer) => b.toString() };
  let selected = outside;
  const host = new DesktopHost({ config, dataDir, safeStorage, platform: "darwin", getMainFrame: () => frame,
    embeddedHost: supervisor, autoStartEmbeddedHost: false, openExternal: () => {}, pickProjectDirectory: async () => selected });
  t.after(async () => { await host.destroy(); rmSync(root, { recursive: true, force: true }); });
  const first = await supervisor.start();
  assert.equal(first.state, "running", first.errorMessage ?? undefined);
  const keys = new InstallationControlKeys(new EncryptedDesktopCredentialStore({ dataDir, platform: "darwin",
    safeStorage, fileName: "installation-control.vault.json" }), config.apiUrl);
  const key = keys.getOrCreate(USER_ID);
  const { deviceId, deviceGeneration, identityPubEd25519 } = identity;
  keys.rememberPairing(USER_ID, key.keyId, { deviceId, deviceGeneration, identityPubEd25519 });
  await defaultBrokerOwnerIpcPort.approveControlKey(supervisor.getVerifiedOwnerSocketPath()!, supervisor.getOwnerAuthToken(), {
    key_id: key.keyId, algorithm: "ecdsa-p256", public_key: key.publicKeyP256, fingerprint_sha256: key.fingerprintSha256, label: "Desktop",
  });
  await host.accounts.commitSignedInSession({ accessToken: "isolated", refreshToken: "isolated", expiresAt: Date.now()/1000 + 3600,
    user: { id: USER_ID, email: null, displayName: "Owner" } });
  host.accounts.setActiveWorkspace(WORKSPACE_ID);
  const { activeAccount, viewGeneration } = host.getAuthStateSnapshot();
  const context = { loginId: activeAccount!.loginId, workspaceId: WORKSPACE_ID, viewGeneration };
  const pick = () => host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_PICK_PROJECT, { senderFrame: frame }, { context, deviceId, deviceGeneration });
  const list = () => supervisor.withOwnerEngineTransport(["orchestration:read"], readLocalEngineProjects);
  const rejected = await pick();
  assert.ok(!rejected.ok && rejected.error.code === "workspace_path_outside_roots", JSON.stringify(rejected));
  assert.ok(!(await list()).some(p => p.workspaceRoot === outside));
  assert.ok(!readdirSync(stateDir).some(name => name.startsWith("desktop-project-")));
  selected = project;
  const opened = await pick();
  assert.ok(opened.ok, JSON.stringify(opened));
  const { projectId } = opened.data as { projectId: string };
  const ownerSocket = supervisor.getVerifiedOwnerSocketPath()!;
  const pairedStatus = await defaultBrokerOwnerIpcPort.getStatus(ownerSocket);
  const client = new BrokerIpcClient(ownerSocket, { authField: "owner_auth_token", authToken: supervisor.getOwnerAuthToken()! });
  t.after(() => client.close());
  await client.connect();
  await client.call("hello", { binding_id: "-", binding_epoch: 0, request_snapshot: true });
  const command = async (kind: string, payload: Record<string, unknown>) => {
    const envelope = keys.signForLocalDispatch(host.accounts.pinContext()!, pairedStatus, {
      device_id: deviceId, device_generation: deviceGeneration, binding_id: "-", binding_epoch: 0,
      key_id: key.keyId, command_id: randomUUID(), command_kind: kind, canonical_payload_utf8: JSON.stringify(payload),
    }, "-", 0);
    return client.call<Record<string, unknown>>("dispatch_owner_command", { envelope });
  };
  const refs = async () => normalizeHostVcsRefs((await command("orchestration.read", {
    method: "vcs.listRefs", params: { cwd: project },
  })).result);
  assert.deepEqual((await refs()).map(ref => ref.name), ["main", "release"]);
  const launchWorktree = (branch: string) => command("thread.launch", {
    project_id: projectId, cwd: project, provider: "codex",
    workspace_strategy: { type: "worktree", branch, baseRef: "release", startFromOrigin: false },
  });
  const setWorktreesDirectory = (directory: string) => supervisor.withOwnerEngineTransport(["settings:write"], transport =>
    transport.call("server.updateSettings", { patch: { worktreesDirectory: directory } }));
  await setWorktreesDirectory(outside);
  await assert.rejects(launchWorktree("denied"), /outside|escapes/);
  assert.deepEqual(readdirSync(outside), []);
  assert.ok(!(await refs()).some(ref => ref.name === "denied"));
  const sibling = join(projects, "Field Guide");
  execFileSync("git", ["clone", "-q", "--no-local", project, sibling]);
  await supervisor.withOwnerEngineTransport(["orchestration:read", "orchestration:operate"], transport =>
    transport.call("projects.mutate", { type: "project.update", projectId, commandId: randomUUID(),
      trackFolders: [{ name: basename(sibling), path: sibling }] }));

  await t.test("rejects a task-folder parent outside the roots before allocating a checkout", async () => {
    // The single-repository parent is explicitly allowed. The parent for these
    // sibling repositories is a different child of the same configured directory.
    await setWorktreesDirectory(partialDestination);
    await assert.rejects(launchWorktree("denied-anchor"), { code: "workspace_path_outside_roots" });
    assert.deepEqual(readdirSync(partialDestination), [basename(project)]);
    assert.deepEqual(readdirSync(permittedParent), []);
    for (const repo of [project, sibling]) {
      assert.equal(execFileSync("git", ["-C", repo, "branch", "--list", "denied-anchor"], { encoding: "utf8" }), "");
    }
  });

  const destination = join(projects, ".commonswarm-worktrees");
  await setWorktreesDirectory(destination);
  const launched = await launchWorktree("review/cold-restart");
  const deadline = Date.now() + 10_000;
  let worktree: string | undefined;
  while (!worktree && Date.now() < deadline) {
    const projection = await command("orchestration.read", {
      method: "orchestration.getThreadProjection", params: { threadId: launched.thread_id },
    });
    worktree = (projection.result as { thread: { worktreePath?: string } }).thread.worktreePath;
    if (!worktree) await new Promise(done => setTimeout(done, 100));
  }
  assert.ok(worktree);
  const taskRoot = dirname(worktree);
  await t.test("allocates the multi-repository checkout under the shared anchor basename", () => {
    assert.equal(dirname(taskRoot), join(destination, basename(projects)));
    for (const repo of [project, sibling]) {
      assert.equal(execFileSync("git", ["-C", join(taskRoot, basename(repo)), "branch", "--show-current"],
        { encoding: "utf8" }).trim(), "review/cold-restart");
    }
  });
  const capture = async (status: Awaited<ReturnType<DesktopHost["getAuthorizedLocalHostStatus"]>>) => {
    const out = process.env.CS_TEST_PROJECT_SCREENSHOTS;
    const executable = process.env.CS_TEST_ELECTRON;
    if (out && executable) {
      const { captureLocalProjects } = await import("./support/project-screenshots.ts");
      await captureLocalProjects({ root, out, executable, projectId, threadId: launched.thread_id, projectRoot: project, status, refs,
        read: action => supervisor.withOwnerEngineTransport(["orchestration:read"], action) });
    }
  };
  await capture(await host.getAuthorizedLocalHostStatus(context));
  const close = (generation: number) => host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CLOSE_PROJECT, { senderFrame: frame },
    { context, deviceId, deviceGeneration: generation, projectId });
  assert.equal((await close(deviceGeneration + 1)).ok, false);
  assert.equal((await close(deviceGeneration)).ok, true);
  assert.ok((await list()).find(p => p.id === projectId)?.archivedAt);
  client.close();
  const stopped = await supervisor.stop();
  await capture(stopped);
  assert.equal(localHostDiagnostic(stopped), "The local host is stopped.");
  assert.equal((await pick()).ok, false);
  const reconnected = await setupEmbeddedLocalHost({
    embeddedHost: supervisor, userId: USER_ID, apiUrl: config.apiUrl, pairDesktop: true,
    assertCurrent: () => assert.ok(host.accounts.pinContext()?.isCurrent(WORKSPACE_ID)),
    confirmAction: async () => true,
    transport: {
      command: async () => { throw new Error("Reconnect attempted a second enrollment."); },
      read: async () => ({ devices: [{ device_id: deviceId, device_generation: deviceGeneration,
        owner_user_id: USER_ID, identity_pubkey_ed25519: identityPubEd25519, label: "This Mac" }] }),
    },
  });
  assert.equal(reconnected.status.state, "running");
  assert.equal((await host.getAuthorizedLocalHostStatus(context)).installationKey?.keyId, key.keyId);
  assert.ok((await list()).find(p => p.id === projectId)?.archivedAt);
  assert.deepEqual(await pick(), opened);
  assert.equal((await list()).find(p => p.id === projectId)?.archivedAt, null);
  const persisted = await supervisor.withOwnerEngineTransport(["orchestration:read"], transport =>
    transport.call<{ thread: { worktreePath: string } }>("orchestration.getThreadProjection", { threadId: launched.thread_id }));
  assert.equal(persisted.thread.worktreePath, worktree);
  assert.equal(execFileSync("git", ["-C", worktree, "branch", "--show-current"], { encoding: "utf8" }).trim(), "review/cold-restart");
});
