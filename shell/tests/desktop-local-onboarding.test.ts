// Unattended enrollment witnesses live in their own file and run with this one.
import "./desktop-auto-enroll.test.ts";
import { createServer } from "node:http";
import { BrokerIpcClient } from "../../src/host/broker/ipc.ts";
import { normalizeHostVcsRefs } from "../packages/session-client/src/orchestration-v2-projection.ts";
import { execFileSync } from "node:child_process";
import { InstallationControlKeys } from "../apps/desktop/src/installation-control-key.ts";
import { EncryptedDesktopCredentialStore } from "../apps/desktop/src/credential-vault.ts";
import { ensureHostStateDir, writeHostIdentityFile, writeHostEnrollmentFile } from "../../src/host/cli/state.ts";
import { sanitizeLocalProviderSummary } from "../../src/host/engine-adapter/local-provider-auth.ts";
import { readLocalEngineProjects } from "../../src/host/engine-adapter/local-project.ts";
import { localHostDiagnostic } from "../apps/web/src/agents/desktop-onboarding.ts";
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync } from "node:fs";
import { createRequire } from "node:module";
import { classifyNativeProviderReadiness } from "../packages/contracts/src/index.ts";
import { ServerProvider } from "../packages/upstream-orchestration/src/generated/contracts/server.ts";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { test } from "node:test";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_IPC_CHANNELS,
} from "../apps/desktop/src/constants.ts";
import { stripSecretsFromIpcResponse } from "../apps/desktop/src/ipc-guard.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { grantColdStartClearance } from "../apps/desktop/src/hosting-choice.ts";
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
import { HostBroker, HostBrokerError } from "../../src/host/broker/broker.ts";
import { EngineAdapter, type EngineTransport } from "../../src/host/engine-adapter/client.ts";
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

test("launchNativeLocalAgent launches a real native engine thread, binds inbox mode, and reuses journaled thread across retries", async (t) => {
  const root = makePrivateTempDir("cs-onb-native-thread-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const stateDir = join(root, "host-state");
  mkdirSync(stateDir, { recursive: true });
  const projectDir = join(root, "project");
  mkdirSync(projectDir, { recursive: true });

  const hostId = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const ownerAuthToken = randomBytes(32).toString("hex");
  const createdPrincipalId = randomUUID();
  const engineProjectId = "proj-native-1";
  let capturedEngineThreadId = "";
  let capturedEngineCommandId = "";
  const cloudCommands: Array<Record<string, unknown>> = [];
  const brokerBindings: Array<Record<string, unknown>> = [];
  let launchEngineCalls = 0;
  let failLocalBindOnce = true;

  const fakeSupervisor = {
    stateDir,
    getVerifiedOwnerSocketPath: () => "/tmp/verified-owner.sock",
    getOwnerAuthToken: () => ownerAuthToken,
  } as unknown as EmbeddedHostSupervisor;

  const transport: OnboardingCommandPort = {
    command: async ({ command }) => {
      cloudCommands.push({ ...command });
      if (command.kind === "create_agent_principal") {
        return { status: "accepted", ok: true, principal: { principal_id: createdPrincipalId } };
      }
      if (command.kind === "bind_agent_thread") {
        return { status: "accepted", ok: true, binding: { binding_id: command.binding_id, binding_epoch: 1 } };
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
    addOrUpdateBinding: async (_sock, _token, binding) => {
      if (failLocalBindOnce) {
        failLocalBindOnce = false;
        throw new Error("transient_local_bind_failure");
      }
      brokerBindings.push(binding as unknown as Record<string, unknown>);
      return binding;
    },
  };

  let reconcileEngineCalls = 0;
  const opId = randomUUID();
  const launchEngineThread = async (input: {
    readonly operationId: string;
    readonly engineLaunchCommandId: string;
    readonly engineThreadId: string;
    readonly existingThreadId?: string;
    readonly expectedProjectId?: string;
    readonly name: string;
    readonly provider: string;
    readonly cwd: string;
    readonly effort?: string;
  }) => {
    if (input.existingThreadId) {
      reconcileEngineCalls += 1;
      assert.equal(input.existingThreadId, capturedEngineThreadId);
      assert.equal(input.expectedProjectId, engineProjectId);
    } else {
      launchEngineCalls += 1;
      capturedEngineCommandId = input.engineLaunchCommandId;
      capturedEngineThreadId = input.engineThreadId;
    }
    assert.equal(input.operationId, opId);
    assert.match(input.engineLaunchCommandId, /^[0-9a-f-]{36}$/i);
    assert.match(input.engineThreadId, /^[0-9a-f-]{36}$/i);
    assert.equal(input.name, "Native Coder");
    assert.equal(input.provider, "codex");
    assert.equal(input.effort, "high");
    return {
      projectId: engineProjectId,
      threadId: input.engineThreadId,
      workspaceRoot: input.cwd,
      runtimeMode: "auto" as const,
    };
  };

  // First attempt fails on local broker bind after launching the engine thread and binding cloud.
  await assert.rejects(
    () =>
      launchNativeLocalAgent({
        confirmAction: async () => true,
        operationId: opId,
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        name: "Native Coder",
        provider: "codex",
        effort: "high",
        cwd: projectDir,
        embeddedHost: fakeSupervisor,
        transport,
        assertCurrent: () => undefined,
        brokerIpc,
        launchEngineThread,
      }),
    /transient_local_bind_failure/,
  );
  assert.equal(launchEngineCalls, 1);

  // Retry resumes from journal, revalidating the committed engine thread without creating a second thread or cloud seat.
  const launched = await launchNativeLocalAgent({
    confirmAction: async () => true,
    operationId: opId,
    userId: USER_ID,
    workspaceId: WORKSPACE_ID,
    name: "Native Coder",
    provider: "codex",
    effort: "high",
    cwd: projectDir,
    embeddedHost: fakeSupervisor,
    transport,
    assertCurrent: () => undefined,
    brokerIpc,
    launchEngineThread,
  });

  assert.equal(launchEngineCalls, 1);
  assert.ok(reconcileEngineCalls >= 1, "retry must reconcile existing engine thread against live policy");
  assert.ok(capturedEngineCommandId.length > 0);
  assert.equal(launched.projectId, engineProjectId);
  assert.equal(launched.engineThreadId, capturedEngineThreadId);
  assert.equal(launched.workspaceRoot, projectDir);

  const cloudBind = cloudCommands.find((c) => c.kind === "bind_agent_thread");
  assert.ok(cloudBind);
  assert.equal(cloudBind.wake_thread_mode, "inbox");
  assert.equal(cloudBind.engine_project_id, engineProjectId);
  assert.equal(cloudBind.engine_thread_id, capturedEngineThreadId);

  assert.equal(brokerBindings.length, 1);
  assert.equal(brokerBindings[0]?.engine_project_id, engineProjectId);
  assert.equal(brokerBindings[0]?.engine_thread_id, capturedEngineThreadId);
  assert.equal(brokerBindings[0]?.owner_launch_runtime_mode, "auto");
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
  const apiUrl = `http://127.0.0.1:${address.port}`;
  // The supervisor requires a live confirmation for this fixture's enrolled identity.
  grantColdStartClearance(stateDir, {
    apiUrl, ownerUserId: USER_ID, deviceId: identity.deviceId, deviceGeneration: identity.deviceGeneration,
    identityPubEd25519: identity.identityPubEd25519, secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPubSig: identity.secretBoxPubSig,
  });
  const supervisor = new EmbeddedHostSupervisor({ stateDir, appVersion: "0.3.6", apiUrl,
    engineDir: process.env.CS_TEST_ENGINE_DIR, expectedEngineCommit: "bf1adc825c4bb49a94a6bd0abcabc8e58073b8d5",
    workerEntryPath: join(import.meta.dirname, "../../dist/host/cli/embedded-worker.js"),
    runAsNode: false, nodeExecPath: process.execPath, userHome: root, env: { PATH: process.env.PATH } });
  const frame = { url: DESKTOP_APP_ORIGIN + "/" };
  const safeStorage = { isEncryptionAvailable: () => true, encryptString: (s: string) => Buffer.from(s), decryptString: (b: Buffer) => b.toString() };
  let selected = outside;
  const host = new DesktopHost({ config, dataDir, safeStorage, platform: "darwin", getMainFrame: () => frame,
    embeddedHost: supervisor, autoStartEmbeddedHost: false, openExternal: () => {}, pickProjectDirectory: async () => selected });
  t.after(async () => { await host.destroy(); rmSync(root, { recursive: true, force: true }); });
  const first = await supervisor.start();
  assert.equal(first.state, "running", first.errorMessage ?? first.errorCode ?? "Host did not start.");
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
  const close = (generation: number) => host.handleIpc(DESKTOP_IPC_CHANNELS.HOST_CLOSE_PROJECT, { senderFrame: frame },
    { context, deviceId, deviceGeneration: generation, projectId });
  assert.equal((await close(deviceGeneration + 1)).ok, false);
  assert.equal((await close(deviceGeneration)).ok, true);
  assert.ok((await list()).find(p => p.id === projectId)?.archivedAt);
  client.close();
  const stopped = await supervisor.stop();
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

const upstreamRequire = createRequire(new URL("../packages/upstream-orchestration/package.json", import.meta.url));
const { decodeUnknownSync } = await import(upstreamRequire.resolve("effect/Schema"));
const decodeProvider = decodeUnknownSync(ServerProvider, { onExcessProperty: "error" });
const firstModel = { slug: "first", name: "First", aliases: ["alias"], isCustom: false, capabilities: null };
const defaultModel = { slug: "preferred", name: "Preferred", isDefault: true, isCustom: false, capabilities: null };

function providerRow(overrides: Record<string, unknown> = {}): ServerProvider {
  return decodeProvider({
    instanceId: "codex", driver: "codex", enabled: true, installed: true, version: null,
    status: "ready", auth: { status: "authenticated" }, checkedAt: new Date().toISOString(),
    models: [firstModel, defaultModel], ...overrides,
  });
}

test("native readiness survives provider summary sanitization and IPC", () => {
  const check = (row: ServerProvider) => {
    const classify = (value: unknown) =>
      classifyNativeProviderReadiness(value, row.instanceId, undefined, Number.NEGATIVE_INFINITY);
    const summary = sanitizeLocalProviderSummary(row, { config: {} });
    assert.ok(summary);
    assert.equal(Object.hasOwn(summary, "availability"), row.availability !== undefined);
    assert.equal(summary.availability, row.availability);
    const ipc = JSON.parse(JSON.stringify(stripSecretsFromIpcResponse({ providers: [summary] })));
    const verdict = classify(row);
    assert.deepEqual(classify(ipc.providers[0]), verdict);
    return verdict;
  };
  const ready = { ready: true, model: "preferred" };
  assert.deepEqual(check(providerRow({ availability: "available" })), ready);
  assert.deepEqual(check(providerRow({ instanceId: "claudeAgent", driver: "claudeAgent" })), ready);
  for (const [overrides, reason] of [
    [{ enabled: false }, "disabled"], [{ installed: false }, "not_installed"],
    [{ availability: "unavailable" }, "unavailable"],
    [{ status: "warning" }, "unhealthy"], [{ status: "error" }, "unhealthy"],
    [{ auth: { status: "unauthenticated" } }, "signed_out"],
    [{ auth: { status: "unknown" } }, "sign_in_unknown"],
    [{ models: [] }, "no_model"], [{ checkedAt: "invalid" }, "stale_check"],
  ] as const) {
    assert.deepEqual(check(providerRow(overrides)), { ready: false, reason });
  }

  // A provider can list its default after the 128 models shown in Settings.
  const models = Array.from({ length: 128 }, (_, i) => ({ ...firstModel, slug: `model-${i}` }));
  const large = providerRow({ models: [...models, defaultModel] });
  assert.deepEqual(check(large), ready);
  assert.equal(sanitizeLocalProviderSummary(large, {})?.models.length, 128);
});

test("provider summaries omit invalid availability and send only canonical check timestamps", () => {
  const row = providerRow();
  const checkedAt = "2026-01-01".padEnd(64);
  const expected = new Date(Date.parse(checkedAt)).toISOString();
  assert.equal(sanitizeLocalProviderSummary({ ...row, checkedAt }, {})?.checkedAt, expected);
  // Date.parse accepts these, so the engine's own text must never be forwarded.
  for (const value of [
    "private@example.com 1 Jan 2026",
    "/private/bin/x 2026",
    "1 Jan 2026 (private@example.com)",
    "1 Jan 2026\u0007",
  ]) {
    const sent = sanitizeLocalProviderSummary({ ...row, checkedAt: value }, {})?.checkedAt;
    assert.equal(sent, new Date(Date.parse(value)).toISOString());
    assert.doesNotMatch(String(sent), /private|example|bin|\u0007/);
  }
  for (const value of [undefined, null, 0, "invalid", checkedAt + " "]) {
    const summary = sanitizeLocalProviderSummary({ ...row, availability: value, checkedAt: value }, {});
    assert.ok(summary);
    assert.equal(Object.hasOwn(summary, "availability"), false);
    assert.equal(summary.checkedAt, null);
  }
});

test("native readiness checks both IDs, health, authentication, freshness and listed models", () => {
  const start = Date.parse("2026-01-01T00:00:00.000Z");
  const check = (overrides: Record<string, unknown>, model?: string) =>
    classifyNativeProviderReadiness(providerRow({ checkedAt: new Date(start).toISOString(), ...overrides }), "codex", model, start);
  for (const [row, reason] of [
    [{ instanceId: "other" }, "missing"], [{ driver: "claudeAgent" }, "missing"],
    [{ enabled: false }, "disabled"], [{ installed: false }, "not_installed"],
    [{ availability: "unavailable" }, "unavailable"], [{ status: "warning" }, "unhealthy"],
    [{ status: "error" }, "unhealthy"], [{ status: "disabled" }, "unhealthy"],
    [{ auth: { status: "unauthenticated" } }, "signed_out"], [{ auth: { status: "unknown" } }, "sign_in_unknown"],
    [{ checkedAt: new Date(start - 1).toISOString() }, "stale_check"], [{ checkedAt: "invalid" }, "stale_check"],
    [{ models: [] }, "no_model"],
  ] as const) {
    assert.deepEqual(check(row), { ready: false, reason });
  }
  assert.deepEqual(classifyNativeProviderReadiness(null, "codex", undefined, start), { ready: false, reason: "missing" });
  assert.deepEqual(check({}, "absent"), { ready: false, reason: "model_unavailable" });
  assert.deepEqual(check({ availability: "available" }), { ready: true, model: "preferred" });
  assert.deepEqual(check({ models: [firstModel] }), { ready: true, model: "first" });
  assert.deepEqual(check({}, "first"), { ready: true, model: "first" });
  assert.deepEqual(check({}, "alias"), { ready: true, model: "first" });
});

test("DesktopHost HOST_LAUNCH_NATIVE_AGENT revalidates live context/boot/policy right before dispatch and reconciles lost-reply retries without duplicating engine threads", async (t) => {
  const root = makePrivateTempDir("cs-launch-reval-");
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const stateDir = join(root, "host-state");
  const paths = ensureHostStateDir(stateDir);
  const projectDir = join(root, "project");
  mkdirSync(projectDir, { recursive: true });

  const hostId = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const ownerAuthToken = randomBytes(32).toString("hex");
  const projectId = randomUUID();
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/`, top: null as unknown };
  mainFrame.top = mainFrame;

  const writePolicy = (overrides: {
    max_runtime_mode?: "approval-required" | "auto" | "full-access";
    allowed_providers?: string[];
  } = {}) => {
    const base = createDefaultHostPolicy({ allowedWorkspaceRoots: [projectDir] });
    writePrivateBrokerJsonSync(paths.policyPath, {
      ...base,
      max_runtime_mode: overrides.max_runtime_mode ?? "full-access",
      allowed_providers: overrides.allowed_providers ?? ["codex"],
    });
  };
  writePolicy({ max_runtime_mode: "full-access", allowed_providers: ["codex"] });

  const makeHarness = (opts: {
    dataDir: string;
    engineThreads: Array<{ id: string; projectId: string; runtimeMode?: string }>;
    launchCalls: Array<Record<string, unknown>>;
    cloudSeats: Array<Record<string, unknown>>;
    cloudBinds: Array<Record<string, unknown>>;
    brokerBindings: Array<Record<string, unknown>>;
    onGetConfig?: () => Promise<void>;
    providers?: () => readonly ServerProvider[];
    onConfirm?: () => void;
    onRefresh?: (params: unknown) => void;
    events?: string[];
    projectOff?: boolean;
    pooled?: boolean;
    onCreateCloudSeat?: () => Promise<void>;
    onBrokerGetStatus?: (callIndex: number) => Promise<void>;
    failAfterEngineCommit?: () => boolean;
    failCloudSeat?: () => boolean;
    failLocalBind?: () => boolean;
    getLeaseGeneration?: () => number;
    extraProjects?: Array<{ id: string; workspaceRoot: string }>;
  }) => {
    const fakeEmbeddedHost = {
      stateDir,
      getStatus: () =>
        Object.freeze({
          mode: "embedded" as const,
          state: "running" as const,
          engineBundled: true,
          bundledEngineSha256: "a".repeat(64),
          appVersion: "0.3.41",
          deviceId: hostId.deviceId,
          deviceGeneration: 1,
          ownerUserId: USER_ID,
          engineReady: true,
          brokerReady: true,
          relayReady: true,
          upgradeApplied: false,
          errorCode: null,
          errorMessage: null,
        }),
      getVerifiedOwnerSocketPath: () => join(stateDir, "owner.sock"),
      getOwnerAuthToken: () => ownerAuthToken,
      getStockEngineLease: () =>
        Object.freeze({
          port: 49_999,
          readinessSecret: "secret",
          token: "tok",
          expiresAt: Date.now() + 60_000,
          generation: opts.getLeaseGeneration ? opts.getLeaseGeneration() : 1,
          engineEnvironmentId: "env-local-1",
        }),
      withOwnerEngineTransport: async <T>(
        _scopes: readonly string[],
        action: (transport: EngineTransport) => Promise<T>,
      ): Promise<T> => {
        const fakeEngineTransport: EngineTransport = {
          call: async <R>(method: string, params?: Record<string, unknown>): Promise<R> => {
            opts.events?.push(method);
            if (method === "server.refreshProviders") {
              opts.onRefresh?.(params);
              return {} as R;
            }
            if (method === "server.getSettings") {
              return {
                projectSettingsOverrides: opts.projectOff ? { [projectId]: { providerInstances: { codex: { enabled: false } } } } : {},
                providerInstances: { codex: { enabled: true } },
              } as R;
            }
            if (method === "server.updateSettings") {
              return {} as R;
            }
            if (method === "server.getConfig") {
              await opts.onGetConfig?.();
              return {
                providers: opts.providers?.() ?? [providerRow()],
              } as R;
            }
            if (method === "orchestration.launchThread") {
              const record = { ...(params ?? {}) };
              opts.launchCalls.push(record);
              const tid = String(record.threadId ?? randomUUID());
              if (!opts.engineThreads.some((thread) => thread.id === tid)) {
                opts.engineThreads.push({
                  id: tid,
                  projectId: String(record.projectId),
                  runtimeMode: String(record.runtimeMode ?? "auto"),
                });
              }
              if (opts.failAfterEngineCommit?.()) {
                throw new Error("simulated_lost_reply_after_engine_commit");
              }
              return { threadId: tid } as R;
            }
            throw new Error(`Unexpected engine RPC: ${method}`);
          },
          subscribe: async (_method, _params, handlers) => {
            opts.events?.push("shell");
            queueMicrotask(() => {
              handlers.onItem({
                kind: "snapshot",
                snapshot: {
                  projects: [{ id: projectId, workspaceRoot: projectDir, archivedAt: null },
                    ...(opts.extraProjects ?? []).map((project) => ({ ...project, archivedAt: null }))],
                  threads: opts.engineThreads.map((thread) => ({ ...thread })),
                },
              });
            });
            return async () => {};
          },
          close: async () => {},
        };
        return await action(fakeEngineTransport);
      },
      onStatusChanged: () => () => {},
      stop: async () => {},
    } as unknown as EmbeddedHostSupervisor;

    if (opts.pooled) {
      fakeEmbeddedHost.openLocalOwnerEngineTransport = async () => {
        opts.events?.push("open");
        return fakeEmbeddedHost.withOwnerEngineTransport([], async (transport) => ({ transport, close: async () => {} }));
      };
    }

    let brokerStatusCalls = 0;
    const fakeBrokerIpc: BrokerOwnerIpcPort = {
      getStatus: async () => {
        brokerStatusCalls += 1;
        await opts.onBrokerGetStatus?.(brokerStatusCalls);
        return {
          device_id: hostId.deviceId,
          device_generation: 1,
          owner_user_id: USER_ID,
          identity_pubkey_ed25519: hostId.identityPubEd25519,
          identity_sas: "0000:0000",
          policy: {} as never,
          bindings: [],
          trusted_control_keys: [],
        };
      },
      approveControlKey: async () => ({}) as never,
      addOrUpdateBinding: async (_sock, _token, binding) => {
        if (opts.failLocalBind?.()) {
          throw new Error("simulated_local_bind_failure");
        }
        opts.brokerBindings.push(binding as unknown as Record<string, unknown>);
        return binding;
      },
    };

    const createdPrincipalId = randomUUID();
    const fakeCloudTransport = {
      command: async (_pinned: unknown, input: { commandId: string; command: Record<string, unknown> }) => {
        opts.events?.push(String(input.command.kind));
        if (input.command.kind === "create_agent_principal") {
          await opts.onCreateCloudSeat?.();
          if (opts.failCloudSeat?.()) {
            throw new Error("simulated_cloud_seat_failure");
          }
          opts.cloudSeats.push({ commandId: input.commandId, ...input.command });
          return { status: "accepted", ok: true, principal: { principal_id: createdPrincipalId } };
        }
        if (input.command.kind === "bind_agent_thread") {
          opts.cloudBinds.push({ commandId: input.commandId, ...input.command });
          return {
            status: "accepted",
            ok: true,
            binding: { binding_id: input.command.binding_id, binding_epoch: 1 },
          };
        }
        if (input.command.kind === "create_and_bind_agent_thread") {
          const err = new Error("unknown command kind") as Error & { status?: number; code?: string };
          err.status = 400;
          err.code = "invalid_request";
          throw err;
        }
        throw new Error(`Unexpected cloud command: ${String(input.command.kind)}`);
      },
      read: async () => ({}),
    };

    const host = new DesktopHost({
      config: { apiUrl: "https://api.commonswarm.com", anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" },
      safeStorage: {
        isEncryptionAvailable: () => true,
        encryptString: (s: string) => Buffer.from(s, "utf8"),
        decryptString: (b: Buffer) => b.toString("utf8"),
      },
      dataDir: opts.dataDir,
      platform: "darwin",
      getMainFrame: () => mainFrame as never,
      openExternal: () => undefined,
      embeddedHost: fakeEmbeddedHost,
      autoStartEmbeddedHost: false,
      onboardingBrokerIpc: fakeBrokerIpc,
      confirmLocalHostAction: async () => {
        opts.events?.push("confirm");
        opts.onConfirm?.();
        return true;
      },
      transport: fakeCloudTransport as never,
    });
    return host;
  };

  const prepareLaunch = async (options: Pick<Parameters<typeof makeHarness>[0],
    "providers" | "onConfirm" | "onRefresh" | "onGetConfig" | "projectOff" | "pooled">) => {
    const events: string[] = [];
    const writes = {
      engineThreads: [] as Array<{ id: string; projectId: string; runtimeMode?: string }>,
      launchCalls: [] as Array<Record<string, unknown>>,
      cloudSeats: [] as Array<Record<string, unknown>>,
      cloudBinds: [] as Array<Record<string, unknown>>,
      brokerBindings: [] as Array<Record<string, unknown>>,
    };
    const host = makeHarness({ dataDir: join(root, randomUUID()), events, ...writes, ...options });
    await host.accounts.commitSignedInSession({
      accessToken: "tok-a", refreshToken: "ref-a", expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner" },
    });
    host.accounts.setActiveWorkspace(WORKSPACE_ID);
    const { activeAccount, viewGeneration } = host.getAuthStateSnapshot();
    const launch = (provider = "codex", model?: string) => host.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT, { senderFrame: mainFrame } as never,
      {
        context: { loginId: activeAccount!.loginId, viewGeneration, workspaceId: WORKSPACE_ID },
        workspaceId: WORKSPACE_ID, name: "Builder", provider, cwd: projectDir, ...(model ? { model } : {}),
      },
    );
    return { launch, events, writes };
  };

  const probeEvents = ["confirm", "shell", "server.refreshProviders", "server.getConfig"];
  const signedOut = { auth: { status: "unauthenticated", email: "private@example.com" }, message: "/private/provider" };
  for (const [reason, overrides, model] of [
    ["signed_out", signedOut],
    ["sign_in_unknown", { auth: { status: "unknown" } }],
    ["missing", { instanceId: "other" }],
    ["missing", { driver: "claudeAgent" }],
    ["no_model", { models: [] }],
    ["model_unavailable", {}, "not-listed"],
    ["disabled", { enabled: false }],
    ["not_installed", { installed: false }],
    ["unhealthy", { status: "error" }],
    ["unavailable", { availability: "unavailable", unavailableReason: "private@example.com" }],
  ] as const) {
    await t.test(`refuses ${reason} before settings, launch or binding (${model ?? Object.keys(overrides).join(",")})`, async () => {
      const { launch, events, writes } = await prepareLaunch({ providers: () => [providerRow(overrides)] });
      const result = await launch("codex", model);
      assert.ok(!result.ok);
      assert.equal(result.error.code, "provider_not_ready");
      assert.equal(result.error.reason, reason);
      assert.match(result.error.message, /Codex/);
      assert.doesNotMatch(result.error.message, /private|example\.com/);
      assert.deepEqual(events, probeEvents);
      for (const calls of Object.values(writes)) assert.deepEqual(calls, []);
    });
  }

  await t.test("refuses cached success preserved by the engine after a failed refresh", async () => {
    // ProviderRegistry recovers the failure by returning its previous snapshot.
    const cached = providerRow({ checkedAt: new Date(Date.now() - 1_000).toISOString() });
    const { launch, events } = await prepareLaunch({ providers: () => [cached] });
    const result = await launch();
    assert.ok(!result.ok);
    assert.equal(result.error.reason, "stale_check");
    assert.deepEqual(events, probeEvents);
  });

  await t.test("sign-out during confirmation is observed before launch", async () => {
    let confirmed = false;
    const { launch, events } = await prepareLaunch({
      onConfirm: () => { confirmed = true; },
      providers: () => [providerRow(confirmed ? signedOut : {})],
    });
    assert.deepEqual(await launch(), { ok: false, error: {
      code: "provider_not_ready", reason: "signed_out", message: "Sign in to Codex in Settings → Local providers.",
    } });
    assert.deepEqual(events, probeEvents);
  });

  for (const method of ["onRefresh", "onGetConfig"] as const) {
    await t.test(`a failed ${method} never exposes the engine error`, async () => {
      const { launch, events } = await prepareLaunch({
        [method]: () => { throw new Error("/private/provider private@example.com"); },
      });
      assert.deepEqual(await launch(), { ok: false, error: {
        code: "provider_not_ready", reason: "stale_check", message: "Try again to confirm Codex is ready.",
      } });
      assert.deepEqual(events, method === "onRefresh" ? probeEvents.slice(0, -1) : probeEvents);
    });
  }

  await t.test("project provider explicitly off stays off", async () => {
    const { launch, events } = await prepareLaunch({ projectOff: true });
    const result = await launch();
    assert.ok(!result.ok);
    assert.match(result.error.message, /disabled for this project/);
    assert.deepEqual(events, [...probeEvents, "server.getSettings"]);
  });

  writePolicy({ allowed_providers: ["codex", "claudeAgent"] });
  for (const provider of ["codex", "claudeAgent"]) {
    await t.test(`ready ${provider} uses its listed model and a warm second launch rechecks sign-in`, async () => {
      const refreshes: unknown[] = [];
      let ready = true;
      const { launch, events, writes } = await prepareLaunch({
        pooled: true,
        onRefresh: (params) => refreshes.push(params),
        providers: () => [
          providerRow({ instanceId: "another", driver: provider }),
          providerRow({ instanceId: provider, driver: provider, ...(ready ? {} : signedOut) }),
        ],
      });
      const result = await launch(provider, provider === "codex" ? undefined : "alias");
      assert.ok(result.ok, JSON.stringify(result));
      assert.deepEqual(writes.launchCalls[0]?.modelSelection, { instanceId: provider, model: provider === "codex" ? "preferred" : "first" });
      assert.deepEqual(refreshes, [{ instanceId: provider }]);
      assert.equal(events.filter((event) => event === "open").length, 1);
      events.length = 0;
      ready = false;
      const label = provider === "codex" ? "Codex" : "Claude Code";
      assert.deepEqual(await launch(provider), { ok: false, error: {
        code: "provider_not_ready", reason: "signed_out", message: `Sign in to ${label} in Settings → Local providers.`,
      } });
      assert.deepEqual(events, probeEvents);
      assert.deepEqual(refreshes, [{ instanceId: provider }, { instanceId: provider }]);
      for (const calls of Object.values(writes)) assert.equal(calls.length, 1);
    });
  }
  writePolicy();

  // 1. Account switch while server.getConfig is awaiting -> ZERO engine launches.
  {
    const engineThreads: Array<{ id: string; projectId: string; runtimeMode?: string }> = [];
    const launchCalls: Array<Record<string, unknown>> = [];
    let releaseConfig!: () => void;
    let reachedConfig!: () => void;
    const configReached = new Promise<void>((r) => { reachedConfig = r; });
    const configGate = new Promise<void>((r) => { releaseConfig = r; });

    const host = makeHarness({
      dataDir: join(root, "desktop-switch"),
      engineThreads,
      launchCalls,
      cloudSeats: [],
      cloudBinds: [],
      brokerBindings: [],
      onGetConfig: async () => {
        reachedConfig();
        await configGate;
      },
    });
    await host.accounts.commitSignedInSession({
      accessToken: "tok-a",
      refreshToken: "ref-a",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
    });
    host.accounts.setActiveWorkspace(WORKSPACE_ID);
    const snap = host.getAuthStateSnapshot();
    const claim = {
      loginId: snap.activeAccount!.loginId,
      workspaceId: WORKSPACE_ID,
      viewGeneration: snap.viewGeneration,
    };

    const pending = host.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      { context: claim, workspaceId: WORKSPACE_ID, name: "Switch Race", provider: "codex", cwd: projectDir },
    );
    await configReached;
    // Switch active account while server.getConfig is still in flight.
    await host.accounts.commitSignedInSession({
      accessToken: "tok-b",
      refreshToken: "ref-b",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: OTHER_USER_ID, email: "other@example.com", label: "Owner B" },
    });
    releaseConfig();

    const res = await pending;
    assert.equal(res.ok, false);
    assert.equal(launchCalls.length, 0, "account switch during getConfig must produce zero engine launches");
    assert.equal(engineThreads.length, 0);
  }

  // 2. Policy ceiling tightened during delayed server.getConfig -> ZERO above-ceiling launch.
  {
    writePolicy({ max_runtime_mode: "full-access", allowed_providers: ["codex"] });
    const engineThreads: Array<{ id: string; projectId: string; runtimeMode?: string }> = [];
    const launchCalls: Array<Record<string, unknown>> = [];
    const brokerBindings: Array<Record<string, unknown>> = [];
    let releaseConfig!: () => void;
    let reachedConfig!: () => void;
    const configReached = new Promise<void>((r) => { reachedConfig = r; });
    const configGate = new Promise<void>((r) => { releaseConfig = r; });

    const host = makeHarness({
      dataDir: join(root, "desktop-policy"),
      engineThreads,
      launchCalls,
      cloudSeats: [],
      cloudBinds: [],
      brokerBindings,
      onGetConfig: async () => {
        reachedConfig();
        await configGate;
      },
    });
    await host.accounts.commitSignedInSession({
      accessToken: "tok-a",
      refreshToken: "ref-a",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
    });
    host.accounts.setActiveWorkspace(WORKSPACE_ID);
    const snap = host.getAuthStateSnapshot();
    const claim = {
      loginId: snap.activeAccount!.loginId,
      workspaceId: WORKSPACE_ID,
      viewGeneration: snap.viewGeneration,
    };

    const pending = host.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      {
        context: claim,
        workspaceId: WORKSPACE_ID,
        name: "Ceiling Race",
        provider: "codex",
        cwd: projectDir,
        runtimeMode: "full-access",
      },
    );
    await configReached;
    // Tighten live host policy ceiling while server.getConfig is in flight.
    writePolicy({ max_runtime_mode: "approval-required", allowed_providers: ["codex"] });
    releaseConfig();

    const res = await pending;
    assert.equal(res.ok, true);
    assert.equal(launchCalls.length, 1);
    assert.equal(
      launchCalls[0]?.runtimeMode,
      "approval-required",
      "launchThread must enforce the live policy ceiling re-read immediately before dispatch",
    );
    assert.equal(brokerBindings.length, 1);
    assert.equal(brokerBindings[0]?.owner_launch_runtime_mode, "approval-required");
  }

  // 3. Engine boot generation drift during delayed server.getConfig -> ZERO engine launches.
  {
    writePolicy({ max_runtime_mode: "auto", allowed_providers: ["codex"] });
    const engineThreads: Array<{ id: string; projectId: string; runtimeMode?: string }> = [];
    const launchCalls: Array<Record<string, unknown>> = [];
    let leaseGeneration = 1;
    let releaseConfig!: () => void;
    let reachedConfig!: () => void;
    const configReached = new Promise<void>((r) => { reachedConfig = r; });
    const configGate = new Promise<void>((r) => { releaseConfig = r; });

    const host = makeHarness({
      dataDir: join(root, "desktop-boot-drift"),
      engineThreads,
      launchCalls,
      cloudSeats: [],
      cloudBinds: [],
      brokerBindings: [],
      getLeaseGeneration: () => leaseGeneration,
      onGetConfig: async () => {
        reachedConfig();
        await configGate;
      },
    });
    await host.accounts.commitSignedInSession({
      accessToken: "tok-a",
      refreshToken: "ref-a",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
    });
    host.accounts.setActiveWorkspace(WORKSPACE_ID);
    const snap = host.getAuthStateSnapshot();
    const claim = {
      loginId: snap.activeAccount!.loginId,
      workspaceId: WORKSPACE_ID,
      viewGeneration: snap.viewGeneration,
    };

    const pending = host.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      { context: claim, workspaceId: WORKSPACE_ID, name: "Boot Drift", provider: "codex", cwd: projectDir },
    );
    await configReached;
    leaseGeneration = 2;
    releaseConfig();

    const res = await pending;
    assert.equal(res.ok, false);
    assert.equal(launchCalls.length, 0, "engine boot drift during getConfig must produce zero engine launches");
  }

  // 4. Lost reply after engine commit + Desktop restart for same operationId -> exactly 1 thread & 1 binding.
  {
    writePolicy({ max_runtime_mode: "auto", allowed_providers: ["codex"] });
    const engineThreads: Array<{ id: string; projectId: string; runtimeMode?: string }> = [];
    const launchCalls: Array<Record<string, unknown>> = [];
    const cloudSeats: Array<Record<string, unknown>> = [];
    const cloudBinds: Array<Record<string, unknown>> = [];
    const brokerBindings: Array<Record<string, unknown>> = [];
    const opId = randomUUID();
    let dropReplyOnce = true;

    const hostBeforeRestart = makeHarness({
      dataDir: join(root, "desktop-restart-1"),
      engineThreads,
      launchCalls,
      cloudSeats,
      cloudBinds,
      brokerBindings,
      failAfterEngineCommit: () => {
        if (dropReplyOnce) {
          dropReplyOnce = false;
          return true;
        }
        return false;
      },
    });
    await hostBeforeRestart.accounts.commitSignedInSession({
      accessToken: "tok-a",
      refreshToken: "ref-a",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
    });
    hostBeforeRestart.accounts.setActiveWorkspace(WORKSPACE_ID);
    const snap1 = hostBeforeRestart.getAuthStateSnapshot();
    const claim1 = {
      loginId: snap1.activeAccount!.loginId,
      workspaceId: WORKSPACE_ID,
      viewGeneration: snap1.viewGeneration,
    };

    const failedAttempt = await hostBeforeRestart.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      {
        context: claim1,
        operationId: opId,
        workspaceId: WORKSPACE_ID,
        name: "Crash Safe Coder",
        provider: "codex",
        cwd: projectDir,
      },
    );
    assert.equal(failedAttempt.ok, false);
    assert.equal(launchCalls.length, 1);
    assert.equal(engineThreads.length, 1);
    assert.equal(brokerBindings.length, 0);

    // Journal on disk must already hold the pre-dispatch stable engine launch identity.
    const journalPath = join(stateDir, "pending-native-launches.json");
    const journal = JSON.parse(readFileSync(journalPath, "utf8")) as Array<Record<string, unknown>>;
    const pendingRec = journal.find((entry) => entry.operation_id === opId);
    assert.ok(pendingRec, "pending launch journal must persist stable engine launch identity before dispatch");
    assert.equal(pendingRec.engine_launch_command_id, launchCalls[0]?.commandId);
    assert.equal(pendingRec.engine_launch_thread_id, launchCalls[0]?.threadId);
    assert.equal(pendingRec.engine_thread_id, undefined);

    // Simulate full Desktop restart with a fresh DesktopHost instance against the same stateDir & engine.
    const retryEvents: string[] = [];
    const hostAfterRestart = makeHarness({
      dataDir: join(root, "desktop-restart-2"),
      events: retryEvents,
      providers: () => [providerRow({ auth: { status: "unauthenticated" } })],
      engineThreads,
      launchCalls,
      cloudSeats,
      cloudBinds,
      brokerBindings,
    });
    await hostAfterRestart.accounts.commitSignedInSession({
      accessToken: "tok-a",
      refreshToken: "ref-a",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
    });
    hostAfterRestart.accounts.setActiveWorkspace(WORKSPACE_ID);
    const snap2 = hostAfterRestart.getAuthStateSnapshot();
    const claim2 = {
      loginId: snap2.activeAccount!.loginId,
      workspaceId: WORKSPACE_ID,
      viewGeneration: snap2.viewGeneration,
    };

    const retried = await hostAfterRestart.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      {
        context: claim2,
        operationId: opId,
        workspaceId: WORKSPACE_ID,
        name: "Crash Safe Coder",
        provider: "codex",
        cwd: projectDir,
      },
    );
    assert.deepEqual(retryEvents.filter((event) => event.startsWith("server.")), [], "lost reply must not re-probe");
    assert.equal(retried.ok, true);
    assert.equal(launchCalls.length, 1, "retry after lost reply must reconcile the committed engine thread without launching a duplicate");
    assert.equal(engineThreads.length, 1, "exactly one engine thread must exist");
    assert.equal(cloudSeats.length, 1, "exactly one agent seat must be created");
    assert.equal(cloudBinds.length, 1, "exactly one cloud binding must be created");
    assert.equal(brokerBindings.length, 1, "exactly one local broker binding must be created");
    if (retried.ok) {
      const data = retried.data as { engineThreadId?: string };
      assert.equal(data.engineThreadId, engineThreads[0]?.id);
    }
    assert.equal(brokerBindings[0]?.engine_thread_id, engineThreads[0]?.id);
  }

  // 5. Recovery point A (lost full-access launch reply before engine_thread_id was journaled)
  //    followed by host ceiling tightening to approval-required -> REFUSE with 0 bindings and 0 second launch.
  {
    writePolicy({ max_runtime_mode: "full-access", allowed_providers: ["codex"] });
    const opId = randomUUID();
    const engineThreads: Array<{ id: string; projectId: string; runtimeMode?: string }> = [];
    const launchCalls: Array<Record<string, unknown>> = [];
    const cloudSeats: Array<Record<string, unknown>> = [];
    const cloudBinds: Array<Record<string, unknown>> = [];
    const brokerBindings: Array<Record<string, unknown>> = [];
    let dropReplyOnce = true;

    const host1 = makeHarness({
      dataDir: join(root, "desktop-rec-a1"),
      engineThreads,
      launchCalls,
      cloudSeats,
      cloudBinds,
      brokerBindings,
      failAfterEngineCommit: () => {
        if (dropReplyOnce) {
          dropReplyOnce = false;
          return true;
        }
        return false;
      },
    });
    await host1.accounts.commitSignedInSession({
      accessToken: "tok-a",
      refreshToken: "ref-a",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
    });
    host1.accounts.setActiveWorkspace(WORKSPACE_ID);
    const snap1 = host1.getAuthStateSnapshot();
    const first = await host1.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      {
        context: { loginId: snap1.activeAccount!.loginId, workspaceId: WORKSPACE_ID, viewGeneration: snap1.viewGeneration },
        operationId: opId,
        workspaceId: WORKSPACE_ID,
        name: "Full Access Lost Reply",
        provider: "codex",
        cwd: projectDir,
        runtimeMode: "full-access",
      },
    );
    assert.equal(first.ok, false);
    assert.equal(launchCalls.length, 1);
    assert.equal(engineThreads.length, 1);
    assert.equal(engineThreads[0]?.runtimeMode, "full-access");
    assert.equal(cloudBinds.length, 0);
    assert.equal(brokerBindings.length, 0);

    // Tighten host policy ceiling to approval-required while the existing engine thread remains full-access.
    writePolicy({ max_runtime_mode: "approval-required", allowed_providers: ["codex"] });
    const host2 = makeHarness({
      dataDir: join(root, "desktop-rec-a2"),
      engineThreads,
      launchCalls,
      cloudSeats,
      cloudBinds,
      brokerBindings,
    });
    await host2.accounts.commitSignedInSession({
      accessToken: "tok-a",
      refreshToken: "ref-a",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
    });
    host2.accounts.setActiveWorkspace(WORKSPACE_ID);
    const snap2 = host2.getAuthStateSnapshot();
    const retried = await host2.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      {
        context: { loginId: snap2.activeAccount!.loginId, workspaceId: WORKSPACE_ID, viewGeneration: snap2.viewGeneration },
        operationId: opId,
        workspaceId: WORKSPACE_ID,
        name: "Full Access Lost Reply",
        provider: "codex",
        cwd: projectDir,
        runtimeMode: "full-access",
      },
    );
    assert.equal(retried.ok, false, "above-ceiling existing engine thread must not be bound on retry");
    assert.equal(launchCalls.length, 1, "must not dispatch a second engine launch");
    assert.equal(engineThreads.length, 1);
    assert.equal(cloudSeats.length, 0, "must fail before creating a cloud seat");
    assert.equal(cloudBinds.length, 0, "must create zero cloud bindings while engine is above ceiling");
    assert.equal(brokerBindings.length, 0, "must create zero broker bindings while engine is above ceiling");

    // Also verify missing/unknown engine runtimeMode fails closed (never substitutes requested/default mode).
    engineThreads[0] = { id: engineThreads[0]!.id, projectId: engineThreads[0]!.projectId };
    writePolicy({ max_runtime_mode: "full-access", allowed_providers: ["codex"] });
    const missingModeRetry = await host2.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      {
        context: { loginId: snap2.activeAccount!.loginId, workspaceId: WORKSPACE_ID, viewGeneration: snap2.viewGeneration },
        operationId: opId,
        workspaceId: WORKSPACE_ID,
        name: "Full Access Lost Reply",
        provider: "codex",
        cwd: projectDir,
        runtimeMode: "approval-required",
      },
    );
    assert.equal(missingModeRetry.ok, false, "missing engine runtimeMode must fail closed");
    assert.equal(launchCalls.length, 1);
    assert.equal(cloudBinds.length, 0);
    assert.equal(brokerBindings.length, 0);
  }

  // 6. Recovery point B (engine_thread_id ALREADY saved in journal, crashed before binding completed)
  //    followed by host ceiling tightening to approval-required -> REFUSE with 0 bindings and 0 second launch.
  for (const crashStage of ["before_cloud_seat", "before_local_bind"] as const) {
    writePolicy({ max_runtime_mode: "full-access", allowed_providers: ["codex"] });
    const opId = randomUUID();
    const engineThreads: Array<{ id: string; projectId: string; runtimeMode?: string }> = [];
    const launchCalls: Array<Record<string, unknown>> = [];
    const cloudSeats: Array<Record<string, unknown>> = [];
    const cloudBinds: Array<Record<string, unknown>> = [];
    const brokerBindings: Array<Record<string, unknown>> = [];
    let failOnce = true;

    const host1 = makeHarness({
      dataDir: join(root, `desktop-rec-b1-${crashStage}`),
      engineThreads,
      launchCalls,
      cloudSeats,
      cloudBinds,
      brokerBindings,
      failCloudSeat: () => {
        if (crashStage === "before_cloud_seat" && failOnce) {
          failOnce = false;
          return true;
        }
        return false;
      },
      failLocalBind: () => {
        if (crashStage === "before_local_bind" && failOnce) {
          failOnce = false;
          return true;
        }
        return false;
      },
    });
    await host1.accounts.commitSignedInSession({
      accessToken: "tok-a",
      refreshToken: "ref-a",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
    });
    host1.accounts.setActiveWorkspace(WORKSPACE_ID);
    const snap1 = host1.getAuthStateSnapshot();
    const first = await host1.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      {
        context: { loginId: snap1.activeAccount!.loginId, workspaceId: WORKSPACE_ID, viewGeneration: snap1.viewGeneration },
        operationId: opId,
        workspaceId: WORKSPACE_ID,
        name: `Journaled Full Access ${crashStage}`,
        provider: "codex",
        cwd: projectDir,
        runtimeMode: "full-access",
      },
    );
    assert.equal(first.ok, false);
    assert.equal(launchCalls.length, 1);
    assert.equal(engineThreads.length, 1);
    assert.equal(brokerBindings.length, 0);

    // Confirm engine_thread_id IS ALREADY persisted in the journal before restart.
    const journalPath = join(stateDir, "pending-native-launches.json");
    const journal = JSON.parse(readFileSync(journalPath, "utf8")) as Array<Record<string, unknown>>;
    const saved = journal.find((entry) => entry.operation_id === opId);
    assert.ok(saved, crashStage);
    assert.equal(saved.engine_thread_id, engineThreads[0]?.id, `${crashStage}: engine_thread_id must be saved in journal`);

    // Tighten host ceiling to approval-required and restart DesktopHost.
    writePolicy({ max_runtime_mode: "approval-required", allowed_providers: ["codex"] });
    const host2 = makeHarness({
      dataDir: join(root, `desktop-rec-b2-${crashStage}`),
      engineThreads,
      launchCalls,
      cloudSeats,
      cloudBinds,
      brokerBindings,
    });
    await host2.accounts.commitSignedInSession({
      accessToken: "tok-a",
      refreshToken: "ref-a",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
    });
    host2.accounts.setActiveWorkspace(WORKSPACE_ID);
    const snap2 = host2.getAuthStateSnapshot();
    const retried = await host2.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      {
        context: { loginId: snap2.activeAccount!.loginId, workspaceId: WORKSPACE_ID, viewGeneration: snap2.viewGeneration },
        operationId: opId,
        workspaceId: WORKSPACE_ID,
        name: `Journaled Full Access ${crashStage}`,
        provider: "codex",
        cwd: projectDir,
        runtimeMode: "full-access",
      },
    );
    assert.equal(retried.ok, false, `${crashStage}: journal-resume must refuse above-ceiling engine thread`);
    assert.equal(launchCalls.length, 1, `${crashStage}: must not dispatch a second launch`);
    assert.equal(brokerBindings.length, 0, `${crashStage}: must write zero broker bindings while above ceiling`);
    if (crashStage === "before_cloud_seat") {
      assert.equal(cloudBinds.length, 0, `${crashStage}: must write zero cloud bindings while above ceiling`);
    }

    // If the engine thread disappeared while journaled, retry must also fail closed with zero duplicate launch.
    writePolicy({ max_runtime_mode: "full-access", allowed_providers: ["codex"] });
    engineThreads.length = 0;
    const missingThreadRetry = await host2.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      {
        context: { loginId: snap2.activeAccount!.loginId, workspaceId: WORKSPACE_ID, viewGeneration: snap2.viewGeneration },
        operationId: opId,
        workspaceId: WORKSPACE_ID,
        name: `Journaled Full Access ${crashStage}`,
        provider: "codex",
        cwd: projectDir,
        runtimeMode: "full-access",
      },
    );
    assert.equal(missingThreadRetry.ok, false, `${crashStage}: missing journaled engine thread must fail closed`);
    assert.equal(launchCalls.length, 1, `${crashStage}: missing journaled thread must not spawn a second launch`);
    assert.equal(brokerBindings.length, 0);
  }

  // 7. Journaled retry when launchEngineThread verifier is unavailable (e.g. hardened/external mode
  //    with verified broker socket) -> fails closed before any cloud or broker side effects.
  {
    const opId = randomUUID();
    const journalPath = join(stateDir, "pending-native-launches.json");
    const preJournal = existsSync(journalPath)
      ? (JSON.parse(readFileSync(journalPath, "utf8")) as Array<Record<string, unknown>>)
      : [];
    const journaledThreadId = randomUUID();
    preJournal.push({
      operation_id: opId,
      user_id: USER_ID,
      workspace_id: WORKSPACE_ID,
      name: "Hardened Recovery Coder",
      provider: "codex",
      cwd: projectDir,
      device_id: hostId.deviceId,
      device_generation: 1,
      seat_command_id: randomUUID(),
      bind_command_id: randomUUID(),
      binding_id: randomUUID(),
      engine_launch_command_id: randomUUID(),
      engine_launch_thread_id: journaledThreadId,
      engine_project_id: projectId,
      engine_thread_id: journaledThreadId,
      engine_workspace_root: projectDir,
      owner_launch_runtime_mode: "full-access",
      principal_id: null,
      binding_epoch: null,
      cloud_bound: false,
      created_at_ms: Date.now(),
    });
    writePrivateBrokerJsonSync(journalPath, preJournal);

    const cloudCalls: string[] = [];
    const brokerBindings: Array<Record<string, unknown>> = [];
    await assert.rejects(
      () =>
        launchNativeLocalAgent({
          confirmAction: async () => true,
          operationId: opId,
          userId: USER_ID,
          workspaceId: WORKSPACE_ID,
          name: "Hardened Recovery Coder",
          provider: "codex",
          cwd: projectDir,
          embeddedHost: {
            stateDir,
            getVerifiedOwnerSocketPath: () => join(stateDir, "owner.sock"),
            getOwnerAuthToken: () => ownerAuthToken,
          } as unknown as EmbeddedHostSupervisor,
          transport: {
            command: async ({ command }) => {
              cloudCalls.push(String(command.kind));
              return { status: "accepted", ok: true };
            },
            read: async () => ({}),
          },
          assertCurrent: () => undefined,
          brokerIpc: {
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
            addOrUpdateBinding: async (_sock, _token, binding) => {
              brokerBindings.push(binding as unknown as Record<string, unknown>);
              return binding;
            },
          },
          // Deliberately omit launchEngineThread (hardened/external mode without embedded verifier).
        }),
      (err: unknown) => err instanceof LocalHostOnboardingError && err.code === "local_host_unavailable",
    );
    assert.deepEqual(cloudCalls, [], "missing verifier on journaled retry must make zero cloud calls");
    assert.equal(brokerBindings.length, 0, "missing verifier on journaled retry must write zero broker bindings");
  }

  // 8. Policy ceiling tightened during delayed create_agent_principal -> recheck immediately
  //    before bind_agent_thread refuses with 0 cloud binds, 0 broker binds, and 0 second launches.
  {
    writePolicy({ max_runtime_mode: "full-access", allowed_providers: ["codex"] });
    const opId = randomUUID();
    const engineThreads: Array<{ id: string; projectId: string; runtimeMode?: string }> = [];
    const launchCalls: Array<Record<string, unknown>> = [];
    const cloudSeats: Array<Record<string, unknown>> = [];
    const cloudBinds: Array<Record<string, unknown>> = [];
    const brokerBindings: Array<Record<string, unknown>> = [];

    const host = makeHarness({
      dataDir: join(root, "desktop-mid-seat-tighten"),
      engineThreads,
      launchCalls,
      cloudSeats,
      cloudBinds,
      brokerBindings,
      onCreateCloudSeat: async () => {
        // Tighten host ceiling while seat creation is in flight (after engine thread launched in full-access).
        writePolicy({ max_runtime_mode: "approval-required", allowed_providers: ["codex"] });
      },
    });
    await host.accounts.commitSignedInSession({
      accessToken: "tok-a",
      refreshToken: "ref-a",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
    });
    host.accounts.setActiveWorkspace(WORKSPACE_ID);
    const snap = host.getAuthStateSnapshot();
    const res = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      {
        context: { loginId: snap.activeAccount!.loginId, workspaceId: WORKSPACE_ID, viewGeneration: snap.viewGeneration },
        operationId: opId,
        workspaceId: WORKSPACE_ID,
        name: "Mid Seat Tighten Coder",
        provider: "codex",
        cwd: projectDir,
        runtimeMode: "full-access",
      },
    );
    assert.equal(res.ok, false, "policy tightening during seat creation must block cloud and local binding");
    assert.equal(launchCalls.length, 1, "must not launch a second engine thread");
    assert.equal(cloudSeats.length, 1);
    assert.equal(cloudBinds.length, 0, "must issue zero bind_agent_thread calls after ceiling tightened");
    assert.equal(brokerBindings.length, 0, "must write zero local broker bindings after ceiling tightened");
  }

  // 9. Policy ceiling tightened during delayed final brokerIpc.getStatus -> Desktop re-reconciles
  //    after getStatus and refuses BEFORE addOrUpdateBinding (0 local bindings, 0 second launches).
  {
    writePolicy({ max_runtime_mode: "full-access", allowed_providers: ["codex"] });
    const opId = randomUUID();
    const engineThreads: Array<{ id: string; projectId: string; runtimeMode?: string }> = [];
    const launchCalls: Array<Record<string, unknown>> = [];
    const cloudSeats: Array<Record<string, unknown>> = [];
    const cloudBinds: Array<Record<string, unknown>> = [];
    const brokerBindings: Array<Record<string, unknown>> = [];

    const host = makeHarness({
      dataDir: join(root, "desktop-delayed-final-status"),
      engineThreads,
      launchCalls,
      cloudSeats,
      cloudBinds,
      brokerBindings,
      onBrokerGetStatus: async (callIndex) => {
        // Call 1 is the initial pre-confirm check; Call 2 is the final pre-local-bind status check.
        if (callIndex === 2) {
          writePolicy({ max_runtime_mode: "approval-required", allowed_providers: ["codex"] });
        }
      },
    });
    await host.accounts.commitSignedInSession({
      accessToken: "tok-a",
      refreshToken: "ref-a",
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
    });
    host.accounts.setActiveWorkspace(WORKSPACE_ID);
    const snap = host.getAuthStateSnapshot();
    const res = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
      { senderFrame: mainFrame } as never,
      {
        context: { loginId: snap.activeAccount!.loginId, workspaceId: WORKSPACE_ID, viewGeneration: snap.viewGeneration },
        operationId: opId,
        workspaceId: WORKSPACE_ID,
        name: "Delayed Final Status Coder",
        provider: "codex",
        cwd: projectDir,
        runtimeMode: "full-access",
      },
    );
    assert.equal(res.ok, false, "policy tightening during final getStatus must refuse before local bind");
    assert.equal(launchCalls.length, 1, "must not launch a second engine thread");
    assert.equal(brokerBindings.length, 0, "must write zero local broker bindings after final getStatus tightening");
  }

  // 10. Broker commit fence: HostBroker.addOrUpdateLocalBinding refuses above-ceiling
  //     owner_launch_runtime_mode immediately before persistence, including when the ceiling
  //     tightens during an awaited subscription teardown, leaving bindings.json untouched.
  {
    const brokerStateDir = join(root, "broker-commit-fence");
    const brokerPaths = ensureHostStateDir(brokerStateDir);
    writePrivateBrokerJsonSync(brokerPaths.policyPath, {
      ...createDefaultHostPolicy({ allowedWorkspaceRoots: [projectDir] }),
      max_runtime_mode: "approval-required",
      allowed_providers: ["codex"],
    });
    const relayKey = generateRelayTicketSigningKey("k-commit-fence");
    const stubTransport: EngineTransport = {
      call: async () => ({}) as never,
      subscribe: async () => async () => {},
      close: async () => {},
    };
    const broker = new HostBroker({
      stateDir: brokerStateDir,
      ownerUserId: USER_ID,
      engineAdapter: new EngineAdapter({ transport: stubTransport }),
      relayTicketVerifyJwks: { keys: [relayKey.publicJwk] },
    });

    // (a) Direct commit with full-access under approval-required ceiling -> refused, 0 bindings written.
    const rejectedBindingId = randomUUID();
    await assert.rejects(
      () =>
        broker.addOrUpdateLocalBinding({
          binding_id: rejectedBindingId,
          binding_epoch: 1,
          workspace_id: WORKSPACE_ID,
          principal_id: randomUUID(),
          engine_env_id: "local",
          engine_project_id: projectId,
          engine_thread_id: randomUUID(),
          wake_thread_mode: "inbox",
          workspace_root: projectDir,
          provider: "codex",
          inbound_policy: "owner_only",
          owner_launch_runtime_mode: "full-access",
        }),
      (err: unknown) => err instanceof HostBrokerError && err.code === "runtime_mode_exceeds_policy",
    );
    assert.equal(broker.getLocalBindings().length, 0, "rejected binding must not enter memory");
    assert.equal(existsSync(brokerPaths.bindingsPath), false, "rejected binding must not write bindings.json");

    // (b) Ceiling tightened during awaited teardown of an existing binding -> refused before write.
    broker.updateLocalPolicy({ ...broker.getPolicy(), max_runtime_mode: "full-access" });
    const sharedBindingId = randomUUID();
    const sharedPrincipalId = randomUUID();
    const firstThreadId = randomUUID();
    await broker.addOrUpdateLocalBinding({
      binding_id: sharedBindingId,
      binding_epoch: 1,
      workspace_id: WORKSPACE_ID,
      principal_id: sharedPrincipalId,
      engine_env_id: "local",
      engine_project_id: projectId,
      engine_thread_id: firstThreadId,
      wake_thread_mode: "inbox",
      workspace_root: projectDir,
      provider: "codex",
      inbound_policy: "owner_only",
      owner_launch_runtime_mode: "full-access",
    });
    const bindingsBefore = readFileSync(brokerPaths.bindingsPath, "utf8");
    // Attach an active unsubscribe handle on the runtime state so replacing epoch awaits teardown.
    const runtimeMap = (broker as unknown as {
      runtimeStates: Map<string, { unsubscribeHandle: (() => Promise<void>) | null }>;
    }).runtimeStates;
    const rtState = runtimeMap.get(sharedBindingId);
    assert.ok(rtState, "existing binding runtime state must exist");
    let teardownRan = false;
    rtState.unsubscribeHandle = async () => {
      teardownRan = true;
      broker.updateLocalPolicy({ ...broker.getPolicy(), max_runtime_mode: "approval-required" });
    };
    const secondThreadId = randomUUID();
    await assert.rejects(
      () =>
        broker.addOrUpdateLocalBinding({
          binding_id: sharedBindingId,
          binding_epoch: 2,
          workspace_id: WORKSPACE_ID,
          principal_id: sharedPrincipalId,
          engine_env_id: "local",
          engine_project_id: projectId,
          engine_thread_id: secondThreadId,
          wake_thread_mode: "inbox",
          workspace_root: projectDir,
          provider: "codex",
          inbound_policy: "owner_only",
          owner_launch_runtime_mode: "full-access",
        }),
      (err: unknown) => err instanceof HostBrokerError && err.code === "runtime_mode_exceeds_policy",
    );
    assert.equal(teardownRan, true, "test must exercise the post-teardown commit fence");
    assert.equal(
      readFileSync(brokerPaths.bindingsPath, "utf8"),
      bindingsBefore,
      "bindings.json must remain unchanged when ceiling tightens during teardown",
    );
    assert.equal(
      broker.getLocalBindings()[0]?.engine_thread_id,
      firstThreadId,
      "in-memory binding must not be replaced by above-ceiling binding",
    );
  }

  // 9. No configured roots and no picked folder: the managed Workspace is the only root, and
  // only while it is a real directory. Replacing it with a symlink mid-launch -> ZERO launches.
  {
    writePrivateBrokerJsonSync(paths.policyPath, {
      ...createDefaultHostPolicy(), max_runtime_mode: "full-access", allowed_providers: ["codex"],
    });
    const workspace = join(realpathSync(stateDir), "Workspace");
    mkdirSync(workspace, { recursive: true });
    const launchManaged = async (label: string, onGetConfig?: () => Promise<void>) => {
      const launchCalls: Array<Record<string, unknown>> = [];
      const host = makeHarness({
        dataDir: join(root, label), engineThreads: [], launchCalls, cloudSeats: [], cloudBinds: [], brokerBindings: [],
        extraProjects: [{ id: randomUUID(), workspaceRoot: workspace }],
        ...(onGetConfig ? { onGetConfig } : {}),
      });
      await host.accounts.commitSignedInSession({
        accessToken: "tok-a", refreshToken: "ref-a", expiresAt: Math.floor(Date.now() / 1000) + 3_600,
        user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
      });
      host.accounts.setActiveWorkspace(WORKSPACE_ID);
      const snap = host.getAuthStateSnapshot();
      const res = await host.handleIpc(
        DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
        { senderFrame: mainFrame } as never,
        {
          context: { loginId: snap.activeAccount!.loginId, workspaceId: WORKSPACE_ID, viewGeneration: snap.viewGeneration },
          workspaceId: WORKSPACE_ID, name: label, provider: "codex",
        },
      );
      return { res, launchCalls };
    };
    const real = await launchManaged("desktop-managed-real");
    assert.equal(real.res.ok, true, JSON.stringify(real.res));
    assert.equal(real.launchCalls.length, 1);
    const swapped = await launchManaged("desktop-managed-swapped", async () => {
      rmSync(workspace, { recursive: true, force: true });
      symlinkSync(projectDir, workspace);
    });
    assert.equal(swapped.res.ok, false, JSON.stringify(swapped.res));
    assert.equal((swapped.res as { error?: { code?: string } }).error?.code, "no_allowed_workspace_roots", JSON.stringify(swapped.res));
    assert.equal(swapped.launchCalls.length, 0, "a symlinked managed Workspace must never be launched into");
    rmSync(workspace, { force: true });
    writePolicy();
  }

  // 10. All built-in optional providers (antigravity, cursor/Grok Build, grok, muse) are admitted
  //     through launchNativeLocalAgent + policy default allowlist + provider readiness.
  {
    const optionalProviders = ["antigravity", "cursor", "grok", "muse"] as const;
    const defaults = createDefaultHostPolicy().allowed_providers;
    for (const p of optionalProviders) {
      assert.ok(defaults.includes(p), `default host policy must include ${p}`);
    }
    writePrivateBrokerJsonSync(paths.policyPath, {
      ...createDefaultHostPolicy(),
      max_runtime_mode: "full-access",
      allowed_workspace_roots: [projectDir],
    });
    for (const providerId of optionalProviders) {
      const launchCalls: Array<Record<string, unknown>> = [];
      const brokerBindings: LocalBindingRecord[] = [];
      const host = makeHarness({
        dataDir: join(root, `opt-${providerId}`),
        engineThreads: [],
        launchCalls,
        cloudSeats: [],
        cloudBinds: [],
        brokerBindings,
        providers: () => [
          providerRow({
            instanceId: providerId as never,
            driver: providerId as never,
          }),
        ],
      });
      await host.accounts.commitSignedInSession({
        accessToken: "tok-a",
        refreshToken: "ref-a",
        expiresAt: Math.floor(Date.now() / 1000) + 3_600,
        user: { id: USER_ID, email: "owner@example.com", label: "Owner A" },
      });
      host.accounts.setActiveWorkspace(WORKSPACE_ID);
      const snap = host.getAuthStateSnapshot();
      const res = await host.handleIpc(
        DESKTOP_IPC_CHANNELS.HOST_LAUNCH_NATIVE_AGENT,
        { senderFrame: mainFrame } as never,
        {
          context: { loginId: snap.activeAccount!.loginId, workspaceId: WORKSPACE_ID, viewGeneration: snap.viewGeneration },
          workspaceId: WORKSPACE_ID,
          name: `Agent ${providerId}`,
          provider: providerId,
          cwd: projectDir,
        },
      );
      assert.equal(res.ok, true, `expected ${providerId} launch to succeed: ${JSON.stringify(res)}`);
      assert.equal(launchCalls.length, 1);
      assert.equal(brokerBindings.length, 1);
      assert.equal(brokerBindings[0]?.provider, providerId);
    }
    writePolicy();
  }

  // 11. Unrecoverable broker IPC disconnect during launchNativeLocalAgent surfaces an actionable
  //     local_host_unavailable error instead of raw "Broker IPC connection closed.".
  {
    const dir = makePrivateTempDir("cs-onb-ipc-closed-");
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const res = await assert.rejects(
      launchNativeLocalAgent({
        confirmAction: async () => true,
        userId: USER_ID,
        workspaceId: WORKSPACE_ID,
        name: "MrSwarm",
        provider: "codex",
        cwd: projectDir,
        embeddedHost: {
          stateDir: dir,
          getVerifiedOwnerSocketPath: () => join(dir, "owner.sock"),
          getOwnerAuthToken: () => "boot-tok",
        } as never,
        transport: {
          command: async () => ({}),
          read: async () => ({}),
        },
        assertCurrent: () => {},
        brokerIpc: {
          getStatus: async () => {
            throw Object.assign(new Error("Broker IPC connection closed."), { code: "ipc_closed" });
          },
          approveControlKey: async () => ({}) as never,
          addOrUpdateBinding: async () => ({}) as never,
        },
      }),
      (err: unknown) =>
        err instanceof LocalHostOnboardingError &&
        err.code === "local_host_unavailable" &&
        !/Broker IPC connection closed/.test(err.message) &&
        /interrupted/i.test(err.message),
    );
    assert.equal(res, undefined);
  }
});
