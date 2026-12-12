/**
 * Unattended Desktop host enrollment, durable stop and removal choices, and local owner IPC.
 *
 * This file is imported by `desktop-local-onboarding.test.ts`, which the shell test scripts list,
 * so it runs wherever that file runs.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import nodeFs, {
  existsSync,
  mkdirSync,
  mkdtempSync,
  symlinkSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { pathToFileURL } from "node:url";
import type {
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  GoTrueAuthPort,
  PinnedAccountContext,
  ShellSessionTokens,
  SubscriptionHandle,
  TransportCommandRequest,
  TransportReadRequest,
} from "../packages/contracts/src/index.ts";
import {
  AUTO_ENROLL_JOURNAL_FILE,
  AUTO_ENROLL_LOCK_DB,
  canonicalCloudOrigin,
  classifyLocalInstall,
  confirmHostActiveWithCloud,
  hostDirectoryConfirmation,
  hostIdentityKeypairsAreValid,
  runAutoEnroll,
  takeNewlyAdmittedAccountDevices,
  withInstallationLock,
  type AutoEnrollOutcome,
  type RunAutoEnrollOptions,
} from "../apps/desktop/src/auto-enroll.ts";
import {
  DESKTOP_APP_ORIGIN,
  DESKTOP_CLAIMED_HTTPS_CALLBACK_URL,
  DESKTOP_IPC_CHANNELS,
} from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { createDesktopPreloadApi } from "../apps/desktop/src/preload.ts";
import { EmbeddedHostSupervisor, type DesktopLocalHostMode } from "../apps/desktop/src/embedded-host.ts";
import {
  HOSTING_CHOICE_FILE,
  clearStoppedByOwnerChoice,
  readEffectiveHostingChoice,
  readHostingChoice,
  writeHostingChoice,
} from "../apps/desktop/src/hosting-choice.ts";
import {
  formatLocalHostConfirmationDialog,
  type BrokerOwnerIpcPort,
  type LocalHostConfirmationRequest,
} from "../apps/desktop/src/local-host-onboarding.ts";
import { generateHostDeviceIdentity } from "../../src/host/broker/crypto.ts";
import { createDefaultHostPolicy, validateHostPolicy, writePrivateBrokerJsonSync } from "../../src/host/broker/policy.ts";
import { HostEnrollmentConflictError, enrollHost } from "../../src/host/cli/commands.ts";
import { deriveHostIdentityFingerprints } from "../../src/host/cli/fingerprints.ts";
import {
  ensureHostStateDir,
  readHostEnrollmentFile,
  readHostIdentityFile,
  resolveHostStatePaths,
  writeHostEnrollmentFile,
  writeHostIdentityFile,
} from "../../src/host/cli/state.ts";
import { grantColdStartClearance, hasColdStartClearance, hostingBlockFor, recordHostRevocation } from "../apps/desktop/src/hosting-choice.ts";
import {
  OWNER_ID as FIXTURE_OWNER_ID,
  removeTempDirs,
  setupAccountTrustFixture,
} from "../../tests/support/account-trust-host.ts";

const ALICE = "00000000-0000-4000-8000-000000000001";
const BOB = "00000000-0000-4000-8000-000000000002";
const API_URL = "https://api.commonswarm.com";
const AUTO_ENROLL_MODULE = pathToFileURL(join(import.meta.dirname, "..", "apps", "desktop", "src", "auto-enroll.ts")).href;
const CLI_COMMANDS_MODULE = pathToFileURL(join(import.meta.dirname, "..", "..", "src", "host", "cli", "commands.ts")).href;

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  return `${header}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.sig`;
}
const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });

function tempRoot(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Every file under `dir` with a digest of its bytes. Equal snapshots mean nothing was touched. */
function snapshotDir(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (current: string, rel: string) => {
    if (!existsSync(current)) return;
    for (const name of readdirSync(current).sort()) {
      const full = join(current, name);
      const key = rel ? `${rel}/${name}` : name;
      if (statSync(full).isDirectory()) {
        out[`${key}/`] = "dir";
        walk(full, key);
      } else {
        out[key] = createHash("sha256").update(readFileSync(full)).digest("hex");
      }
    }
  };
  walk(dir, "");
  return out;
}

interface CloudDeviceRow {
  device_id: string;
  owner_user_id: string;
  label: string;
  device_generation: number;
  identity_pubkey_ed25519: string;
  secret_box_pubkey_x25519: string;
  secret_box_pubkey_sig: string;
  device_kind: "host";
  revoked_at: null;
}

function cloudError(status: number, code: string): Error {
  return Object.assign(new Error(code), { status, code });
}

/** The cloud command surface, reduced to what unattended enrollment touches. */
class FakeCloud implements EnvironmentTransportPort {
  readonly devices = new Map<string, CloudDeviceRow>();
  readonly enrollCalls: { userId: string; commandId: string; command: Readonly<Record<string, unknown>> }[] = [];
  readonly otherCommands: string[] = [];
  readonly reads: string[] = [];
  /** What the server concludes about the caller's primary sign-in. */
  freshPrimarySignIn = true;
  offline = false;
  /** Commit, then fail the reply: the acknowledgement is lost. */
  loseAckOnce = false;
  /** Runs after the device row is committed and before the reply is delivered. */
  afterCommit: (() => Promise<void> | void) | null = null;
  /** Devices the server removed. Any command for one is answered `device_revoked`. */
  readonly revokedDeviceIds = new Set<string>();
  /** Runs when an enrollment command arrives, before anything is decided. */
  onEnrollCommand: (() => void) | null = null;

  getCapabilities(): EnvironmentCapabilities {
    return {
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    };
  }
  async connect(): Promise<void> {}
  async disconnect(): Promise<void> {}
  async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
    return { unsubscribe() {} };
  }

  async read<T = Record<string, unknown>>(pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> {
    this.reads.push(req.resource);
    if (this.offline) throw cloudError(503, "unavailable");
    if (req.resource === "my_host_devices") {
      return { devices: [...this.devices.values()].filter((row) => row.owner_user_id === pinned.userId) } as T;
    }
    return { status: "ok" } as T;
  }

  async command<T = Record<string, unknown>>(pinned: PinnedAccountContext, req: TransportCommandRequest): Promise<T> {
    const command = req.command;
    if (command.kind !== "enroll_host_device") {
      this.otherCommands.push(String(command.kind));
      return { status: "committed" } as T;
    }
    this.enrollCalls.push({ userId: pinned.userId, commandId: req.commandId, command });
    this.onEnrollCommand?.();
    if (this.offline) throw cloudError(503, "unavailable");
    if (this.revokedDeviceIds.has(String(command.device_id).toLowerCase())) throw cloudError(409, "device_revoked");
    if (command.auto_enroll === true && !this.freshPrimarySignIn) throw cloudError(401, "fresh_auth_required");
    const deviceId = String(command.device_id);
    const existing = this.devices.get(deviceId);
    if (existing && existing.owner_user_id !== pinned.userId) throw cloudError(403, "forbidden");
    const row: CloudDeviceRow = existing ?? {
      device_id: deviceId,
      owner_user_id: pinned.userId,
      label: String(command.label),
      device_generation: Number(command.device_generation),
      identity_pubkey_ed25519: String(command.identity_pubkey_ed25519),
      secret_box_pubkey_x25519: String(command.secret_box_pubkey_x25519),
      secret_box_pubkey_sig: String(command.secret_box_pubkey_sig),
      device_kind: "host",
      revoked_at: null,
    };
    this.devices.set(deviceId, row);
    await this.afterCommit?.();
    if (this.loseAckOnce) {
      this.loseAckOnce = false;
      throw new Error("socket hang up");
    }
    return { status: "committed", device: row } as T;
  }
}

function createGoTrue(counters: { refreshes: number } = { refreshes: 0 }): GoTrueAuthPort {
  let seq = 0;
  const userFor = (code: string) => (code.startsWith("bob") ? BOB : ALICE);
  return {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("code_challenge_method", "S256");
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode({ code }) {
      seq += 1;
      const id = userFor(code);
      return {
        accessToken: fakeJwt({ sub: id, session_id: `sess-${seq}` }),
        refreshToken: `refresh-${seq}`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id, email: id === BOB ? "bob@example.test" : "alice@example.test", displayName: id === BOB ? "Bob" : "Alice" },
      } satisfies ShellSessionTokens;
    },
    async verifyUser(accessToken) {
      const payload = JSON.parse(Buffer.from(accessToken.split(".")[1]!, "base64url").toString("utf8")) as { sub: string };
      return { id: payload.sub, email: payload.sub === BOB ? "bob@example.test" : "alice@example.test", displayName: "User" };
    },
    async refreshSession(refreshToken) {
      counters.refreshes += 1;
      return {
        accessToken: fakeJwt({ sub: ALICE, session_id: "refreshed" }),
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: ALICE, email: "alice@example.test", displayName: "Alice" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
}

/**
 * A supervisor that applies the same start rules as the real one (identity and enrollment must
 * exist, the durable hosting choice blocks) without spawning an engine.
 */
function makeSupervisor(stateDir: string) {
  const s = {
    mode: "embedded" as DesktopLocalHostMode,
    state: "idle" as "idle" | "running" | "needs_setup" | "stopped",
    errorCode: null as string | null,
    starts: [] as { ownerUserId: string; deviceId: string }[],
    stops: 0,
    runGeneration: 0,
    listeners: [] as ((status: unknown) => void)[],
  };
  const read = () => {
    try {
      const paths = resolveHostStatePaths(stateDir);
      return { identity: readHostIdentityFile(paths), enrollment: readHostEnrollmentFile(paths) };
    } catch {
      return { identity: null, enrollment: null };
    }
  };
  const status = () => {
    const { identity, enrollment } = read();
    return Object.freeze({
      mode: s.mode,
      state: s.state,
      engineBundled: true,
      bundledEngineSha256: "a".repeat(64),
      appVersion: "0.9.0",
      deviceId: identity?.deviceId ?? null,
      deviceGeneration: identity?.deviceGeneration ?? null,
      ownerUserId: enrollment?.owner_user_id ?? null,
      engineReady: s.state === "running",
      brokerReady: s.state === "running",
      relayReady: s.state === "running",
      upgradeApplied: false,
      errorCode: s.errorCode,
      errorMessage: null,
    });
  };
  const host = {
    stateDir,
    appVersion: "0.9.0",
    defaultRelayUrl: null,
    resolveCurrentMode: () => s.mode,
    getStatus: status,
    start: async () => {
      if (s.state === "running") return status();
      s.errorCode = null;
      if (s.mode !== "embedded") {
        s.state = "running";
        return status();
      }
      const { identity, enrollment } = read();
      if (!identity || !enrollment) {
        s.state = "needs_setup";
        return status();
      }
      const block = hostingBlockFor(stateDir, identity.deviceId);
      if (block.blocked) {
        s.state = "stopped";
        s.errorCode = block.code;
        return status();
      }
      // The same rule as the real supervisor: nothing found on disk starts unconfirmed.
      if (!hasColdStartClearance(stateDir, API_URL)) {
        s.state = "stopped";
        s.errorCode = "revocation_unconfirmed";
        for (const listener of s.listeners) listener(status());
        return status();
      }
      s.state = "running";
      s.starts.push({ ownerUserId: enrollment.owner_user_id, deviceId: identity.deviceId });
      s.runGeneration += 1;
      return Object.freeze({ ...status(), startedRunGeneration: s.runGeneration });
    },
    stopRun: async (generation: number) => {
      if (s.state === "running" && generation === s.runGeneration) {
        s.stops += 1;
        s.state = "stopped";
      }
      return status();
    },
    stop: async () => {
      if (s.state === "running") s.stops += 1;
      s.state = "stopped";
      return status();
    },
    getVerifiedOwnerSocketPath: () => (s.state === "running" ? "/tmp/cs-test-owner.sock" : null),
    getOwnerAuthToken: () => (s.state === "running" ? "owner-token" : null),
    addStatusListener: (listener: (status: unknown) => void) => {
      s.listeners.push(listener);
      return () => {};
    },
    setProviderMcpIssuer: () => {},
  };
  return { s, host: host as unknown as EmbeddedHostSupervisor };
}

/** An owner socket that answers from the host state on disk, as a broker started from it would. */
function makeBrokerIpc(stateDir: string) {
  const calls = { setPairingMode: [] as { token: string | null; mode: string }[], pairingMode: "account_auto" as string, explicit: false };
  const port: BrokerOwnerIpcPort = {
    getStatus: async () => {
      const paths = resolveHostStatePaths(stateDir);
      const identity = readHostIdentityFile(paths)!;
      const enrollment = readHostEnrollmentFile(paths)!;
      const policy = validateHostPolicy(JSON.parse(readFileSync(paths.policyPath, "utf8")));
      return {
        device_id: identity.deviceId,
        device_generation: identity.deviceGeneration,
        owner_user_id: enrollment.owner_user_id,
        identity_pubkey_ed25519: identity.identityPubEd25519,
        identity_sas: deriveHostIdentityFingerprints(identity.identityPubEd25519).sasFingerprint,
        policy,
        bindings: [],
        trusted_control_keys: [],
        pairing_mode: policy.pairing_mode ?? calls.pairingMode,
        pairing_mode_explicit: policy.pairing_mode !== undefined || calls.explicit,
      } as never;
    },
    approveControlKey: async () => ({}) as never,
    addOrUpdateBinding: async () => ({}) as never,
    setPairingMode: async (_socket, token, mode) => {
      calls.setPairingMode.push({ token, mode });
      calls.pairingMode = mode;
      calls.explicit = true;
      return { pairing_mode: mode, explicit: true };
    },
  };
  return { port, calls };
}

/** `cloud`: also list the identity there as an active host of the owner. */
function writeEnrolledInstall(
  stateDir: string,
  ownerUserId: string,
  policy = createDefaultHostPolicy(),
  cloud: FakeCloud | null = null,
) {
  const paths = ensureHostStateDir(stateDir);
  const identity = generateHostDeviceIdentity({ deviceGeneration: 1 });
  cloud?.devices.set(identity.deviceId, {
    device_id: identity.deviceId,
    owner_user_id: ownerUserId,
    label: "This Mac",
    device_generation: identity.deviceGeneration,
    identity_pubkey_ed25519: identity.identityPubEd25519,
    secret_box_pubkey_x25519: identity.secretBoxPubX25519,
    secret_box_pubkey_sig: identity.secretBoxPubSig,
    device_kind: "host",
    revoked_at: null,
  });
  writePrivateBrokerJsonSync(paths.policyPath, policy);
  writeHostIdentityFile(paths, identity);
  writeHostEnrollmentFile(paths, {
    version: 1,
    device_id: identity.deviceId,
    device_generation: 1,
    owner_user_id: ownerUserId,
    label: "This Mac",
    label_source: "auto",
    cloud_url: API_URL,
    relay_url: "wss://relay.commonswarm.com",
    engine_version: "0.9.0",
    enrolled_at: "2026-12-01T00:00:00.000Z",
    updated_at: "2026-12-01T00:00:00.000Z",
  });
  return identity;
}

/**
 * As after the cloud at API_URL confirmed, in this process, the identity installed in `stateDir`
 * right now as an active host of its enrolled owner.
 */
function confirmInstalled(stateDir: string): void {
  const paths = resolveHostStatePaths(stateDir);
  const identity = readHostIdentityFile(paths)!;
  grantColdStartClearance(stateDir, {
    apiUrl: API_URL,
    ownerUserId: readHostEnrollmentFile(paths)!.owner_user_id,
    deviceId: identity.deviceId,
    deviceGeneration: identity.deviceGeneration,
    identityPubEd25519: identity.identityPubEd25519,
    secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPubSig: identity.secretBoxPubSig,
  });
}

interface Rig {
  readonly host: DesktopHost;
  readonly cloud: FakeCloud;
  readonly supervisor: ReturnType<typeof makeSupervisor>;
  readonly broker: ReturnType<typeof makeBrokerIpc>;
  readonly stateDir: string;
  readonly mainFrame: { url: string };
  readonly confirms: LocalHostConfirmationRequest[];
  readonly notices: { count: number };
  readonly tokens: { refreshes: number };
  confirmAnswer: boolean;
  /** Runs while the native confirmation is open, before it is answered. */
  whileConfirming: (() => Promise<void>) | null;
  clock: { now: number };
  signIn(code: string, purpose?: "signed-out" | "add-account"): Promise<{ loginId: string; userId: string }>;
  claim(): { loginId: string; workspaceId: string | null; viewGeneration: number };
  ipc(channel: string, payload?: unknown, frame?: unknown): ReturnType<DesktopHost["handleIpc"]>;
}

function makeRig(t: TestContext, options: { root?: string; stateDir?: string; cloud?: FakeCloud; brokerIpc?: BrokerOwnerIpcPort } = {}): Rig {
  const root = options.root ?? tempRoot(t, "cs-auto-enroll-");
  const stateDir = options.stateDir ?? join(root, "host");
  const cloud = options.cloud ?? new FakeCloud();
  const supervisor = makeSupervisor(stateDir);
  const broker = makeBrokerIpc(stateDir);
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/` };
  const opened: string[] = [];
  const confirms: LocalHostConfirmationRequest[] = [];
  const notices = { count: 0 };
  const tokens = { refreshes: 0 };
  const rig = {
    confirmAnswer: true,
    whileConfirming: null,
    clock: { now: Date.now() },
  } as Rig;
  const host = new DesktopHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    safeStorage: {
      isEncryptionAvailable: () => true,
      encryptString: (value: string) => Buffer.from(value, "utf8"),
      decryptString: (value: Buffer) => value.toString("utf8"),
    },
    dataDir: join(root, "desktop-data"),
    platform: "darwin",
    claimedHttpsCallbackUrl: DESKTOP_CLAIMED_HTTPS_CALLBACK_URL,
    getMainFrame: () => mainFrame as never,
    openExternal: (url) => {
      opened.push(url);
    },
    goTrue: createGoTrue(tokens),
    transport: cloud,
    embeddedHost: supervisor.host,
    onboardingBrokerIpc: options.brokerIpc ?? broker.port,
    confirmLocalHostAction: async (request) => {
      confirms.push(request);
      await rig.whileConfirming?.();
      return rig.confirmAnswer;
    },
    notifyNewAccountDevice: () => {
      notices.count += 1;
    },
    newAccountDevicePollMs: 3_600_000,
    now: () => rig.clock.now,
  });
  t.after(() => host.destroy());
  Object.assign(rig, {
    host,
    cloud,
    supervisor,
    broker,
    stateDir,
    mainFrame,
    confirms,
    notices,
    tokens,
    async signIn(code: string, purpose: "signed-out" | "add-account" = "signed-out") {
      const begun = await host.handleIpc(
        DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH,
        { senderFrame: mainFrame } as never,
        { provider: "github", purpose },
      );
      assert.equal(begun.ok, true);
      const state = new URL(opened[opened.length - 1]!).searchParams.get("state")!;
      const { account } = await host.handleNativeOAuthCallback(
        `${DESKTOP_CLAIMED_HTTPS_CALLBACK_URL}?code=${code}&state=${state}`,
      );
      await host.whenHostAutomationIdle();
      return { loginId: account.loginId, userId: account.userId };
    },
    claim() {
      const snap = host.getAuthStateSnapshot();
      return { loginId: snap.activeAccount!.loginId, workspaceId: snap.activeWorkspaceId, viewGeneration: snap.viewGeneration };
    },
    ipc(channel: string, payload?: unknown, frame: unknown = mainFrame) {
      return host.handleIpc(channel as never, { senderFrame: frame } as never, payload);
    },
  });
  return rig;
}

async function hostingState(rig: Rig): Promise<Record<string, unknown>> {
  const res = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_GET_STATUS, { context: rig.claim() });
  assert.equal(res.ok, true);
  return (res as { data: { hosting: Record<string, unknown> } }).data.hosting;
}

test("a fresh interactive sign-in enrolls and starts exactly one host, with an approval-required ceiling and no Settings visit", async (t) => {
  const rig = makeRig(t);
  await rig.host.initialize();
  assert.equal(rig.cloud.enrollCalls.length, 0, "startup with nobody signed in enrolls nothing");
  assert.equal(existsSync(rig.stateDir), false, "startup leaves no host state behind");

  const alice = await rig.signIn("alice-1");

  assert.equal(rig.cloud.enrollCalls.length, 1, "exactly one enrollment command");
  const call = rig.cloud.enrollCalls[0]!;
  assert.equal(call.userId, ALICE);
  assert.equal(call.command.auto_enroll, true, "the server gate is requested, never bypassed");
  assert.equal(call.command.device_generation, 1);
  assert.equal(rig.cloud.devices.size, 1);
  assert.deepEqual(rig.cloud.otherCommands, [], "nothing else is sent: no control key is registered or approved");

  const paths = resolveHostStatePaths(rig.stateDir);
  const identity = readHostIdentityFile(paths)!;
  const enrollment = readHostEnrollmentFile(paths)!;
  assert.equal(identity.deviceId, call.command.device_id);
  assert.equal(identity.identityPubEd25519, call.command.identity_pubkey_ed25519);
  assert.equal(enrollment.owner_user_id, ALICE);
  assert.equal(enrollment.label_source, "auto");
  const policy = validateHostPolicy(JSON.parse(readFileSync(paths.policyPath, "utf8")));
  assert.equal(policy.max_runtime_mode, "approval-required");
  assert.equal(policy.pairing_mode, undefined, "the pairing mode is left to the embedded profile default");
  assert.deepEqual(policy, validateHostPolicy(createDefaultHostPolicy()), "no wider grants than a default policy");
  assert.equal(existsSync(join(rig.stateDir, AUTO_ENROLL_JOURNAL_FILE)), false, "the journal is gone once published");
  for (const name of ["policy.json", "device_identity.json", "host_enrollment.json"]) {
    assert.equal(statSync(join(rig.stateDir, name)).mode & 0o777, 0o600, `${name} is private`);
  }

  assert.deepEqual(rig.supervisor.s.starts, [{ ownerUserId: ALICE, deviceId: identity.deviceId }], "one host, started once");
  assert.equal(rig.confirms.length, 0, "no prompt");

  const hosting = await hostingState(rig);
  assert.deepEqual(hosting, {
    state: "running",
    hostProfile: "embedded",
    ownedByThisAccount: true,
    deviceId: identity.deviceId,
    deviceGeneration: 1,
    pairingMode: "account_auto",
    pairingModeExplicit: false,
  });

  // The authority is spent. More account activity enrolls nothing further and starts nothing twice.
  const setWs = await rig.ipc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, {
    context: rig.claim(),
    workspaceId: "10000000-0000-4000-8000-0000000000aa",
  });
  assert.equal(setWs.ok, true);
  await rig.host.whenHostAutomationIdle();
  assert.equal(rig.cloud.enrollCalls.length, 1);
  assert.equal(rig.supervisor.s.starts.length, 1);
  assert.equal(alice.userId, ALICE);
});

test("session restore, token refresh, workspace navigation and renderer IPC create no enrollment", async (t) => {
  const root = tempRoot(t, "cs-auto-enroll-restore-");
  const cloud = new FakeCloud();

  // A session that was never an interactive sign-in in this app run.
  const first = makeRig(t, { root, cloud });
  await first.host.accounts.commitSignedInSession({
    accessToken: fakeJwt({ sub: ALICE, session_id: "restored" }),
    refreshToken: "restored-refresh",
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: ALICE, email: "alice@example.test", displayName: "Alice" },
  });
  await first.host.whenHostAutomationIdle();
  assert.equal(cloud.enrollCalls.length, 0, "a session committed without the OAuth callback carries no authority");

  // Navigation and every renderer reachable host channel.
  const claim = first.claim();
  await first.ipc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, { context: claim, workspaceId: "10000000-0000-4000-8000-0000000000aa" });
  for (const channel of [
    DESKTOP_IPC_CHANNELS.HOST_GET_STATUS,
    DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING,
    DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING,
  ]) {
    await first.ipc(channel, { context: first.claim() });
  }
  await first.ipc(DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { context: first.claim(), pairingMode: "account_auto" });
  // A renderer cannot ask for enrollment authority: no channel accepts such a field.
  const smuggled = await first.ipc(DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, { context: first.claim(), autoEnroll: true });
  assert.equal(smuggled.ok, false);
  // A token refresh, forced by asking for a token that must outlive the current one.
  const refreshPin = first.host.accounts.pinContext()!;
  await first.host.accounts.getValidAccessToken(refreshPin, { refreshSkewSeconds: 86_400 });
  assert.equal(first.tokens.refreshes, 1, "the session token really was refreshed");
  await first.host.whenHostAutomationIdle();
  assert.equal(cloud.enrollCalls.length, 0);
  assert.equal(first.supervisor.s.starts.length, 0);
  assert.equal(existsSync(join(first.stateDir, "device_identity.json")), false);
  assert.equal((await hostingState(first)).state, "uninitialized");
  await first.host.destroy();

  // App restart: the persisted account is restored, and startup runs the automation.
  const second = makeRig(t, { root, cloud });
  await second.host.initialize();
  await second.host.whenHostAutomationIdle();
  assert.equal(second.host.getAuthStateSnapshot().activeAccount?.userId, ALICE, "the session was restored");
  assert.equal(cloud.enrollCalls.length, 0, "restore enrolls nothing");
  assert.deepEqual(cloud.reads, [], "restore of a clean install asks the cloud nothing");
  assert.equal(second.supervisor.s.starts.length, 0);
  assert.equal(existsSync(join(second.stateDir, AUTO_ENROLL_JOURNAL_FILE)), false);
});

test("the server's fresh sign-in refusal publishes nothing, and an expired sign-in cannot enroll later", async (t) => {
  const rig = makeRig(t);
  rig.cloud.freshPrimarySignIn = false;
  await rig.signIn("alice-1");
  assert.equal(rig.cloud.enrollCalls.length, 1);
  assert.equal(rig.cloud.devices.size, 0);
  const paths = resolveHostStatePaths(rig.stateDir);
  assert.equal(existsSync(paths.identityPath), false);
  assert.equal(existsSync(paths.enrollmentPath), false);
  assert.equal(existsSync(paths.policyPath), false);
  assert.equal(rig.supervisor.s.starts.length, 0);

  // The refusal voids main's authority: even if the server would now accept, nothing is sent.
  rig.cloud.freshPrimarySignIn = true;
  await rig.ipc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, { context: rig.claim(), workspaceId: "10000000-0000-4000-8000-0000000000aa" });
  await rig.host.whenHostAutomationIdle();
  assert.equal(rig.cloud.enrollCalls.length, 1, "no second attempt without a new interactive sign-in");
  assert.deepEqual(rig.cloud.reads.filter((r) => r === "my_host_devices").length, 1, "only a read, to look for a lost acknowledgement");
  assert.equal(rig.supervisor.s.starts.length, 0);

  // Main's own 300 second bound, with a cloud that was unreachable during the window.
  const late = makeRig(t);
  late.cloud.offline = true;
  await late.signIn("alice-2");
  assert.equal(late.cloud.devices.size, 0);
  late.cloud.offline = false;
  late.clock.now += 300_001;
  const before = late.cloud.enrollCalls.length;
  await late.ipc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, { context: late.claim(), workspaceId: "10000000-0000-4000-8000-0000000000aa" });
  await late.host.whenHostAutomationIdle();
  assert.equal(late.cloud.enrollCalls.length, before, "after 300 seconds main sends no enrollment");
  assert.equal(late.supervisor.s.starts.length, 0);
  assert.equal(existsSync(resolveHostStatePaths(late.stateDir).identityPath), false);
});

/** Options for driving `runAutoEnroll` directly against a state directory. */
function directOptions(
  stateDir: string,
  cloud: FakeCloud,
  supervisor: ReturnType<typeof makeSupervisor>,
  overrides: Partial<RunAutoEnrollOptions> = {},
): RunAutoEnrollOptions {
  const pinned = { userId: ALICE, loginId: "login-a", workspaceId: null, viewGeneration: 1, isCurrent: () => true } as unknown as PinnedAccountContext;
  const broker = makeBrokerIpc(stateDir);
  return {
    stateDir,
    mode: "embedded",
    appVersion: "0.9.0",
    apiUrl: API_URL,
    userId: ALICE,
    isCurrent: () => true,
    hasAuthority: () => true,
    transport: {
      command: (input) => cloud.command(pinned, input as TransportCommandRequest),
      read: (input) => cloud.read(pinned, input as TransportReadRequest),
    },
    host: supervisor.host,
    getBrokerStatus: (socket) => broker.port.getStatus(socket),
    resolveLabel: () => "This Mac",
    ...overrides,
  };
}

test("a lost acknowledgement after the cloud commit converges on the same owner, device and key", async (t) => {
  const stateDir = join(tempRoot(t, "cs-auto-enroll-crash-"), "host");
  const cloud = new FakeCloud();
  const supervisor = makeSupervisor(stateDir);

  cloud.loseAckOnce = true;
  const lost = await runAutoEnroll(directOptions(stateDir, cloud, supervisor));
  assert.deepEqual(lost, { kind: "skipped", reason: "cloud_unavailable" });
  assert.equal(cloud.devices.size, 1, "the cloud committed");
  const committed = [...cloud.devices.values()][0]!;
  const paths = resolveHostStatePaths(stateDir);
  assert.equal(existsSync(paths.identityPath), false, "nothing is published before the cloud answered");
  assert.equal(existsSync(paths.enrollmentPath), false);
  assert.equal(statSync(join(stateDir, AUTO_ENROLL_JOURNAL_FILE)).mode & 0o777, 0o600, "the journal is private");
  const journal = JSON.parse(readFileSync(join(stateDir, AUTO_ENROLL_JOURNAL_FILE), "utf8")) as {
    operation_id: string; owner_user_id: string; identity: { deviceId: string };
  };
  assert.equal(journal.operation_id, cloud.enrollCalls[0]!.commandId, "the cloud command id is the journaled operation id");
  assert.equal(journal.identity.deviceId, committed.device_id);
  assert.equal(supervisor.s.starts.length, 0);

  // The app restarts. No sign-in authority exists any more. The directory lists the exact
  // device, so the journal is finished without another enrollment command.
  const restarted = makeSupervisor(stateDir);
  const finished = await runAutoEnroll(directOptions(stateDir, cloud, restarted, { hasAuthority: () => false }));
  assert.deepEqual(finished, { kind: "reconciled", deviceId: committed.device_id, deviceGeneration: 1, started: true });
  assert.equal(cloud.enrollCalls.length, 1, "no second enrollment command");
  assert.equal(cloud.devices.size, 1, "one device identity");
  assert.equal(readHostIdentityFile(paths)!.identityPubEd25519, committed.identity_pubkey_ed25519, "the same key");
  assert.equal(readHostEnrollmentFile(paths)!.owner_user_id, ALICE);
  assert.equal(existsSync(join(stateDir, AUTO_ENROLL_JOURNAL_FILE)), false);
  assert.deepEqual(restarted.s.starts, [{ ownerUserId: ALICE, deviceId: committed.device_id }]);

  // A retry with authority after a lost acknowledgement reuses the operation id and the identity.
  const retryDir = join(tempRoot(t, "cs-auto-enroll-retry-"), "host");
  const retryCloud = new FakeCloud();
  retryCloud.offline = true;
  assert.deepEqual(
    await runAutoEnroll(directOptions(retryDir, retryCloud, makeSupervisor(retryDir))),
    { kind: "skipped", reason: "cloud_unavailable" },
  );
  retryCloud.offline = false;
  const retried = await runAutoEnroll(directOptions(retryDir, retryCloud, makeSupervisor(retryDir)));
  assert.equal(retried.kind, "enrolled");
  assert.equal(retryCloud.enrollCalls.length, 2);
  assert.equal(retryCloud.enrollCalls[0]!.commandId, retryCloud.enrollCalls[1]!.commandId);
  assert.equal(retryCloud.enrollCalls[0]!.command.device_id, retryCloud.enrollCalls[1]!.command.device_id);
  assert.equal(retryCloud.devices.size, 1);

  // A crash in the middle of publication (policy and identity written, enrollment not).
  const midDir = join(tempRoot(t, "cs-auto-enroll-mid-"), "host");
  const midCloud = new FakeCloud();
  midCloud.loseAckOnce = true;
  await runAutoEnroll(directOptions(midDir, midCloud, makeSupervisor(midDir)));
  const midJournal = JSON.parse(readFileSync(join(midDir, AUTO_ENROLL_JOURNAL_FILE), "utf8")) as { identity: never };
  const midPaths = resolveHostStatePaths(midDir);
  writePrivateBrokerJsonSync(midPaths.policyPath, validateHostPolicy(createDefaultHostPolicy()));
  writeHostIdentityFile(midPaths, midJournal.identity);
  assert.equal(classifyLocalInstall(midDir).state.kind, "pending", "a journaled partial publication is still this operation");
  const midFinished = await runAutoEnroll(directOptions(midDir, midCloud, makeSupervisor(midDir), { hasAuthority: () => false }));
  assert.equal(midFinished.kind, "reconciled");
  assert.equal(midCloud.devices.size, 1);
});

test("without sign-in authority a journal is finished only when the cloud lists the exact device", async (t) => {
  // No journal and no authority: no cloud traffic at all, nothing created.
  const cleanDir = join(tempRoot(t, "cs-auto-enroll-noauth-"), "host");
  const cleanCloud = new FakeCloud();
  const cleanSupervisor = makeSupervisor(cleanDir);
  assert.deepEqual(
    await runAutoEnroll(directOptions(cleanDir, cleanCloud, cleanSupervisor, { hasAuthority: () => false })),
    { kind: "skipped", reason: "no_authority" },
  );
  assert.deepEqual([cleanCloud.enrollCalls.length, cleanCloud.reads.length, cleanSupervisor.s.starts.length], [0, 0, 0]);
  assert.equal(existsSync(join(cleanDir, AUTO_ENROLL_JOURNAL_FILE)), false);

  // A journal whose device the cloud never committed: one read, no command, nothing published.
  const dir = join(tempRoot(t, "cs-auto-enroll-unlisted-"), "host");
  const cloud = new FakeCloud();
  cloud.offline = true;
  await runAutoEnroll(directOptions(dir, cloud, makeSupervisor(dir)));
  cloud.offline = false;
  cloud.enrollCalls.length = 0;
  const supervisor = makeSupervisor(dir);
  const before = snapshotDir(dir);
  assert.deepEqual(
    await runAutoEnroll(directOptions(dir, cloud, supervisor, { hasAuthority: () => false })),
    { kind: "skipped", reason: "enrollment_unconfirmed" },
  );
  assert.equal(cloud.enrollCalls.length, 0);
  assert.deepEqual(cloud.reads, ["my_host_devices"]);
  assert.equal(supervisor.s.starts.length, 0);
  const after = snapshotDir(dir);
  delete before[AUTO_ENROLL_LOCK_DB];
  delete after[AUTO_ENROLL_LOCK_DB];
  assert.deepEqual(after, before, "an unconfirmed journal is left exactly as it was");

  // A listed device is accepted only when it says outright that it is an active host and matches
  // the whole tuple: owner, device id, generation, signing key and signed encryption key.
  const journal = JSON.parse(readFileSync(join(dir, AUTO_ENROLL_JOURNAL_FILE), "utf8")) as {
    identity: { deviceId: string; identityPubEd25519: string; secretBoxPubX25519: string; secretBoxPubSig: string };
  };
  const exact: CloudDeviceRow = {
    device_id: journal.identity.deviceId,
    owner_user_id: ALICE,
    label: "This Mac",
    device_generation: 1,
    identity_pubkey_ed25519: journal.identity.identityPubEd25519,
    secret_box_pubkey_x25519: journal.identity.secretBoxPubX25519,
    secret_box_pubkey_sig: journal.identity.secretBoxPubSig,
    device_kind: "host",
    revoked_at: null,
  };
  const other = generateHostDeviceIdentity({ deviceId: journal.identity.deviceId, deviceGeneration: 1 });
  const without = (key: keyof CloudDeviceRow) => {
    const row: Record<string, unknown> = { ...exact };
    delete row[key];
    return row;
  };
  const refused: (readonly [string, Record<string, unknown>])[] = [
    ["another signing key", { ...exact, identity_pubkey_ed25519: other.identityPubEd25519 }],
    ["another generation", { ...exact, device_generation: 2 }],
    ["another owner", { ...exact, owner_user_id: BOB }],
    ["revoked", { ...exact, revoked_at: "2026-12-02T00:00:00Z" }],
    ["revoked flag", { ...exact, revoked: true }],
    ["no device_kind field", without("device_kind")],
    ["another device kind", { ...exact, device_kind: "client" }],
    ["no revoked_at field", without("revoked_at")],
    ["revoked_at undefined", { ...exact, revoked_at: undefined }],
    ["another encryption key under the same signing key", { ...exact, secret_box_pubkey_x25519: other.secretBoxPubX25519 }],
    ["another encryption key with its own signature", {
      ...exact, secret_box_pubkey_x25519: other.secretBoxPubX25519, secret_box_pubkey_sig: other.secretBoxPubSig,
    }],
    ["no encryption key field", without("secret_box_pubkey_x25519")],
    ["another signature over the encryption key", { ...exact, secret_box_pubkey_sig: other.secretBoxPubSig }],
  ];
  for (const [label, row] of refused) {
    cloud.devices.clear();
    cloud.devices.set(journal.identity.deviceId, row as unknown as CloudDeviceRow);
    cloud.reads.length = 0;
    const outcome = await runAutoEnroll(directOptions(dir, cloud, supervisor, { hasAuthority: () => false }));
    assert.deepEqual(outcome, { kind: "skipped", reason: "enrollment_unconfirmed" }, label);
    assert.deepEqual(cloud.reads, ["my_host_devices"], label);
    assert.equal(supervisor.s.starts.length, 0, label);
    assert.equal(existsSync(resolveHostStatePaths(dir).enrollmentPath), false, label);
    assert.equal(existsSync(resolveHostStatePaths(dir).identityPath), false, label);
  }
  assert.equal(cloud.enrollCalls.length, 0);

  // The control: the exact row, and nothing else changed, is accepted.
  cloud.devices.clear();
  cloud.devices.set(exact.device_id, exact);
  assert.deepEqual(
    await runAutoEnroll(directOptions(dir, cloud, supervisor, { hasAuthority: () => false })),
    { kind: "reconciled", deviceId: exact.device_id, deviceGeneration: 1, started: true },
  );
});

test("concurrent first runs, in one process and across processes, converge on one device identity", async (t) => {
  const stateDir = join(tempRoot(t, "cs-auto-enroll-race-"), "host");
  const cloud = new FakeCloud();
  const supervisor = makeSupervisor(stateDir);
  const outcomes = await Promise.all(
    Array.from({ length: 8 }, () => runAutoEnroll(directOptions(stateDir, cloud, supervisor))),
  );
  assert.equal(outcomes.filter((o) => o.kind === "enrolled").length, 1, "one run enrolls");
  assert.equal(outcomes.filter((o) => o.kind === "resumed").length, 7, "the rest find the finished enrollment");
  assert.equal(cloud.enrollCalls.length, 1);
  assert.equal(cloud.devices.size, 1);
  assert.equal(supervisor.s.starts.length, 1, "no duplicate host");
  const ids = new Set(outcomes.map((o) => (o.kind === "skipped" ? "skipped" : o.deviceId)));
  assert.equal(ids.size, 1);

  // Another process holds the installation lock: this one sends nothing and creates nothing.
  const crossDir = join(tempRoot(t, "cs-auto-enroll-xproc-"), "host");
  mkdirSync(crossDir, { recursive: true, mode: 0o700 });
  const script = `
    const { withInstallationLock } = await import(${JSON.stringify(AUTO_ENROLL_MODULE)});
    setInterval(() => {}, 1000);
    await withInstallationLock(${JSON.stringify(crossDir)}, async () => {
      process.stdout.write("held\\n");
      // Never settles and is referenced by nothing: the lock must not depend on the garbage
      // collector leaving this critical section alone.
      await new Promise(() => {});
    });
  `;
  const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
    cwd: join(import.meta.dirname, ".."),
    stdio: ["ignore", "pipe", "inherit"],
  });
  t.after(() => child.kill("SIGKILL"));
  await new Promise<void>((resolveHeld, rejectHeld) => {
    let seen = "";
    child.stdout.on("data", (chunk) => {
      seen += String(chunk);
      if (seen.includes("held")) resolveHeld();
    });
    child.once("exit", (code) => rejectHeld(new Error(`lock holder exited early (${code})`)));
  });
  const crossCloud = new FakeCloud();
  const crossSupervisor = makeSupervisor(crossDir);
  // Long enough for the holder to run several collections if its lock handle were collectable.
  await new Promise((resolveWait) => setTimeout(resolveWait, 1_500));
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const blocked = await runAutoEnroll(directOptions(crossDir, crossCloud, crossSupervisor, { lockTimeoutMs: 250 }));
    assert.deepEqual(blocked, { kind: "skipped", reason: "busy" }, `attempt ${attempt}`);
  }
  assert.equal(crossCloud.enrollCalls.length, 0);
  assert.equal(existsSync(join(crossDir, AUTO_ENROLL_JOURNAL_FILE)), false);
  assert.equal(existsSync(join(crossDir, AUTO_ENROLL_LOCK_DB)), true, "the lock file is never removed to get past a holder");

  // The holder is killed. The kernel releases the lock; no timestamp or file removal is involved.
  const exited = once(child, "exit");
  child.kill("SIGKILL");
  await exited;
  const afterCrash = await runAutoEnroll(directOptions(crossDir, crossCloud, crossSupervisor, { lockTimeoutMs: 5_000 }));
  assert.equal(afterCrash.kind, "enrolled");
  assert.equal(crossCloud.devices.size, 1);
  assert.equal(crossSupervisor.s.starts.length, 1);
});

test("an account switch during enrollment starts no host for anyone and overwrites nothing", async (t) => {
  const rig = makeRig(t);
  const switchToBob = () =>
    rig.host.accounts.commitSignedInSession({
      accessToken: fakeJwt({ sub: BOB, session_id: "bob-session" }),
      refreshToken: "bob-refresh",
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
      user: { id: BOB, email: "bob@example.test", displayName: "Bob" },
    });

  // The switch lands after the cloud committed and before the reply is processed.
  rig.cloud.afterCommit = async () => {
    rig.cloud.afterCommit = null;
    await switchToBob();
  };
  await rig.signIn("alice-1");
  await rig.host.whenHostAutomationIdle();

  assert.equal(rig.host.getAuthStateSnapshot().activeAccount?.userId, BOB);
  assert.equal(rig.cloud.devices.size, 1);
  const committed = [...rig.cloud.devices.values()][0]!;
  assert.equal(committed.owner_user_id, ALICE);
  const paths = resolveHostStatePaths(rig.stateDir);
  assert.equal(existsSync(paths.identityPath), false, "no host state is published under a departed account");
  assert.equal(existsSync(paths.enrollmentPath), false);
  assert.equal(rig.supervisor.s.starts.length, 0, "no stale host");
  assert.equal(rig.cloud.enrollCalls.filter((c) => c.userId === BOB).length, 0, "nothing is enrolled for the new account");
  const journalBytes = readFileSync(join(rig.stateDir, AUTO_ENROLL_JOURNAL_FILE), "utf8");
  assert.equal(JSON.parse(journalBytes).owner_user_id, ALICE);
  assert.equal((await hostingState(rig)).state, "foreign_owner", "the new account sees another account's pending host, nothing more");

  // The new account signing in interactively still cannot take over the journaled enrollment.
  await rig.signIn("bob-2", "add-account");
  assert.equal(rig.cloud.enrollCalls.filter((c) => c.userId === BOB).length, 0);
  assert.equal(readFileSync(join(rig.stateDir, AUTO_ENROLL_JOURNAL_FILE), "utf8"), journalBytes, "the journal is not overwritten");
  assert.equal(rig.supervisor.s.starts.length, 0);

  // Back on the original account, with no fresh sign-in: the committed enrollment is finished.
  const aliceLogin = rig.host.getAuthStateSnapshot().accounts.find((a) => a.userId === ALICE)!.loginId;
  const switched = await rig.ipc(DESKTOP_IPC_CHANNELS.AUTH_SWITCH_ACCOUNT, { context: rig.claim(), targetLoginId: aliceLogin });
  assert.equal(switched.ok, true);
  await rig.host.whenHostAutomationIdle();
  assert.equal(rig.cloud.devices.size, 1, "still one device");
  assert.equal(readHostEnrollmentFile(paths)!.owner_user_id, ALICE);
  assert.equal(readHostIdentityFile(paths)!.deviceId, committed.device_id);
  assert.deepEqual(rig.supervisor.s.starts, [{ ownerUserId: ALICE, deviceId: committed.device_id }]);

  // The switch lands after publication, immediately before the start: the state belongs to the
  // initiating owner and the host is not started by the stale operation.
  const lateDir = join(tempRoot(t, "cs-auto-enroll-late-switch-"), "host");
  const lateCloud = new FakeCloud();
  const lateSupervisor = makeSupervisor(lateDir);
  let current = true;
  let clockReads = 0;
  const late = await runAutoEnroll(directOptions(lateDir, lateCloud, lateSupervisor, {
    isCurrent: () => current,
    // The second clock read stamps the enrollment file: the last write of the publication.
    nowMs: () => {
      clockReads += 1;
      if (clockReads === 2) current = false;
      return 1_765_000_000_000;
    },
  }));
  assert.equal(late.kind, "enrolled");
  assert.equal((late as Extract<AutoEnrollOutcome, { kind: "enrolled" }>).started, false);
  assert.equal(lateSupervisor.s.starts.length, 0);
  assert.equal(readHostEnrollmentFile(resolveHostStatePaths(lateDir))!.owner_user_id, ALICE);
});

test("foreign, corrupt, partial, stopped, revoked, hardened and manual installs are left untouched", async (t) => {
  const cases: {
    readonly name: string;
    readonly prepare: (stateDir: string) => void;
    readonly mode?: DesktopLocalHostMode;
    /** Only a host this app does not manage is up at startup. Nothing on disk starts unconfirmed. */
    readonly startedAtStartup?: true;
    readonly expectState: string;
  }[] = [
    { name: "another account's host", prepare: (dir) => void writeEnrolledInstall(dir, BOB), expectState: "foreign_owner" },
    {
      name: "corrupt ownership evidence",
      prepare: (dir) => {
        writeEnrolledInstall(dir, ALICE);
        writeFileSync(join(dir, "host_enrollment.json"), "{ not json", { mode: 0o600 });
      },
      expectState: "ambiguous_state",
    },
    {
      name: "enrollment for a different identity",
      prepare: (dir) => {
        writeEnrolledInstall(dir, ALICE);
        const paths = resolveHostStatePaths(dir);
        writeHostEnrollmentFile(paths, { ...readHostEnrollmentFile(paths)!, device_id: randomUUID() });
      },
      expectState: "ambiguous_state",
    },
    {
      name: "partial legacy state (identity only)",
      prepare: (dir) => writeHostIdentityFile(ensureHostStateDir(dir), generateHostDeviceIdentity({ deviceGeneration: 1 })),
      expectState: "ambiguous_state",
    },
    {
      name: "leftover control key state without an enrollment",
      prepare: (dir) => writePrivateBrokerJsonSync(join(ensureHostStateDir(dir).stateDir, "trusted_control_keys.json"), []),
      expectState: "ambiguous_state",
    },
    {
      name: "a retired identity file",
      prepare: (dir) => writePrivateBrokerJsonSync(join(ensureHostStateDir(dir).stateDir, "device_identity.json.revoked-1"), {}),
      expectState: "ambiguous_state",
    },
    {
      name: "stopped by the owner",
      prepare: (dir) => {
        const identity = writeEnrolledInstall(dir, ALICE);
        writeHostingChoice(dir, { choice: "stopped_by_owner", ownerUserId: ALICE, deviceId: identity.deviceId, nowMs: 1 });
      },
      expectState: "stopped_by_owner",
    },
    {
      name: "removed by the server",
      prepare: (dir) => {
        const identity = writeEnrolledInstall(dir, ALICE);
        writeHostingChoice(dir, { choice: "revoked", ownerUserId: ALICE, deviceId: identity.deviceId, nowMs: 1 });
      },
      expectState: "revoked",
    },
    {
      name: "an unreadable hosting choice",
      prepare: (dir) => {
        writeEnrolledInstall(dir, ALICE);
        writeFileSync(join(dir, HOSTING_CHOICE_FILE), "garbage", { mode: 0o600 });
      },
      expectState: "ambiguous_state",
    },
    { name: "a hardened host on this Mac", prepare: () => undefined, mode: "hardened", startedAtStartup: true, expectState: "running" },
  ];

  for (const testCase of cases) {
    await t.test(testCase.name, async (st) => {
      const rig = makeRig(st as unknown as TestContext);
      testCase.prepare(rig.stateDir);
      if (testCase.mode) rig.supervisor.s.mode = testCase.mode;
      const before = snapshotDir(rig.stateDir);

      await rig.host.initialize();
      const startsBeforeSignIn = rig.supervisor.s.starts.length;
      await rig.signIn("alice-1");
      await rig.ipc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, { context: rig.claim(), workspaceId: "10000000-0000-4000-8000-0000000000aa" });
      await rig.host.whenHostAutomationIdle();

      assert.equal(rig.supervisor.s.starts.length, startsBeforeSignIn, "the sign-in started nothing");
      assert.deepEqual(snapshotDir(rig.stateDir), before, "not one byte of host state changed");
      assert.equal(rig.cloud.enrollCalls.length, 0, "no enrollment command");
      assert.deepEqual(rig.cloud.otherCommands, []);
      const startsAtStartup = rig.supervisor.s.starts.length;
      if (!testCase.startedAtStartup) assert.equal(startsAtStartup, 0, "the host is not started");
      assert.equal((await hostingState(rig)).state, testCase.expectState);
    });
  }

  await t.test("another account's running host discloses nothing about its owner", async (st) => {
    const rig = makeRig(st as unknown as TestContext);
    const identity = writeEnrolledInstall(rig.stateDir, BOB);
    await rig.host.initialize();
    await rig.signIn("alice-1");
    const hosting = await hostingState(rig);
    assert.deepEqual(hosting, {
      state: "foreign_owner",
      hostProfile: "embedded",
      ownedByThisAccount: false,
      deviceId: null,
      deviceGeneration: null,
      pairingMode: null,
      pairingModeExplicit: null,
    });
    assert.equal(JSON.stringify(hosting).includes(identity.deviceId), false);
    assert.equal(JSON.stringify(hosting).includes(BOB), false);
    for (const channel of [DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING]) {
      const res = await rig.ipc(channel, { context: rig.claim() });
      assert.equal(res.ok, false);
      if (!res.ok) assert.equal(res.error.code, "not_local_owner");
    }
    const mode = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { context: rig.claim(), pairingMode: "manual_sas" });
    assert.equal(mode.ok, false);
    if (!mode.ok) assert.equal(mode.error.code, "not_local_owner");
    assert.deepEqual(rig.broker.calls.setPairingMode, []);
    assert.equal(existsSync(join(rig.stateDir, HOSTING_CHOICE_FILE)), false);
  });

  await t.test("a returning manual_sas host resumes under its saved policy, never switched to account_auto", async (st) => {
    const rig = makeRig(st as unknown as TestContext);
    const identity = writeEnrolledInstall(rig.stateDir, ALICE, {
      ...createDefaultHostPolicy({ pairing_mode: "manual_sas" }),
      max_runtime_mode: "auto",
    } as never, rig.cloud);
    const paths = resolveHostStatePaths(rig.stateDir);
    const policyBefore = readFileSync(paths.policyPath, "utf8");
    const identityBefore = readFileSync(paths.identityPath, "utf8");

    await rig.signIn("alice-1");

    assert.equal(rig.cloud.enrollCalls.length, 0, "a returning host is not enrolled again");
    assert.equal(readFileSync(paths.policyPath, "utf8"), policyBefore, "saved policy is kept, ceiling and pairing mode included");
    assert.equal(readFileSync(paths.identityPath, "utf8"), identityBefore);
    assert.deepEqual(rig.supervisor.s.starts, [{ ownerUserId: ALICE, deviceId: identity.deviceId }], "it resumes without a prompt");
    assert.equal(rig.confirms.length, 0);
    assert.deepEqual(rig.broker.calls.setPairingMode, []);
    const hosting = await hostingState(rig);
    assert.equal(hosting.pairingMode, "manual_sas");
    assert.equal(hosting.pairingModeExplicit, true);
  });
});

test("Stop hosting on this Mac survives restart and sign-in until the owner resumes it here", async (t) => {
  const root = tempRoot(t, "cs-auto-enroll-stop-");
  const cloud = new FakeCloud();
  const rig = makeRig(t, { root, cloud });
  await rig.signIn("alice-1");
  assert.equal(rig.supervisor.s.starts.length, 1);
  const deviceId = readHostIdentityFile(resolveHostStatePaths(rig.stateDir))!.deviceId;

  const stopped = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, { context: rig.claim() });
  assert.equal(stopped.ok, true);
  assert.equal((stopped as { data: { state: string } }).data.state, "stopped_by_owner");
  assert.equal(rig.supervisor.s.state, "stopped");
  assert.equal(statSync(join(rig.stateDir, HOSTING_CHOICE_FILE)).mode & 0o777, 0o600);
  const choice = readHostingChoice(rig.stateDir);
  assert.equal(choice.kind, "choice");
  if (choice.kind === "choice") {
    assert.deepEqual(
      [choice.record.choice, choice.record.owner_user_id, choice.record.device_id],
      ["stopped_by_owner", ALICE, deviceId],
    );
  }

  // Every way the app starts a host now leaves it down.
  await rig.host.embeddedHost!.start();
  assert.equal(rig.supervisor.s.state, "stopped");
  assert.equal(rig.supervisor.s.errorCode, "stopped_by_owner");
  await rig.ipc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, { context: rig.claim(), workspaceId: "10000000-0000-4000-8000-0000000000aa" });
  await rig.host.whenHostAutomationIdle();
  assert.equal(rig.supervisor.s.starts.length, 1);
  const setup = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_SETUP_LOCAL, { context: rig.claim() });
  assert.equal(setup.ok, false, "setup is not a way around the stop");
  if (!setup.ok) assert.equal(setup.error.code, "stopped_by_owner");
  assert.equal(rig.confirms.length, 0);
  await rig.host.destroy();

  // Restart, then a new interactive sign-in.
  const again = makeRig(t, { root, cloud });
  await again.host.initialize();
  await again.host.whenHostAutomationIdle();
  assert.equal(again.supervisor.s.starts.length, 0, "stays stopped across restart");
  await again.signIn("alice-2");
  assert.equal(again.supervisor.s.starts.length, 0, "stays stopped across a later sign-in");
  assert.equal(cloud.enrollCalls.length, 1, "and is not enrolled again");
  assert.equal((await hostingState(again)).state, "stopped_by_owner");

  // The real supervisor refuses before it looks at the engine at all.
  const real = new EmbeddedHostSupervisor({
    stateDir: again.stateDir,
    appVersion: "0.9.0",
    apiUrl: API_URL,
    env: {},
    platform: "darwin",
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
  });
  const realStatus = await real.start();
  assert.deepEqual([realStatus.state, realStatus.errorCode], ["stopped", "stopped_by_owner"]);
  assert.equal(real.getVerifiedOwnerSocketPath(), null);

  // Resume needs the owner at this Mac.
  again.confirmAnswer = false;
  const declined = await again.ipc(DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, { context: again.claim() });
  assert.equal(declined.ok, false);
  assert.deepEqual(again.confirms.map((c) => c.kind), ["resume_hosting"]);
  assert.equal(again.supervisor.s.starts.length, 0);
  assert.equal(existsSync(join(again.stateDir, HOSTING_CHOICE_FILE)), true);

  again.confirmAnswer = true;
  const resumed = await again.ipc(DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, { context: again.claim() });
  assert.equal(resumed.ok, true);
  assert.equal((resumed as { data: { state: string } }).data.state, "running");
  assert.equal(existsSync(join(again.stateDir, HOSTING_CHOICE_FILE)), false);
  assert.deepEqual(again.supervisor.s.starts, [{ ownerUserId: ALICE, deviceId }]);
  const realAfter = await real.start();
  assert.notEqual(realAfter.errorCode, "stopped_by_owner", "the real supervisor is no longer blocked");
  await real.stop();

  // A removal the server confirmed cannot be resumed; only a new setup clears it.
  await again.ipc(DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, { context: again.claim() });
  writeHostingChoice(again.stateDir, { choice: "revoked", ownerUserId: ALICE, deviceId, nowMs: 2 });
  const revokedResume = await again.ipc(DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, { context: again.claim() });
  assert.equal(revokedResume.ok, false);
  assert.equal(readHostingChoice(again.stateDir).kind, "choice");
  assert.equal((await hostingState(again)).state, "revoked");
});

test("sign-out and account switch detach the departing account; the host stays bound to its owner", async (t) => {
  const rig = makeRig(t);
  await rig.signIn("alice-1");
  const deviceId = readHostIdentityFile(resolveHostStatePaths(rig.stateDir))!.deviceId;
  const before = snapshotDir(rig.stateDir);

  // A second account signs in. The first account's host keeps running for the first account.
  await rig.signIn("bob-1", "add-account");
  assert.equal(rig.host.getAuthStateSnapshot().activeAccount?.userId, BOB);
  assert.equal(rig.cloud.enrollCalls.filter((c) => c.userId === BOB).length, 0, "a second account never enrolls this Mac");
  assert.equal(rig.supervisor.s.state, "running");
  assert.deepEqual(rig.supervisor.s.starts, [{ ownerUserId: ALICE, deviceId }]);
  const afterSwitch = snapshotDir(rig.stateDir);
  delete before[AUTO_ENROLL_LOCK_DB];
  delete afterSwitch[AUTO_ENROLL_LOCK_DB];
  assert.deepEqual(afterSwitch, before, "the switch rewrites nothing");
  assert.equal((await hostingState(rig)).state, "foreign_owner");

  // The new account cannot act as the local owner.
  for (const [channel, payload] of [
    [DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, {}],
    [DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { pairingMode: "manual_sas" }],
  ] as const) {
    const res = await rig.ipc(channel, { context: rig.claim(), ...payload });
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error.code, "not_local_owner");
  }
  assert.equal(rig.supervisor.s.state, "running");

  // Sign-out of the owner account: stopping is a separate, explicit choice, so the host stays up
  // and nothing durable is recorded.
  const aliceLogin = rig.host.getAuthStateSnapshot().accounts.find((a) => a.userId === ALICE)!.loginId;
  await rig.ipc(DESKTOP_IPC_CHANNELS.AUTH_SWITCH_ACCOUNT, { context: rig.claim(), targetLoginId: aliceLogin });
  const aliceClaim = rig.claim();
  const signedOut = await rig.ipc(DESKTOP_IPC_CHANNELS.AUTH_SIGN_OUT, { context: aliceClaim });
  assert.equal(signedOut.ok, true);
  await rig.host.whenHostAutomationIdle();
  assert.equal(existsSync(join(rig.stateDir, HOSTING_CHOICE_FILE)), false);
  assert.equal(readHostEnrollmentFile(resolveHostStatePaths(rig.stateDir))!.owner_user_id, ALICE);

  // The departed account's claim is dead for every owner action.
  for (const channel of [DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING]) {
    const res = await rig.ipc(channel, { context: aliceClaim });
    assert.equal(res.ok, false);
  }
  const staleMode = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { context: aliceClaim, pairingMode: "account_auto" });
  assert.equal(staleMode.ok, false);
  assert.deepEqual(rig.broker.calls.setPairingMode, []);
});

test("local owner IPC is refused for subframes, foreign origins, stale claims and malformed payloads", async (t) => {
  const rig = makeRig(t);
  await rig.signIn("alice-1");
  const claim = rig.claim();
  const channels = [
    [DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, { context: claim }],
    [DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, { context: claim }],
    [DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { context: claim, pairingMode: "manual_sas" }],
  ] as const;

  const subframe = { url: `${DESKTOP_APP_ORIGIN}/embedded.html` };
  const foreignTop = { url: "https://evil.example/" };
  for (const [channel, payload] of channels) {
    const fromSubframe = await rig.ipc(channel, payload, subframe);
    assert.equal(fromSubframe.ok, false);
    if (!fromSubframe.ok) assert.equal(fromSubframe.error.code, "untrusted_frame", "a same-origin subframe is not the top frame");
    const fromForeign = await rig.ipc(channel, payload, foreignTop);
    assert.equal(fromForeign.ok, false);
    const noFrame = await rig.host.handleIpc(channel, { senderFrame: null } as never, payload);
    assert.equal(noFrame.ok, false);

    const stale = await rig.ipc(channel, { ...payload, context: { ...claim, viewGeneration: claim.viewGeneration + 1 } });
    assert.equal(stale.ok, false);
    const noContext = await rig.ipc(channel, { ...payload, context: undefined });
    assert.equal(noContext.ok, false);
    const extra = await rig.ipc(channel, { ...payload, deviceId: "x" });
    assert.equal(extra.ok, false);
    const token = await rig.ipc(channel, { ...payload, accessToken: "x" });
    assert.equal(token.ok, false);
  }
  for (const pairingMode of [null, "", "auto", "ACCOUNT_AUTO", 1, { mode: "manual_sas" }]) {
    const res = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { context: claim, pairingMode });
    assert.equal(res.ok, false, `pairingMode ${JSON.stringify(pairingMode)}`);
  }

  assert.equal(rig.supervisor.s.state, "running", "nothing was stopped");
  assert.equal(existsSync(join(rig.stateDir, HOSTING_CHOICE_FILE)), false);
  assert.deepEqual(rig.broker.calls.setPairingMode, []);
  assert.equal(rig.confirms.length, 0);

  // The account changes while the owner is looking at the confirmation: the commit is refused.
  await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { context: rig.claim(), pairingMode: "manual_sas" });
  assert.deepEqual(rig.broker.calls.setPairingMode, [{ token: "owner-token", mode: "manual_sas" }]);
  const racing = rig.claim();
  rig.confirmAnswer = true;
  rig.whileConfirming = async () => {
    rig.whileConfirming = null;
    await rig.host.accounts.commitSignedInSession({
      accessToken: fakeJwt({ sub: BOB, session_id: "bob-race" }),
      refreshToken: "bob-race-refresh",
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
      user: { id: BOB, email: "bob@example.test", displayName: "Bob" },
    });
  };
  const raced = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { context: racing, pairingMode: "account_auto" });
  assert.deepEqual(rig.confirms.map((c) => c.kind), ["allow_account_devices"], "the owner was asked, and said yes");
  assert.equal(raced.ok, false, "an account change while the dialog was open refuses the loosening");
  assert.equal(rig.broker.calls.setPairingMode.length, 1, "the broker was not asked to loosen");

  // The response and the dialogs carry no secrets, paths or key material.
  const stateDirText = rig.stateDir;
  for (const request of [{ kind: "resume_hosting" }, { kind: "allow_account_devices" }] as const) {
    const dialog = JSON.stringify(formatLocalHostConfirmationDialog(request));
    assert.equal(dialog.includes(stateDirText), false);
    assert.doesNotMatch(dialog, /[–—]/);
  }
});

test("local owner switch to manual_sas cuts off an active account trusted session at its next operation", async (t) => {
  t.after(() => removeTempDirs());
  const fixture = await setupAccountTrustFixture({ hostProfile: "embedded" });
  t.after(() => fixture.broker.close());
  const { broker, accountKey, sasKey } = fixture;

  // The host state a Desktop enrollment leaves next to the broker's own files.
  const paths = resolveHostStatePaths(fixture.stateDir);
  writeHostIdentityFile(paths, fixture.identity);
  writeHostEnrollmentFile(paths, {
    version: 1,
    device_id: fixture.identity.deviceId,
    device_generation: fixture.identity.deviceGeneration,
    owner_user_id: FIXTURE_OWNER_ID,
    label: "This Mac",
    label_source: "auto",
    cloud_url: API_URL,
    relay_url: "wss://relay.commonswarm.com",
    engine_version: "0.9.0",
    enrolled_at: "2026-12-01T00:00:00.000Z",
    updated_at: "2026-12-01T00:00:00.000Z",
  });

  // The owner socket, answered by the real broker.
  const ownerSocketCalls: string[] = [];
  const brokerIpc: BrokerOwnerIpcPort = {
    getStatus: async () => ({
      device_id: fixture.identity.deviceId,
      device_generation: fixture.identity.deviceGeneration,
      owner_user_id: FIXTURE_OWNER_ID,
      identity_pubkey_ed25519: fixture.identity.identityPubEd25519,
      identity_sas: deriveHostIdentityFingerprints(fixture.identity.identityPubEd25519).sasFingerprint,
      policy: broker.getPolicy(),
      bindings: [],
      trusted_control_keys: broker.getTrustedControlKeys(),
      pairing_mode: broker.getEffectivePairingMode(),
      pairing_mode_explicit: broker.getPolicy().pairing_mode !== undefined,
    }) as never,
    approveControlKey: async () => ({}) as never,
    addOrUpdateBinding: async () => ({}) as never,
    setPairingMode: async (_socket, token, mode) => {
      ownerSocketCalls.push(`${token}:${mode}`);
      const result = broker.setLocalPairingMode(mode);
      return { pairing_mode: result.pairing_mode as "account_auto" | "manual_sas", explicit: result.explicit };
    },
  };
  const rig = makeRig(t, { stateDir: fixture.stateDir, brokerIpc });
  // As after the cloud confirmed this identity as an active host in this process.
  confirmInstalled(fixture.stateDir);
  await rig.host.embeddedHost!.start();
  await rig.host.accounts.commitSignedInSession({
    accessToken: fakeJwt({ sub: FIXTURE_OWNER_ID, session_id: "owner" }),
    refreshToken: "owner-refresh",
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: FIXTURE_OWNER_ID, email: "owner@example.test", displayName: "Owner" },
  });
  await rig.host.whenHostAutomationIdle();
  assert.equal(rig.supervisor.s.state, "running");

  await fixture.admitAccountKey();
  const accountSession = await fixture.establish(accountKey);
  const sasSession = await fixture.establish(sasKey);
  assert.equal((await fixture.sendTurn(accountSession)).kind, "dispatched", "the account trusted session works");
  assert.equal((await hostingState(rig)).pairingMode, "account_auto");

  const switched = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { context: rig.claim(), pairingMode: "manual_sas" });
  assert.equal(switched.ok, true);
  assert.deepEqual((switched as { data: Record<string, unknown> }).data.pairingMode, "manual_sas");
  assert.deepEqual(ownerSocketCalls, ["owner-token:manual_sas"]);
  assert.equal(rig.confirms.length, 0, "tightening never waits for a prompt");

  // By the time the IPC call returned, the account session is gone.
  assert.equal(fixture.closeWasAnnounced(accountSession.sessionId), true);
  assert.equal(fixture.sessionIsOpen(accountSession.sessionId), false);
  const dispatched = fixture.dispatchCount();
  await assert.rejects(() => fixture.sendTurn(accountSession), "its next privileged operation is refused");
  await assert.rejects(() => fixture.sendCommand(accountKey));
  await assert.rejects(() => fixture.establish(accountKey), "and it cannot come back");
  assert.equal(fixture.dispatchCount(), dispatched, "nothing reached the engine");
  // A key the owner approved on this host is unaffected.
  assert.equal((await fixture.sendTurn(sasSession)).kind, "dispatched");

  // Going back to automatic pairing needs the owner at this Mac.
  rig.confirmAnswer = false;
  const refused = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { context: rig.claim(), pairingMode: "account_auto" });
  assert.equal(refused.ok, false);
  assert.deepEqual(rig.confirms.map((c) => c.kind), ["allow_account_devices"]);
  assert.equal(broker.getEffectivePairingMode(), "manual_sas");
  rig.confirmAnswer = true;
  const loosened = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { context: rig.claim(), pairingMode: "account_auto" });
  assert.equal(loosened.ok, true);
  assert.equal(broker.getEffectivePairingMode(), "account_auto");

  // A stopped host has no owner socket: the mode cannot be changed blind.
  await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, { context: rig.claim() });
  const whileStopped = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, { context: rig.claim(), pairingMode: "manual_sas" });
  assert.equal(whileStopped.ok, false);
  assert.equal(ownerSocketCalls.length, 2);
});

test("a new account trusted device is reported once, with nothing identifying in the notice", async (t) => {
  const dir = join(tempRoot(t, "cs-auto-enroll-notify-"), "host");
  ensureHostStateDir(dir);
  const device = randomUUID();
  const keyA = randomUUID();
  const keyB = randomUUID();
  assert.equal(takeNewlyAdmittedAccountDevices(dir, device, []), 0);
  assert.equal(takeNewlyAdmittedAccountDevices(dir, device, [keyA]), 1, "first admission");
  assert.equal(takeNewlyAdmittedAccountDevices(dir, device, [keyA]), 0, "never twice");
  assert.equal(takeNewlyAdmittedAccountDevices(dir, device, [keyA.toUpperCase(), keyB, "not-a-key"]), 1, "only the new key");
  assert.equal(takeNewlyAdmittedAccountDevices(dir, device, [keyA, keyB]), 0, "still recorded after a reread from disk");
  assert.equal(statSync(join(dir, "notified_account_devices.json")).mode & 0o777, 0o600);
  // A new host identity starts over; a damaged record reports nothing instead of everything.
  assert.equal(takeNewlyAdmittedAccountDevices(dir, randomUUID(), [keyA]), 1);
  writeFileSync(join(dir, "notified_account_devices.json"), "{broken", { mode: 0o600 });
  assert.equal(takeNewlyAdmittedAccountDevices(dir, device, [keyA, keyB]), 0);

  // End to end: the real broker admits an account key, Desktop notices on its next pass.
  t.after(() => removeTempDirs());
  const fixture = await setupAccountTrustFixture({ hostProfile: "embedded" });
  t.after(() => fixture.broker.close());
  const paths = resolveHostStatePaths(fixture.stateDir);
  writeHostIdentityFile(paths, fixture.identity);
  writeHostEnrollmentFile(paths, {
    version: 1,
    device_id: fixture.identity.deviceId,
    device_generation: fixture.identity.deviceGeneration,
    owner_user_id: FIXTURE_OWNER_ID,
    label: "This Mac",
    label_source: "auto",
    cloud_url: API_URL,
    relay_url: "wss://relay.commonswarm.com",
    engine_version: "0.9.0",
    enrolled_at: "2026-12-01T00:00:00.000Z",
    updated_at: "2026-12-01T00:00:00.000Z",
  });
  const rig = makeRig(t, { stateDir: fixture.stateDir });
  rig.clock.now = fixture.clock.now;
  // As after the cloud confirmed this identity as an active host in this process.
  confirmInstalled(fixture.stateDir);
  await rig.host.embeddedHost!.start();
  const poll = () => (rig.host as unknown as { reportNewAccountDevices(): void }).reportNewAccountDevices();
  poll();
  assert.equal(rig.notices.count, 0, "a key approved on this host is not an account device");
  await fixture.admitAccountKey();
  poll();
  assert.equal(rig.notices.count, 1);
  poll();
  poll();
  assert.equal(rig.notices.count, 1, "one notice per key");
  await rig.host.embeddedHost!.stop();
  poll();
  assert.equal(rig.notices.count, 1);
});

test("the installation lock serializes writers in one process and rejects a symlinked lock", async (t) => {
  const dir = join(tempRoot(t, "cs-auto-enroll-lock-"), "host");
  const order: string[] = [];
  await Promise.all(
    ["a", "b", "c"].map((name) =>
      withInstallationLock(dir, async () => {
        order.push(`${name}:in`);
        await new Promise((r) => setTimeout(r, 15));
        order.push(`${name}:out`);
      }),
    ),
  );
  assert.deepEqual(order, ["a:in", "a:out", "b:in", "b:out", "c:in", "c:out"]);
  await assert.rejects(() => withInstallationLock(dir, async () => { throw new Error("boom"); }), /boom/);
  assert.equal(await withInstallationLock(dir, async () => "released after a failure"), "released after a failure");

  // A lock path that is a symlink could point the lock at a file another party controls.
  const linkedDir = join(tempRoot(t, "cs-auto-enroll-lock-link-"), "host");
  mkdirSync(linkedDir, { recursive: true, mode: 0o700 });
  const elsewhere = join(tempRoot(t, "cs-auto-enroll-lock-target-"), "target.sqlite");
  writeFileSync(elsewhere, "");
  symlinkSync(elsewhere, join(linkedDir, AUTO_ENROLL_LOCK_DB));
  let entered = false;
  await assert.rejects(() => withInstallationLock(linkedDir, async () => { entered = true; }), /symlinked installation lock/);
  assert.equal(entered, false);
  assert.equal(readFileSync(elsewhere, "utf8"), "", "the link target was not written");
  const linkedCloud = new FakeCloud();
  assert.deepEqual(
    await runAutoEnroll(directOptions(linkedDir, linkedCloud, makeSupervisor(linkedDir))),
    { kind: "skipped", reason: "ambiguous_state" },
    "enrollment fails closed when the lock cannot be trusted",
  );
  assert.equal(linkedCloud.enrollCalls.length, 0);
});

test("a real supervisor that found nothing to start leaves the install clean for unattended enrollment", async (t) => {
  const stateDir = join(tempRoot(t, "cs-auto-enroll-real-supervisor-"), "host");
  const real = new EmbeddedHostSupervisor({
    stateDir,
    appVersion: "0.9.0",
    apiUrl: API_URL,
    env: {},
    platform: "darwin",
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
  });
  assert.equal(real.resolveCurrentMode(), "embedded");
  assert.equal((await real.start()).state, "needs_setup");
  assert.equal(classifyLocalInstall(stateDir).state.kind, "fresh", "what the real supervisor leaves behind is a clean install");

  const cloud = new FakeCloud();
  const outcome = await runAutoEnroll(directOptions(stateDir, cloud, makeSupervisor(stateDir)));
  assert.equal(outcome.kind, "enrolled");
  // The real supervisor now finds a complete enrollment and gets as far as needing the engine,
  // which this build of the test does not bundle.
  const after = await real.start();
  assert.equal(after.ownerUserId, ALICE);
  assert.equal(after.deviceId, [...cloud.devices.keys()][0]);
  assert.notEqual(after.state, "needs_setup");
  assert.notEqual(after.errorCode, "stopped_by_owner");
  await real.stop();
});

test("the preload bridge exposes the local owner actions on their own channels and nothing wider", async () => {
  const invoked: { channel: string; payload: unknown }[] = [];
  const api = createDesktopPreloadApi({
    invoke: async (channel: string, payload: unknown) => {
      invoked.push({ channel, payload });
      return { ok: true, data: null };
    },
    on: () => {},
    removeListener: () => {},
  } as never);
  const context = { loginId: "login", workspaceId: null, viewGeneration: 1 };
  await api.stopHostingOnThisMac({ context });
  await api.resumeHostingOnThisMac({ context });
  await api.setLocalPairingMode({ context, pairingMode: "manual_sas" });
  await api.getLocalHostStatus({ context });
  assert.deepEqual(invoked, [
    { channel: DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, payload: { context } },
    { channel: DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, payload: { context } },
    { channel: DESKTOP_IPC_CHANNELS.HOST_SET_PAIRING_MODE, payload: { context, pairingMode: "manual_sas" } },
    { channel: DESKTOP_IPC_CHANNELS.HOST_GET_STATUS, payload: { context } },
  ]);
  assert.equal(
    Object.keys(api).some((name) => /enroll/i.test(name)),
    false,
    "the renderer has no enrollment entry point",
  );
});

/* ------------------------------------------------------------------ */
/* Removal outranks a stop, and holds even when it cannot be written    */
/* ------------------------------------------------------------------ */

/** The server answers `device_revoked` for this Mac's host through the rename path. */
async function confirmRevocation(rig: Rig, deviceId: string): Promise<void> {
  rig.cloud.revokedDeviceIds.add(deviceId.toLowerCase());
  const renamed = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_RENAME_LOCAL, { context: rig.claim(), label: "Studio Mac" });
  assert.equal(renamed.ok, false);
  if (!renamed.ok) assert.equal(renamed.error.code, "device_revoked");
  // The stop that follows a confirmed removal is not awaited by the caller.
  await new Promise((resolveTick) => setImmediate(resolveTick));
}

/** A real supervisor over the same state directory, asked to start. It spawns nothing here. */
async function realSupervisorStart(stateDir: string) {
  const real = new EmbeddedHostSupervisor({
    stateDir,
    appVersion: "0.9.0",
    apiUrl: API_URL,
    env: {},
    platform: "darwin",
    existsFn: () => false,
    readInstalledBrokerUidFn: () => null,
  });
  const status = await real.start();
  return [status.state, status.errorCode] as const;
}

test("a confirmed removal replaces a recorded stop, and neither restart nor resume brings the removed identity back", async (t) => {
  const root = tempRoot(t, "cs-auto-enroll-revoke-over-stop-");
  const cloud = new FakeCloud();
  const rig = makeRig(t, { root, cloud });
  await rig.signIn("alice-1");
  const deviceId = readHostIdentityFile(resolveHostStatePaths(rig.stateDir))!.deviceId.toLowerCase();
  assert.equal(rig.supervisor.s.starts.length, 1);

  // The owner stops hosting. Then the server confirms this identity was removed.
  assert.equal((await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, { context: rig.claim() })).ok, true);
  const stopRecord = readHostingChoice(rig.stateDir);
  assert.equal(stopRecord.kind === "choice" && stopRecord.record.choice, "stopped_by_owner");
  await confirmRevocation(rig, deviceId);

  // The durable record is now the removal, for this identity.
  const record = readHostingChoice(rig.stateDir);
  assert.equal(record.kind, "choice");
  if (record.kind === "choice") {
    assert.equal(record.record.choice, "revoked", "revoked dominates stopped_by_owner");
    assert.equal(record.record.device_id, deviceId);
  }
  assert.equal((await hostingState(rig)).state, "revoked");

  // Resume is refused before the owner is even asked, clears nothing and starts nothing.
  const resumed = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, { context: rig.claim() });
  assert.equal(resumed.ok, false);
  if (!resumed.ok) assert.equal(resumed.error.code, "local_host_unavailable");
  assert.equal(rig.confirms.length, 0);
  assert.throws(() => clearStoppedByOwnerChoice(rig.stateDir), { code: "host_revoked" });
  assert.equal(rig.supervisor.s.starts.length, 1, "the removed identity was not restarted");
  // A stop can never be written back over the removal.
  const stopAgain = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, { context: rig.claim() });
  assert.equal(stopAgain.ok, false);
  assert.throws(
    () => writeHostingChoice(rig.stateDir, { choice: "stopped_by_owner", ownerUserId: ALICE, deviceId, nowMs: 3 }),
    { code: "host_revoked" },
  );
  const afterAttempts = readHostingChoice(rig.stateDir);
  assert.equal(afterAttempts.kind === "choice" && afterAttempts.record.choice, "revoked");
  // The removal is bound to that identity. A stop for a later identity of this Mac is still
  // recorded, and a stop for the removed one is still refused afterwards.
  const scratch = join(tempRoot(t, "cs-auto-enroll-revoke-scope-"), "host");
  mkdirSync(scratch, { recursive: true, mode: 0o700 });
  const laterDeviceId = randomUUID();
  writeHostingChoice(scratch, { choice: "revoked", ownerUserId: ALICE, deviceId, nowMs: 1 });
  assert.equal(hostingBlockFor(scratch, laterDeviceId).blocked, false);
  assert.throws(
    () => writeHostingChoice(scratch, { choice: "stopped_by_owner", ownerUserId: ALICE, deviceId, nowMs: 2 }),
    { code: "host_revoked" },
  );
  const laterStop = writeHostingChoice(scratch, { choice: "stopped_by_owner", ownerUserId: ALICE, deviceId: laterDeviceId, nowMs: 3 });
  assert.deepEqual([laterStop.choice, laterStop.device_id], ["stopped_by_owner", laterDeviceId]);
  const laterBlock = hostingBlockFor(scratch, laterDeviceId);
  assert.equal(laterBlock.blocked && laterBlock.code, "stopped_by_owner");
  await rig.host.destroy();

  // App restart and a new interactive sign-in. Nothing in memory carries over: the record was
  // written, so the in-memory fence was dropped and the file alone is what blocks from here.
  const again = makeRig(t, { root, cloud });
  await again.host.initialize();
  await again.host.whenHostAutomationIdle();
  await again.signIn("alice-2");
  assert.equal(again.supervisor.s.starts.length, 0, "stays down across restart and sign-in");
  assert.equal(cloud.enrollCalls.filter((call) => call.command.auto_enroll === true).length, 1, "and is not enrolled again");
  assert.equal((await hostingState(again)).state, "revoked");
  const resumedAgain = await again.ipc(DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, { context: again.claim() });
  assert.equal(resumedAgain.ok, false);
  assert.equal(again.confirms.length, 0);
  assert.equal(again.supervisor.s.starts.length, 0);
  assert.deepEqual(await realSupervisorStart(again.stateDir), ["stopped", "host_revoked"]);
  const still = readHostingChoice(again.stateDir);
  assert.equal(still.kind === "choice" && still.record.choice, "revoked");
});

test("a removal whose record cannot be written still stops the host, fences resume, and is written once the disk allows", async (t) => {
  // Fail exactly the write of the hosting choice, as a full disk would.
  let diskFull = false;
  let refusedWrites = 0;
  const realRename = nodeFs.renameSync;
  nodeFs.renameSync = ((from: nodeFs.PathLike, to: nodeFs.PathLike) => {
    if (diskFull && String(to).endsWith(HOSTING_CHOICE_FILE)) {
      refusedWrites += 1;
      throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
    }
    return realRename(from, to);
  }) as typeof nodeFs.renameSync;
  syncBuiltinESMExports();
  t.after(() => {
    nodeFs.renameSync = realRename;
    syncBuiltinESMExports();
  });

  // 1. A running host with no recorded choice.
  const rig = makeRig(t);
  await rig.signIn("alice-1");
  const deviceId = readHostIdentityFile(resolveHostStatePaths(rig.stateDir))!.deviceId.toLowerCase();
  assert.equal(rig.supervisor.s.state, "running");
  diskFull = true;
  await confirmRevocation(rig, deviceId);
  assert.ok(refusedWrites >= 1, "the durable write was attempted and failed");
  assert.equal(existsSync(join(rig.stateDir, HOSTING_CHOICE_FILE)), false, "nothing reached the disk");
  assert.equal(rig.supervisor.s.stops, 1, "host.stop() ran anyway");
  assert.equal(rig.supervisor.s.state, "stopped");
  // The in-memory fence blocks everything the record would have blocked.
  const fenced = readEffectiveHostingChoice(rig.stateDir);
  assert.equal(fenced.kind === "choice" && fenced.record.choice, "revoked");
  assert.equal((await hostingState(rig)).state, "revoked");
  const resumed = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, { context: rig.claim() });
  assert.equal(resumed.ok, false);
  if (!resumed.ok) assert.equal(resumed.error.code, "local_host_unavailable");
  assert.equal(rig.confirms.length, 0);
  const direct = await rig.supervisor.host.start();
  assert.deepEqual([direct.state, direct.errorCode], ["stopped", "host_revoked"], "every start path is fenced");
  assert.deepEqual(await realSupervisorStart(rig.stateDir), ["stopped", "host_revoked"]);
  await rig.ipc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, { context: rig.claim(), workspaceId: "10000000-0000-4000-8000-0000000000aa" });
  await rig.host.whenHostAutomationIdle();
  assert.equal(rig.supervisor.s.starts.length, 1, "host automation does not restart the removed identity");
  assert.equal(existsSync(join(rig.stateDir, HOSTING_CHOICE_FILE)), false, "still nothing on disk");
  const failedSoFar = refusedWrites;
  assert.ok(failedSoFar >= 2, "the write was tried again on later checks");

  // The disk recovers. The next check writes the record, with no further event from the server.
  diskFull = false;
  assert.equal((await hostingState(rig)).state, "revoked");
  const written = readHostingChoice(rig.stateDir);
  assert.equal(written.kind, "choice");
  if (written.kind === "choice") {
    assert.deepEqual([written.record.choice, written.record.device_id, written.record.owner_user_id], ["revoked", deviceId, ALICE]);
  }
  assert.equal(statSync(join(rig.stateDir, HOSTING_CHOICE_FILE)).mode & 0o777, 0o600);
  assert.equal(refusedWrites, failedSoFar);

  // 2. The worst case: the disk still says stopped_by_owner when the removal cannot be written.
  const stopped = makeRig(t);
  await stopped.signIn("alice-1");
  const stoppedDeviceId = readHostIdentityFile(resolveHostStatePaths(stopped.stateDir))!.deviceId.toLowerCase();
  assert.equal((await stopped.ipc(DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, { context: stopped.claim() })).ok, true);
  const stopBytes = readFileSync(join(stopped.stateDir, HOSTING_CHOICE_FILE), "utf8");
  diskFull = true;
  await confirmRevocation(stopped, stoppedDeviceId);
  assert.equal(readFileSync(join(stopped.stateDir, HOSTING_CHOICE_FILE), "utf8"), stopBytes, "the file still says stopped_by_owner");
  assert.equal((await hostingState(stopped)).state, "revoked", "the fence outranks the stop on disk");
  const resumeStopped = await stopped.ipc(DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, { context: stopped.claim() });
  assert.equal(resumeStopped.ok, false, "resume cannot clear the stop and restart the removed identity");
  assert.equal(stopped.confirms.length, 0);
  assert.throws(() => clearStoppedByOwnerChoice(stopped.stateDir), { code: "host_revoked" });
  assert.equal(readFileSync(join(stopped.stateDir, HOSTING_CHOICE_FILE), "utf8"), stopBytes);
  assert.equal(stopped.supervisor.s.starts.length, 1);
  assert.deepEqual(await realSupervisorStart(stopped.stateDir), ["stopped", "host_revoked"]);
  diskFull = false;
  assert.deepEqual(await realSupervisorStart(stopped.stateDir), ["stopped", "host_revoked"]);
  const replaced = readHostingChoice(stopped.stateDir);
  assert.equal(replaced.kind === "choice" && replaced.record.choice, "revoked", "the retry replaced the stop with the removal");
  const resumeAfter = await stopped.ipc(DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, { context: stopped.claim() });
  assert.equal(resumeAfter.ok, false);
  assert.equal(stopped.supervisor.s.starts.length, 1);
});

/* ------------------------------------------------------------------ */
/* A journal is bound to one cloud and to whole, matching keys          */
/* ------------------------------------------------------------------ */

/** A state directory holding only a journal the cloud never answered for. */
async function journaledInstall(t: TestContext, prefix: string) {
  const dir = join(tempRoot(t, prefix), "host");
  const cloud = new FakeCloud();
  cloud.offline = true;
  await runAutoEnroll(directOptions(dir, cloud, makeSupervisor(dir)));
  cloud.offline = false;
  cloud.enrollCalls.length = 0;
  cloud.reads.length = 0;
  const journalPath = join(dir, AUTO_ENROLL_JOURNAL_FILE);
  const read = () => JSON.parse(readFileSync(journalPath, "utf8")) as {
    api_url: string;
    identity: ReturnType<typeof generateHostDeviceIdentity>;
  } & Record<string, unknown>;
  return { dir, cloud, journalPath, read };
}

function withoutLock(snapshot: Record<string, string>): Record<string, string> {
  const copy = { ...snapshot };
  for (const key of Object.keys(copy)) if (key.startsWith(AUTO_ENROLL_LOCK_DB)) delete copy[key];
  return copy;
}

test("a journal written for another cloud origin is never resumed, published or started from", async (t) => {
  assert.equal(canonicalCloudOrigin("https://API.commonswarm.com:443/functions/v1"), "https://api.commonswarm.com");
  for (const bad of ["", "not a url", "file:///etc/passwd", "javascript:alert(1)", "https://user:pw@api.commonswarm.com", 7, null]) {
    assert.equal(canonicalCloudOrigin(bad), null, String(bad));
  }

  // A pending journal, met by an app pointed at another origin.
  const pending = await journaledInstall(t, "cs-auto-enroll-origin-");
  const before = withoutLock(snapshotDir(pending.dir));
  for (const otherOrigin of [
    "https://api.commonswarm.example",
    "http://api.commonswarm.com",
    "https://api.commonswarm.com:8443",
    "https://api.commonswarm.com.attacker.example",
    "not a url",
  ]) {
    const supervisor = makeSupervisor(pending.dir);
    assert.deepEqual(
      await runAutoEnroll(directOptions(pending.dir, pending.cloud, supervisor, { apiUrl: otherOrigin })),
      { kind: "skipped", reason: "cloud_origin_mismatch" },
      otherOrigin,
    );
    assert.deepEqual([pending.cloud.reads.length, pending.cloud.enrollCalls.length, supervisor.s.starts.length], [0, 0, 0], otherOrigin);
    assert.deepEqual(withoutLock(snapshotDir(pending.dir)), before, otherOrigin);
  }

  // A journal whose own origin is not a cloud URL at all is not a journal.
  const broken = await journaledInstall(t, "cs-auto-enroll-origin-bad-");
  writePrivateBrokerJsonSync(broken.journalPath, { ...broken.read(), api_url: "file:///tmp/cloud" });
  assert.deepEqual(classifyLocalInstall(broken.dir).state, { kind: "ambiguous", reason: "journal_unreadable" });

  // A complete enrollment with a leftover journal for another origin: not started, journal kept.
  const leftover = await journaledInstall(t, "cs-auto-enroll-origin-left-");
  const leftJournal = leftover.read();
  const leftPaths = resolveHostStatePaths(leftover.dir);
  writePrivateBrokerJsonSync(leftPaths.policyPath, validateHostPolicy(createDefaultHostPolicy()));
  writeHostIdentityFile(leftPaths, leftJournal.identity);
  writeHostEnrollmentFile(leftPaths, {
    version: 1, device_id: leftJournal.identity.deviceId, device_generation: 1, owner_user_id: ALICE,
    label: "This Mac", label_source: "auto", cloud_url: API_URL, relay_url: null, engine_version: "0.9.0",
    enrolled_at: "2026-12-01T00:00:00.000Z", updated_at: "2026-12-01T00:00:00.000Z",
  });
  leftover.cloud.devices.set(leftJournal.identity.deviceId, {
    device_id: leftJournal.identity.deviceId, owner_user_id: ALICE, label: "This Mac", device_generation: 1,
    identity_pubkey_ed25519: leftJournal.identity.identityPubEd25519,
    secret_box_pubkey_x25519: leftJournal.identity.secretBoxPubX25519,
    secret_box_pubkey_sig: leftJournal.identity.secretBoxPubSig,
    device_kind: "host", revoked_at: null,
  });
  const leftState = classifyLocalInstall(leftover.dir).state;
  assert.equal(leftState.kind === "returning" && leftState.staleJournal, true);
  const leftSupervisor = makeSupervisor(leftover.dir);
  assert.deepEqual(
    await runAutoEnroll(directOptions(leftover.dir, leftover.cloud, leftSupervisor, { apiUrl: "https://api.commonswarm.example" })),
    { kind: "skipped", reason: "cloud_origin_mismatch" },
  );
  assert.equal(leftSupervisor.s.starts.length, 0);
  assert.equal(existsSync(leftover.journalPath), true, "the journal is not removed for another origin");

  // The same origin, spelled differently, is the same cloud.
  const sameOrigin = await runAutoEnroll(
    directOptions(leftover.dir, leftover.cloud, leftSupervisor, { apiUrl: "https://API.commonswarm.com:443/" }),
  );
  assert.equal(sameOrigin.kind, "resumed");
  assert.equal(existsSync(leftover.journalPath), false);
  const pendingSame = await runAutoEnroll(
    directOptions(pending.dir, pending.cloud, makeSupervisor(pending.dir), { apiUrl: "https://api.commonswarm.com/functions/v1" }),
  );
  assert.equal(pendingSame.kind, "enrolled");
});

test("a journal with corrupt or mismatched private keys is refused before any enroll, publish or start", async (t) => {
  const good = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const stranger = generateHostDeviceIdentity({ deviceId: good.deviceId, deviceGeneration: 1 });
  assert.equal(hostIdentityKeypairsAreValid(good), true);

  type Identity = typeof good;
  /** Each entry damages `id` using material from `other`, a different identity with the same device id. */
  const corruptions: (readonly [string, (id: Identity, other: Identity) => unknown])[] = [
    // The private scalar belongs to another key; the JWK still claims the stored public key.
    ["Ed25519 d from another key, x as stored", (id, other) => ({
      ...id, identityPrivEd25519Jwk: { ...id.identityPrivEd25519Jwk, d: other.identityPrivEd25519Jwk.d },
    })],
    ["X25519 d from another key, x as stored", (id, other) => ({
      ...id, secretBoxPrivX25519Jwk: { ...id.secretBoxPrivX25519Jwk, d: other.secretBoxPrivX25519Jwk.d },
    })],
    ["whole Ed25519 private key from another key", (id, other) => ({ ...id, identityPrivEd25519Jwk: other.identityPrivEd25519Jwk })],
    ["whole X25519 private key from another key", (id, other) => ({ ...id, secretBoxPrivX25519Jwk: other.secretBoxPrivX25519Jwk })],
    ["stored Ed25519 public key from another key", (id, other) => ({ ...id, identityPubEd25519: other.identityPubEd25519 })],
    ["stored X25519 public key from another key", (id, other) => ({ ...id, secretBoxPubX25519: other.secretBoxPubX25519 })],
    ["X25519 key and its signature from another identity", (id, other) => ({
      ...id,
      secretBoxPubX25519: other.secretBoxPubX25519,
      secretBoxPrivX25519Jwk: other.secretBoxPrivX25519Jwk,
      secretBoxPubSig: other.secretBoxPubSig,
    })],
    ["a signature that does not bind this X25519 key", (id, other) => ({ ...id, secretBoxPubSig: other.secretBoxPubSig })],
    ["an X25519 key in the Ed25519 slot", (id) => ({ ...id, identityPrivEd25519Jwk: id.secretBoxPrivX25519Jwk })],
    ["a truncated Ed25519 private scalar", (id) => ({
      ...id, identityPrivEd25519Jwk: { ...id.identityPrivEd25519Jwk, d: String(id.identityPrivEd25519Jwk.d).slice(0, 20) },
    })],
    ["a private key that is not a key", (id) => ({ ...id, secretBoxPrivX25519Jwk: { kty: "OKP", crv: "X25519" } })],
    ["an empty private key object", (id) => ({ ...id, identityPrivEd25519Jwk: {} })],
  ];
  for (const [label, corrupt] of corruptions) {
    assert.equal(hostIdentityKeypairsAreValid(corrupt(good, stranger) as never), false, label);

    const install = await journaledInstall(t, "cs-auto-enroll-keys-");
    const journal = install.read();
    assert.equal(classifyLocalInstall(install.dir).state.kind, "pending", `${label}: the journal is sound before it is damaged`);
    const other = generateHostDeviceIdentity({ deviceId: journal.identity.deviceId, deviceGeneration: 1 });
    writePrivateBrokerJsonSync(install.journalPath, { ...journal, identity: corrupt(journal.identity, other) });
    const before = withoutLock(snapshotDir(install.dir));
    assert.deepEqual(classifyLocalInstall(install.dir).state, { kind: "ambiguous", reason: "journal_unreadable" }, label);
    const supervisor = makeSupervisor(install.dir);
    // Even with sign-in authority and a cloud that would accept anything.
    assert.deepEqual(
      await runAutoEnroll(directOptions(install.dir, install.cloud, supervisor)),
      { kind: "skipped", reason: "ambiguous_state" },
      label,
    );
    assert.deepEqual(
      [install.cloud.reads.length, install.cloud.enrollCalls.length, supervisor.s.starts.length],
      [0, 0, 0],
      `${label}: no cloud call and no start`,
    );
    assert.deepEqual(withoutLock(snapshotDir(install.dir)), before, `${label}: nothing published`);
  }

  // A published identity whose keys do not add up is not started either.
  const published = join(tempRoot(t, "cs-auto-enroll-keys-published-"), "host");
  const identity = writeEnrolledInstall(published, ALICE);
  const publishedPaths = resolveHostStatePaths(published);
  writeHostIdentityFile(publishedPaths, {
    ...identity, identityPrivEd25519Jwk: { ...identity.identityPrivEd25519Jwk, d: stranger.identityPrivEd25519Jwk.d },
  });
  assert.deepEqual(classifyLocalInstall(published).state, { kind: "ambiguous", reason: "identity_unreadable" });
  const publishedSupervisor = makeSupervisor(published);
  assert.deepEqual(
    await runAutoEnroll(directOptions(published, new FakeCloud(), publishedSupervisor)),
    { kind: "skipped", reason: "ambiguous_state" },
  );
  assert.equal(publishedSupervisor.s.starts.length, 0);
});

test("a context that goes stale after host.start() returns is never reported started, and only this operation's run is stopped", async (t) => {
  // The account is switched while the broker is being asked who it is.
  const dir = join(tempRoot(t, "cs-auto-enroll-post-start-"), "host");
  const listed = new FakeCloud();
  writeEnrolledInstall(dir, ALICE, undefined, listed);
  const supervisor = makeSupervisor(dir);
  const broker = makeBrokerIpc(dir);
  let current = true;
  const outcome = await runAutoEnroll(directOptions(dir, listed, supervisor, {
    isCurrent: () => current,
    getBrokerStatus: async (socket) => {
      const status = await broker.port.getStatus(socket);
      current = false;
      return status;
    },
  }));
  assert.deepEqual(outcome, { kind: "skipped", reason: "stale_context" });
  assert.equal(supervisor.s.starts.length, 1);
  assert.deepEqual([supervisor.s.stops, supervisor.s.state], [1, "stopped"], "the run this operation started was stopped");

  // A broker that cannot be asked at all: the run this operation started is not left up unverified.
  const silentDir = join(tempRoot(t, "cs-auto-enroll-post-start-silent-"), "host");
  writeEnrolledInstall(silentDir, ALICE, undefined, listed);
  const silent = makeSupervisor(silentDir);
  const unverified = await runAutoEnroll(directOptions(silentDir, listed, silent, {
    getBrokerStatus: async () => {
      throw new Error("owner socket closed");
    },
  }));
  assert.deepEqual(unverified, { kind: "skipped", reason: "start_failed" });
  assert.deepEqual([silent.s.starts.length, silent.s.stops, silent.s.state], [1, 1, "stopped"]);

  // A host that was already running was started by someone else. A stale operation leaves it be.
  const runningDir = join(tempRoot(t, "cs-auto-enroll-post-start-running-"), "host");
  writeEnrolledInstall(runningDir, ALICE, undefined, listed);
  const running = makeSupervisor(runningDir);
  confirmInstalled(runningDir);
  await running.host.start();
  const runningBroker = makeBrokerIpc(runningDir);
  let stillCurrent = true;
  const second = await runAutoEnroll(directOptions(runningDir, listed, running, {
    isCurrent: () => stillCurrent,
    getBrokerStatus: async (socket) => {
      const status = await runningBroker.port.getStatus(socket);
      stillCurrent = false;
      return status;
    },
  }));
  assert.deepEqual(second, { kind: "skipped", reason: "stale_context" });
  assert.deepEqual([running.s.stops, running.s.state, running.s.starts.length], [0, "running", 1]);
});

/* ------------------------------------------------------------------ */
/* The CLI and the app are one writer at a time                         */
/* ------------------------------------------------------------------ */

function deferred<T = void>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((resolveFn) => {
    resolve = resolveFn;
  });
  return { promise, resolve };
}

/** `cswarm host enroll`'s cloud client, over the same fake cloud the app talks to. */
function cliClient(
  cloud: FakeCloud,
  userId: string,
  hooks: { beforeCall?: () => Promise<void>; forceOwner?: string } = {},
) {
  const pinned = { userId, isCurrent: () => true } as unknown as PinnedAccountContext;
  return {
    target: { url: API_URL },
    enrollHostDevice: async (input: Record<string, unknown>) => {
      await hooks.beforeCall?.();
      if (hooks.forceOwner) {
        // A cloud that wrongly accepts the call for another owner. The local commit must still refuse.
        return {
          created: false,
          rotated: false,
          device: {
            ...input, owner_user_id: hooks.forceOwner, device_kind: "host", capabilities: {}, control_key_epoch: 1,
            created_at: null, last_seen_at: null, revoked_at: null,
          },
        };
      }
      const res = await cloud.command<{ device: CloudDeviceRow }>(pinned, {
        commandId: randomUUID(), workspaceId: "account", scope: "account",
        command: { kind: "enroll_host_device", ...input },
      } as unknown as TransportCommandRequest);
      return { created: true, rotated: false, device: res.device };
    },
  } as never;
}

/** What is on disk, and that it is one consistent enrollment the cloud agrees with. */
function assertOneConsistentIdentity(stateDir: string, cloud: FakeCloud | null, label: string) {
  const paths = resolveHostStatePaths(stateDir);
  const identity = readHostIdentityFile(paths);
  const enrollment = readHostEnrollmentFile(paths);
  assert.ok(identity, `${label}: an identity exists`);
  assert.equal(hostIdentityKeypairsAreValid(identity), true, `${label}: the identity is whole`);
  if (enrollment) {
    assert.equal(enrollment.device_id.toLowerCase(), identity.deviceId.toLowerCase(), `${label}: enrollment names the identity`);
    if (cloud) {
      const row = cloud.devices.get(identity.deviceId);
      assert.ok(row, `${label}: the cloud lists the device on disk`);
      assert.equal(row.owner_user_id, enrollment.owner_user_id.toLowerCase(), `${label}: one owner, here and in the cloud`);
      assert.equal(row.identity_pubkey_ed25519, identity.identityPubEd25519, `${label}: one signing key`);
      assert.equal(row.secret_box_pubkey_x25519, identity.secretBoxPubX25519, `${label}: one encryption key`);
    }
  }
  return { identity, enrollment, identityBytes: readFileSync(paths.identityPath, "utf8") };
}

test("cswarm host enroll and unattended enrollment on one fresh state directory never overwrite a key or an owner", async (t) => {
  // 1. The CLI is first and is held inside its cloud call, between its two locked steps.
  {
    const dir = join(tempRoot(t, "cs-enroll-race-cli-first-"), "host");
    const cloud = new FakeCloud();
    const supervisor = makeSupervisor(dir);
    const atCloud = deferred();
    const release = deferred();
    const cli = enrollHost({
      client: cliClient(cloud, BOB, { beforeCall: async () => { atCloud.resolve(); await release.promise; } }),
      stateDir: dir,
    });
    await atCloud.promise;
    const paths = resolveHostStatePaths(dir);
    const cliIdentityBytes = readFileSync(paths.identityPath, "utf8");
    // The app runs to completion in the gap. It finds a writer's unfinished state and stands down.
    assert.deepEqual(await runAutoEnroll(directOptions(dir, cloud, supervisor)), { kind: "skipped", reason: "ambiguous_state" });
    assert.deepEqual([cloud.enrollCalls.length, cloud.reads.length, supervisor.s.starts.length], [0, 0, 0]);
    assert.equal(existsSync(join(dir, AUTO_ENROLL_JOURNAL_FILE)), false, "the app journaled no second candidate");
    assert.equal(readFileSync(paths.identityPath, "utf8"), cliIdentityBytes, "zero key overwrite");
    release.resolve();
    const result = await cli;
    assert.equal(result.identityCreated, true);
    const after = assertOneConsistentIdentity(dir, cloud, "cli first");
    assert.equal(after.identityBytes, cliIdentityBytes, "zero key overwrite");
    assert.equal(after.enrollment?.owner_user_id, BOB);
    assert.equal(cloud.devices.size, 1, "one device in the cloud");
    // Afterwards the app sees another account's host and leaves it exactly as it is.
    const before = withoutLock(snapshotDir(dir));
    assert.deepEqual(await runAutoEnroll(directOptions(dir, cloud, supervisor)), { kind: "skipped", reason: "foreign_owner" });
    assert.deepEqual(withoutLock(snapshotDir(dir)), before);
  }

  // 2. The app is first and is held inside its cloud call, holding the lock. The CLI, for
  //    another account, waits its turn. Even a cloud that accepts its call changes no owner.
  {
    const dir = join(tempRoot(t, "cs-enroll-race-app-first-"), "host");
    const cloud = new FakeCloud();
    const supervisor = makeSupervisor(dir);
    const atCommit = deferred();
    const release = deferred();
    cloud.afterCommit = async () => { atCommit.resolve(); await release.promise; };
    const app = runAutoEnroll(directOptions(dir, cloud, supervisor));
    await atCommit.promise;
    cloud.afterCommit = null;
    const paths = resolveHostStatePaths(dir);
    assert.equal(existsSync(paths.identityPath), false, "the app has published nothing yet");
    let cliReachedCloud = false;
    const cli = enrollHost({
      client: cliClient(cloud, BOB, { beforeCall: async () => { cliReachedCloud = true; }, forceOwner: BOB }),
      stateDir: dir,
    }).then((value) => ({ ok: true as const, value }), (error: unknown) => ({ ok: false as const, error }));
    await new Promise((resolveWait) => setTimeout(resolveWait, 100));
    assert.equal(cliReachedCloud, false, "the CLI is held out while the app is inside its critical section");
    assert.equal(existsSync(paths.identityPath), false, "the CLI created no identity in the gap");
    release.resolve();
    const appOutcome = await app;
    assert.equal(appOutcome.kind, "enrolled");
    const appState = assertOneConsistentIdentity(dir, cloud, "app first");
    const cliOutcome = await cli;
    assert.equal(cliOutcome.ok, false, "the CLI did not take the host over");
    if (!cliOutcome.ok) {
      assert.ok(cliOutcome.error instanceof HostEnrollmentConflictError);
      assert.equal(cliOutcome.error.code, "enrollment_conflict");
    }
    assert.equal(cliReachedCloud, true, "the cloud accepted the call, and the local commit still refused");
    const after = assertOneConsistentIdentity(dir, cloud, "app first, after the CLI");
    assert.equal(after.identityBytes, appState.identityBytes, "zero key overwrite");
    assert.equal(after.enrollment?.owner_user_id, ALICE, "zero owner overwrite");
    assert.equal(readFileSync(paths.enrollmentPath, "utf8").includes(BOB), false);
  }

  // 3. An unfinished app journal is not the CLI's to race past.
  {
    const install = await journaledInstall(t, "cs-enroll-race-journal-");
    const before = withoutLock(snapshotDir(install.dir));
    await assert.rejects(
      enrollHost({ client: cliClient(install.cloud, BOB), stateDir: install.dir }),
      (error: unknown) => error instanceof HostEnrollmentConflictError && error.code === "enrollment_in_progress",
    );
    assert.equal(install.cloud.enrollCalls.length, 0);
    assert.deepEqual(withoutLock(snapshotDir(install.dir)), before, "the CLI wrote nothing");
  }

  // 4. No gates at all: both writers are let go together, many times, in both orders.
  for (let round = 0; round < 12; round += 1) {
    const dir = join(tempRoot(t, "cs-enroll-race-free-"), "host");
    const cloud = new FakeCloud();
    const supervisor = makeSupervisor(dir);
    const paths = resolveHostStatePaths(dir);
    const keysSeen = new Set<string>();
    const noteKey = () => {
      try {
        const raw = JSON.parse(readFileSync(paths.identityPath, "utf8")) as { identityPubEd25519: string; secretBoxPubX25519: string };
        keysSeen.add(`${raw.identityPubEd25519}:${raw.secretBoxPubX25519}`);
      } catch {
        // not published yet
      }
    };
    cloud.onEnrollCommand = noteKey;
    const startCli = () => enrollHost({
      client: cliClient(cloud, BOB, { beforeCall: async () => noteKey() }),
      stateDir: dir,
    }).then(() => "ok", (error: unknown) => String((error as { code?: unknown }).code ?? error));
    const startApp = () => runAutoEnroll(directOptions(dir, cloud, supervisor));
    const [cliResult, appResult] = round % 2 === 0
      ? await Promise.all([startCli(), startApp()])
      : (await Promise.all([startApp(), startCli()])).reverse() as [string, AutoEnrollOutcome];
    noteKey();
    const label = `round ${round} (cli=${cliResult}, app=${(appResult as AutoEnrollOutcome).kind})`;
    assert.equal(keysSeen.size, 1, `${label}: one key was ever on disk`);
    const state = assertOneConsistentIdentity(dir, cloud, label);
    assert.ok(state.enrollment, `${label}: one of the two finished`);
    const owner = state.enrollment.owner_user_id;
    assert.ok(owner === ALICE || owner === BOB, label);
    if ((appResult as AutoEnrollOutcome).kind === "enrolled") assert.equal(owner, ALICE, `${label}: the app's enrollment stands`);
    if (cliResult === "ok") assert.equal(owner, BOB, `${label}: the CLI's enrollment stands`);
    assert.equal(cliResult === "ok" && (appResult as AutoEnrollOutcome).kind === "enrolled", false, `${label}: never both`);
    assert.equal(cloud.devices.size, 1, `${label}: one device in the cloud`);
  }
});

test("across processes, the CLI and the app contend on the same OS lock and still publish one identity and one owner", async (t) => {
  /** `cswarm host enroll` in another process. `pause` holds it in its cloud call until told to go on. */
  const spawnCli = (dir: string, options: { lockTimeoutMs: number; pause?: boolean; owner: string }) => {
    const script = `
      const { enrollHost } = await import(${JSON.stringify(CLI_COMMANDS_MODULE)});
      const options = ${JSON.stringify(options)};
      const client = {
        target: { url: ${JSON.stringify(API_URL)} },
        enrollHostDevice: async (input) => {
          if (options.pause) {
            process.stdout.write("at-cloud\\n");
            await new Promise((resolve) => process.stdin.once("data", resolve));
          }
          return {
            created: true,
            rotated: false,
            device: { ...input, owner_user_id: options.owner, device_kind: "host", capabilities: {}, control_key_epoch: 1,
              created_at: null, last_seen_at: null, revoked_at: null },
          };
        },
      };
      try {
        await enrollHost({ client, stateDir: ${JSON.stringify(dir)}, lockTimeoutMs: options.lockTimeoutMs });
        process.stdout.write("result:ok\\n");
      } catch (error) {
        process.stdout.write("result:" + String(error?.code ?? error?.message) + "\\n");
      }
      process.exit(0);
    `;
    const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
      cwd: join(import.meta.dirname, ".."),
      stdio: ["pipe", "pipe", "inherit"],
    });
    t.after(() => child.kill("SIGKILL"));
    let seen = "";
    child.stdout.on("data", (chunk) => {
      seen += String(chunk);
    });
    const line = async (prefix: string): Promise<string> => {
      const deadline = Date.now() + 30_000;
      for (;;) {
        const found = seen.split("\n").find((entry) => entry.startsWith(prefix));
        if (found !== undefined) return found;
        if (Date.now() > deadline) throw new Error(`no "${prefix}" line from the CLI process; saw: ${seen}`);
        await new Promise((resolveWait) => setTimeout(resolveWait, 20));
      }
    };
    return { child, line };
  };

  // 1. The app holds the OS lock inside its cloud call. A CLI in another process is held out.
  {
    const dir = join(tempRoot(t, "cs-enroll-xproc-app-first-"), "host");
    const cloud = new FakeCloud();
    const supervisor = makeSupervisor(dir);
    const atCommit = deferred();
    const release = deferred();
    cloud.afterCommit = async () => { atCommit.resolve(); await release.promise; };
    const app = runAutoEnroll(directOptions(dir, cloud, supervisor));
    await atCommit.promise;
    cloud.afterCommit = null;
    const paths = resolveHostStatePaths(dir);

    const impatient = spawnCli(dir, { lockTimeoutMs: 300, owner: BOB });
    assert.equal(await impatient.line("result:"), "result:installation_busy", "the kernel lock holds the CLI out");
    assert.equal(existsSync(paths.identityPath), false, "the held out CLI created nothing");
    assert.equal(existsSync(paths.policyPath), false);

    const patient = spawnCli(dir, { lockTimeoutMs: 30_000, owner: BOB });
    await new Promise((resolveWait) => setTimeout(resolveWait, 1_000));
    assert.equal(existsSync(paths.identityPath), false, "the waiting CLI created nothing either");
    release.resolve();
    assert.equal((await app).kind, "enrolled");
    const appState = assertOneConsistentIdentity(dir, cloud, "app first, cross process");
    // The CLI now gets the lock, finds the app's host, and its cloud says yes for another owner.
    assert.equal(await patient.line("result:"), "result:enrollment_conflict");
    const after = assertOneConsistentIdentity(dir, cloud, "app first, after the CLI process");
    assert.equal(after.identityBytes, appState.identityBytes, "zero key overwrite");
    assert.equal(after.enrollment?.owner_user_id, ALICE, "zero owner overwrite");
  }

  // 2. A CLI in another process is first and is held inside its cloud call.
  {
    const dir = join(tempRoot(t, "cs-enroll-xproc-cli-first-"), "host");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const cloud = new FakeCloud();
    const supervisor = makeSupervisor(dir);
    const cli = spawnCli(dir, { lockTimeoutMs: 30_000, pause: true, owner: BOB });
    await cli.line("at-cloud");
    const paths = resolveHostStatePaths(dir);
    const cliIdentityBytes = readFileSync(paths.identityPath, "utf8");
    assert.deepEqual(await runAutoEnroll(directOptions(dir, cloud, supervisor)), { kind: "skipped", reason: "ambiguous_state" });
    assert.deepEqual([cloud.enrollCalls.length, supervisor.s.starts.length], [0, 0]);
    assert.equal(existsSync(join(dir, AUTO_ENROLL_JOURNAL_FILE)), false);
    assert.equal(readFileSync(paths.identityPath, "utf8"), cliIdentityBytes, "zero key overwrite");
    cli.child.stdin.write("go\n");
    assert.equal(await cli.line("result:"), "result:ok");
    const after = assertOneConsistentIdentity(dir, null, "cli first, cross process");
    assert.equal(after.identityBytes, cliIdentityBytes, "zero key overwrite");
    assert.equal(after.enrollment?.owner_user_id, BOB);
    assert.deepEqual(await runAutoEnroll(directOptions(dir, cloud, supervisor)), { kind: "skipped", reason: "foreign_owner" });
    assert.equal(readHostEnrollmentFile(paths)?.owner_user_id, BOB, "zero owner overwrite");
    assert.equal(supervisor.s.starts.length, 0);
  }
});

/* ------------------------------------------------------------------ */
/* A removal that was heard and could not be written, then a relaunch   */
/* ------------------------------------------------------------------ */

/**
 * Set only in the process this file starts to play the app after a relaunch. That process shares
 * no memory with the one that heard the removal: it has the disk and the cloud, nothing else.
 */
const COLD_RESUME_CHILD = process.env.CS_TEST_COLD_RESUME_CHILD;
const COLD_RESUME_CHILD_TEST = "relaunched app: Resume after a recorded stop waits for the cloud";

function cloudRowFromDisk(stateDir: string, revokedAt: string | null) {
  const identity = readHostIdentityFile(resolveHostStatePaths(stateDir))!;
  return {
    device_id: identity.deviceId,
    owner_user_id: ALICE,
    label: "This Mac",
    device_generation: identity.deviceGeneration,
    identity_pubkey_ed25519: identity.identityPubEd25519,
    secret_box_pubkey_x25519: identity.secretBoxPubX25519,
    secret_box_pubkey_sig: identity.secretBoxPubSig,
    device_kind: "host",
    revoked_at: revokedAt,
  } as never;
}

if (COLD_RESUME_CHILD) {
  test(COLD_RESUME_CHILD_TEST, async (t) => {
    const plan = JSON.parse(COLD_RESUME_CHILD) as {
      stoppedRoot: string; plainRoot: string; keptRoot: string; runningRoot: string; out: string;
    };
    const retryTimer = (rig: Rig) =>
      (rig.host as unknown as { hostAutomationRetryTimer: unknown }).hostAutomationRetryTimer;

    // 0. The everyday launch: a restored session, the cloud reachable, nobody touching anything.
    //    The cloud lists the host as active, so it starts with no sign-in and no prompt.
    const online = new FakeCloud();
    online.devices.set("own", cloudRowFromDisk(join(plan.runningRoot, "host"), null));
    const everyday = makeRig(t, { root: plan.runningRoot, cloud: online });
    await everyday.host.initialize();
    await everyday.host.whenHostAutomationIdle();
    assert.equal(everyday.supervisor.s.starts.length, 1, "an unremoved host starts at launch once the cloud lists it");
    assert.equal(everyday.supervisor.s.state, "running");
    assert.deepEqual(online.reads.filter((resource) => resource === "my_host_devices").length, 1);
    assert.equal(online.enrollCalls.length, 0);
    assert.equal(everyday.confirms.length, 0);
    assert.equal(retryTimer(everyday), null);

    const relaunch = async (root: string) => {
      const cloud = new FakeCloud();
      cloud.offline = true;
      const rig = makeRig(t, { root, cloud });
      await rig.host.initialize();
      await rig.host.whenHostAutomationIdle();
      await rig.signIn("alice-2");
      await rig.ipc(DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE, { context: rig.claim(), workspaceId: "10000000-0000-4000-8000-0000000000aa" });
      await rig.host.whenHostAutomationIdle();
      rig.confirmAnswer = true;
      return rig;
    };
    const resume = (rig: Rig) => rig.ipc(DESKTOP_IPC_CHANNELS.HOST_RESUME_HOSTING, { context: rig.claim() });

    // 1. A recorded stop, and a removal only the dead process knew of. The cloud is out of reach.
    const stopped = await relaunch(plan.stoppedRoot);
    const choicePath = join(stopped.stateDir, HOSTING_CHOICE_FILE);
    const stopRecord = readFileSync(choicePath, "utf8");
    assert.equal(JSON.parse(stopRecord).choice, "stopped_by_owner", "the disk shows only the owner's stop");
    const offlineResume = await resume(stopped);
    assert.equal(offlineResume.ok, false, "Resume is refused while the cloud cannot confirm the host");
    if (!offlineResume.ok) assert.equal(offlineResume.error.code, "local_host_unconfirmed");
    assert.deepEqual(stopped.confirms.map((c) => c.kind), ["resume_hosting"], "the owner did ask for it");
    assert.equal(readFileSync(choicePath, "utf8"), stopRecord, "the recorded stop is intact");
    assert.equal(stopped.supervisor.s.starts.length, 0, "nothing was started");
    assert.deepEqual(await realSupervisorStart(stopped.stateDir), ["stopped", "stopped_by_owner"]);
    // The cloud comes back and says removed. Resume is refused for good and the removal is written.
    stopped.cloud.offline = false;
    stopped.cloud.devices.set("removed", cloudRowFromDisk(stopped.stateDir, "2026-12-09T00:00:00.000Z"));
    const removedResume = await resume(stopped);
    assert.equal(removedResume.ok, false);
    if (!removedResume.ok) assert.equal(removedResume.error.code, "local_host_unavailable");
    assert.equal(stopped.supervisor.s.starts.length, 0);
    const written = readHostingChoice(stopped.stateDir);
    assert.equal(written.kind === "choice" && written.record.choice, "revoked");
    assert.equal((await hostingState(stopped)).state, "revoked");

    // 2. No record at all, cloud out of reach: launch, sign-in and navigation start nothing.
    const plain = await relaunch(plan.plainRoot);
    assert.equal(existsSync(join(plain.stateDir, HOSTING_CHOICE_FILE)), false);
    assert.equal(plain.supervisor.s.starts.length, 0, "a host found on disk is not started unconfirmed");
    assert.equal(plain.supervisor.s.errorCode, "revocation_unconfirmed");
    assert.ok(plain.cloud.reads.includes("my_host_devices"), "the cloud was asked");
    assert.notEqual(retryTimer(plain), null, "and will be asked again without waiting for a sign-in");
    assert.deepEqual(await realSupervisorStart(plain.stateDir), ["stopped", "revocation_unconfirmed"]);

    // 3. The control: a stop nobody followed with a removal. Offline it waits; online it resumes.
    const kept = await relaunch(plan.keptRoot);
    const keptOffline = await resume(kept);
    assert.equal(keptOffline.ok, false);
    assert.equal(existsSync(join(kept.stateDir, HOSTING_CHOICE_FILE)), true);
    kept.cloud.offline = false;
    kept.cloud.devices.set("kept", cloudRowFromDisk(kept.stateDir, null));
    const keptOnline = await resume(kept);
    assert.equal(keptOnline.ok, true);
    assert.equal((keptOnline as { data: { state: string } }).data.state, "running");
    assert.equal(kept.supervisor.s.starts.length, 1);
    assert.equal(existsSync(join(kept.stateDir, HOSTING_CHOICE_FILE)), false);

    writeFileSync(plan.out, "done");
  });
}

test("after a restart, Resume does not bring back a host whose removal could not be written", async (t) => {
  // The hosting choice cannot be written for the rest of this process's life.
  let diskFull = false;
  let refusedWrites = 0;
  const realRename = nodeFs.renameSync;
  nodeFs.renameSync = ((from: nodeFs.PathLike, to: nodeFs.PathLike) => {
    if (diskFull && String(to).endsWith(HOSTING_CHOICE_FILE)) {
      refusedWrites += 1;
      throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
    }
    return realRename(from, to);
  }) as typeof nodeFs.renameSync;
  syncBuiltinESMExports();
  t.after(() => {
    nodeFs.renameSync = realRename;
    syncBuiltinESMExports();
  });
  const enrolledRig = async (prefix: string, stop: boolean) => {
    const root = tempRoot(t, prefix);
    const rig = makeRig(t, { root });
    await rig.signIn("alice-1");
    assert.equal(rig.supervisor.s.state, "running");
    if (stop) {
      const stopped = await rig.ipc(DESKTOP_IPC_CHANNELS.HOST_STOP_HOSTING, { context: rig.claim() });
      assert.equal(stopped.ok, true);
    }
    return { root, rig, deviceId: readHostIdentityFile(resolveHostStatePaths(rig.stateDir))!.deviceId.toLowerCase() };
  };
  const stopped = await enrolledRig("cs-auto-enroll-cold-stopped-", true);
  const plain = await enrolledRig("cs-auto-enroll-cold-plain-", false);
  const kept = await enrolledRig("cs-auto-enroll-cold-kept-", true);
  const running = await enrolledRig("cs-auto-enroll-cold-running-", false);

  diskFull = true;
  await confirmRevocation(stopped.rig, stopped.deviceId);
  await confirmRevocation(plain.rig, plain.deviceId);
  assert.ok(refusedWrites >= 2, "both durable writes were attempted and failed");
  const onDisk = readHostingChoice(stopped.rig.stateDir);
  assert.equal(onDisk.kind === "choice" && onDisk.record.choice, "stopped_by_owner", "the disk still shows only the stop");
  assert.equal(existsSync(join(plain.rig.stateDir, HOSTING_CHOICE_FILE)), false, "the disk shows nothing at all");
  const known = readEffectiveHostingChoice(stopped.rig.stateDir);
  assert.equal(known.kind === "choice" && known.record.choice, "revoked", "this process knows");
  for (const each of [stopped, plain, kept, running]) await each.rig.host.destroy();

  // A cloud that cannot be reached during an enrollment that is still pending arms no timer:
  // unattended enrollment is never sent again on a clock.
  const pendingCloud = new FakeCloud();
  pendingCloud.offline = true;
  const pending = makeRig(t, { cloud: pendingCloud });
  await pending.signIn("alice-1");
  assert.equal(classifyLocalInstall(pending.stateDir).state.kind, "pending");
  assert.equal(pendingCloud.enrollCalls.length, 1);
  assert.equal((pending.host as unknown as { hostAutomationRetryTimer: unknown }).hostAutomationRetryTimer, null);

  // The app is launched again: a new process over the same three installs.
  const out = join(stopped.root, "relaunch-done");
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    CS_TEST_COLD_RESUME_CHILD: JSON.stringify({
      stoppedRoot: stopped.root, plainRoot: plain.root, keptRoot: kept.root, runningRoot: running.root, out,
    }),
  };
  delete env.NODE_TEST_CONTEXT;
  const child = spawn(
    process.execPath,
    ["--import", "tsx", "--test-name-pattern", COLD_RESUME_CHILD_TEST, import.meta.filename],
    { cwd: join(import.meta.dirname, ".."), env, stdio: ["ignore", "pipe", "pipe"] },
  );
  t.after(() => child.kill("SIGKILL"));
  let output = "";
  child.stdout.on("data", (chunk) => (output += String(chunk)));
  child.stderr.on("data", (chunk) => (output += String(chunk)));
  const [code] = (await once(child, "exit")) as [number | null];
  assert.equal(code, 0, output);
  assert.equal(existsSync(out), true, `the relaunched app ran nothing:\n${output}`);
});

test("checking a running identity against directory rows never grants clearance or records a stale removal", (t) => {
  const dir = join(tempRoot(t, "cs-auto-enroll-running-"), "host");
  const identity = writeEnrolledInstall(dir, ALICE);
  const active = cloudRowFromDisk(dir, null);
  const removed = cloudRowFromDisk(dir, "2026-12-09T00:00:00.000Z");
  assert.equal(hostDirectoryConfirmation([active], identity, ALICE), "active");
  assert.equal(hasColdStartClearance(dir, API_URL), false);
  assert.equal(hostDirectoryConfirmation([], identity, ALICE), "unconfirmed");
  assert.equal(hostDirectoryConfirmation([active, removed], identity, ALICE), "revoked");
  assert.equal(readHostingChoice(dir).kind, "none", "the supervisor must first verify the same run still owns the answer");
});

test("only the cloud's exact, active row for this identity clears a host found on disk to start", async (t) => {
  const active = "2026-12-09T00:00:00.000Z";
  const stranger = generateHostDeviceIdentity({ deviceGeneration: 1 });
  type Row = Record<string, unknown>;
  const cases: {
    readonly name: string;
    readonly rows: (own: Row) => unknown;
    readonly current?: false;
    readonly expect: "active" | "revoked" | "unconfirmed" | "unavailable";
    readonly recorded?: true;
  }[] = [
    { name: "no row at all", rows: () => [], expect: "unconfirmed" },
    { name: "no device list", rows: () => null, expect: "unconfirmed" },
    { name: "another generation", rows: (own) => [{ ...own, device_generation: 2 }], expect: "unconfirmed" },
    { name: "another signing key", rows: (own) => [{ ...own, identity_pubkey_ed25519: stranger.identityPubEd25519 }], expect: "unconfirmed" },
    { name: "another encryption key", rows: (own) => [{ ...own, secret_box_pubkey_x25519: stranger.secretBoxPubX25519 }], expect: "unconfirmed" },
    { name: "another account's row", rows: (own) => [{ ...own, owner_user_id: BOB }], expect: "unconfirmed" },
    { name: "another account's removed row", rows: (own) => [{ ...own, owner_user_id: BOB, revoked_at: active }], expect: "unconfirmed" },
    { name: "not a host", rows: (own) => [{ ...own, device_kind: "client" }], expect: "unconfirmed" },
    { name: "no removal field", rows: (own) => [Object.fromEntries(Object.entries(own).filter(([key]) => key !== "revoked_at"))], expect: "unconfirmed" },
    { name: "another device only", rows: (own) => [{ ...own, device_id: stranger.deviceId }], expect: "unconfirmed" },
    { name: "an answer for an account no longer current", rows: (own) => [own], current: false, expect: "unconfirmed" },
    { name: "removed", rows: (own) => [{ ...own, revoked_at: active }], expect: "revoked", recorded: true },
    { name: "removed, next to a stale active copy", rows: (own) => [own, { ...own, revoked_at: active }], expect: "revoked", recorded: true },
    { name: "the exact active row", rows: (own) => [{ ...own, device_id: String(own.device_id).toUpperCase() }], expect: "active" },
  ];
  for (const testCase of cases) {
    const dir = join(tempRoot(t, "cs-auto-enroll-confirm-"), "host");
    const identity = writeEnrolledInstall(dir, ALICE);
    const own: Row = {
      device_id: identity.deviceId, owner_user_id: ALICE, label: "This Mac", device_kind: "host",
      device_generation: identity.deviceGeneration, identity_pubkey_ed25519: identity.identityPubEd25519,
      secret_box_pubkey_x25519: identity.secretBoxPubX25519, secret_box_pubkey_sig: identity.secretBoxPubSig,
      revoked_at: null,
    };
    let current = true;
    const answer = await confirmHostActiveWithCloud({
      stateDir: dir,
      apiUrl: API_URL,
      userId: ALICE,
      isCurrent: () => current,
      read: async () => {
        if (testCase.current === false) current = false;
        return { devices: testCase.rows(own) } as Record<string, unknown>;
      },
    });
    assert.equal(answer, testCase.expect, testCase.name);
    assert.equal(hasColdStartClearance(dir, API_URL), testCase.expect === "active", testCase.name);
    const choice = readHostingChoice(dir);
    assert.equal(choice.kind === "choice" && choice.record.choice === "revoked", testCase.recorded === true, testCase.name);
    const supervisor = makeSupervisor(dir);
    const started = await supervisor.host.start();
    assert.equal(started.state, testCase.expect === "active" ? "running" : "stopped", testCase.name);
    assert.equal(started.errorCode, testCase.expect === "active" ? null : testCase.recorded ? "host_revoked" : "revocation_unconfirmed", testCase.name);
  }

  // A cloud that does not answer clears nothing, and a removal heard later takes a clearance back.
  const dir = join(tempRoot(t, "cs-auto-enroll-confirm-late-"), "host");
  const cloud = new FakeCloud();
  const identity = writeEnrolledInstall(dir, ALICE, undefined, cloud);
  const pinned = { userId: ALICE } as unknown as PinnedAccountContext;
  const ask = () => confirmHostActiveWithCloud({
    stateDir: dir, apiUrl: API_URL, userId: ALICE, isCurrent: () => true, read: (input) => cloud.read(pinned, input as TransportReadRequest),
  });
  cloud.offline = true;
  assert.equal(await ask(), "unavailable");
  assert.equal(hasColdStartClearance(dir, API_URL), false);
  cloud.offline = false;
  assert.equal(await ask(), "active");
  assert.equal(hasColdStartClearance(dir, API_URL), true);

  // The clearance is for the confirmed cloud, owner, generation and keys, not for a device id.
  assert.equal(hasColdStartClearance(dir, "https://api.commonswarm.example"), false, "another cloud origin");
  assert.equal(hasColdStartClearance(dir, "https://API.commonswarm.com:443/functions/v1"), true, "the same origin, spelled differently");
  const livePaths = resolveHostStatePaths(dir);
  const confirmedIdentity = readHostIdentityFile(livePaths)!;
  const confirmedEnrollment = readHostEnrollmentFile(livePaths)!;
  const sameDevice = (generation: number) => generateHostDeviceIdentity({ deviceId: confirmedIdentity.deviceId, deviceGeneration: generation });
  const installs: [string, () => void][] = [
    ["a rotated generation", () => {
      writeHostIdentityFile(livePaths, sameDevice(2));
      writeHostEnrollmentFile(livePaths, { ...confirmedEnrollment, device_generation: 2 });
    }],
    ["new keys at the same generation", () => writeHostIdentityFile(livePaths, sameDevice(1))],
    ["another encryption key", () => writeHostIdentityFile(livePaths, {
      ...confirmedIdentity, secretBoxPubX25519: sameDevice(1).secretBoxPubX25519,
    })],
    ["another signing key alone", () => writeHostIdentityFile(livePaths, {
      ...confirmedIdentity, identityPubEd25519: sameDevice(1).identityPubEd25519,
    })],
    ["another generation alone", () => {
      writeHostIdentityFile(livePaths, { ...confirmedIdentity, deviceGeneration: 2 });
      writeHostEnrollmentFile(livePaths, { ...confirmedEnrollment, device_generation: 2 });
    }],
    ["another attestation alone", () => writeHostIdentityFile(livePaths, {
      ...confirmedIdentity, secretBoxPubSig: sameDevice(1).secretBoxPubSig,
    })],
    ["an enrollment generation change alone", () => writeHostEnrollmentFile(livePaths, {
      ...confirmedEnrollment, device_generation: 2,
    })],
    ["another owner", () => writeHostEnrollmentFile(livePaths, { ...confirmedEnrollment, owner_user_id: BOB })],
  ];
  for (const [name, install] of installs) {
    install();
    assert.equal(hasColdStartClearance(dir, API_URL), false, name);
    const refused = await makeSupervisor(dir).host.start();
    assert.deepEqual([refused.state, refused.errorCode], ["stopped", "revocation_unconfirmed"], name);
    writeHostIdentityFile(livePaths, confirmedIdentity);
    writeHostEnrollmentFile(livePaths, confirmedEnrollment);
    assert.equal(hasColdStartClearance(dir, API_URL), true, `${name}: the confirmed identity, installed again, is still confirmed`);
  }
  recordHostRevocation(dir, { ownerUserId: ALICE, deviceId: identity.deviceId, nowMs: 1 });
  assert.equal(hasColdStartClearance(dir, API_URL), false, "a removal takes the clearance back");
  confirmInstalled(dir);
  assert.equal(hasColdStartClearance(dir, API_URL), false, "and nothing gives it back to a removed identity");
});

test("after a key rotation the running app asks the cloud about the new generation and starts only once it is listed", async (t) => {
  const rig = makeRig(t);
  await rig.signIn("alice-1");
  assert.equal(rig.supervisor.s.starts.length, 1);
  const paths = resolveHostStatePaths(rig.stateDir);
  const generationOne = readHostIdentityFile(paths)!;

  // The host goes down and its keys are rotated: same device id, generation 2.
  await rig.supervisor.host.stop();
  const generationTwo = generateHostDeviceIdentity({ deviceId: generationOne.deviceId, deviceGeneration: 2 });
  writeHostIdentityFile(paths, generationTwo);
  writeHostEnrollmentFile(paths, { ...readHostEnrollmentFile(paths)!, device_generation: 2 });
  const readsBefore = rig.cloud.reads.filter((resource) => resource === "my_host_devices").length;

  // A restart in the same process, the way a crash restart asks for one. The cloud still lists
  // generation 1, so nothing starts, and the cloud was asked.
  const refused = await rig.host.embeddedHost!.start();
  assert.deepEqual([refused.state, refused.errorCode], ["stopped", "revocation_unconfirmed"]);
  await rig.host.whenHostAutomationIdle();
  assert.equal(rig.supervisor.s.starts.length, 1, "generation 2 does not run on generation 1's confirmation");
  assert.equal(rig.cloud.reads.filter((resource) => resource === "my_host_devices").length, readsBefore + 1);

  // The cloud lists generation 2. The next refused start leads to a confirmation and a start.
  rig.cloud.devices.set(generationTwo.deviceId, {
    ...rig.cloud.devices.get(generationOne.deviceId)!,
    device_generation: 2,
    identity_pubkey_ed25519: generationTwo.identityPubEd25519,
    secret_box_pubkey_x25519: generationTwo.secretBoxPubX25519,
    secret_box_pubkey_sig: generationTwo.secretBoxPubSig,
  });
  await rig.host.embeddedHost!.start();
  await rig.host.whenHostAutomationIdle();
  assert.equal(rig.supervisor.s.starts.length, 2);
  assert.equal(rig.supervisor.s.state, "running");
  assert.equal(rig.cloud.enrollCalls.length, 1, "nothing was enrolled again");
});
