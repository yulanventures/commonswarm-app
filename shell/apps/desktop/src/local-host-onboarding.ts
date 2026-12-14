/**
 * Main-process zero-sudo local host onboarding for CommonSwarm Desktop (v0.3.0 PR C).
 *
 * Security invariants:
 * - Every mutating operation (`setupEmbeddedLocalHost`, `pairLocalHostControlKey`,
 *   `launchNativeLocalAgent`) requires main-process-owned user confirmation
 *   (`confirmAction`), bound to the exact operation, signed-in account, and verified
 *   device/key/launch target — NEVER a renderer-supplied boolean.
 * - Account-generation fencing (`assertCurrent()`) is re-checked before and after EVERY
 *   `await` (including immediately after confirmation) so an account switch, workspace
 *   change, or sign-out immediately aborts any in-flight enrollment, pairing, or binding.
 * - Direct local pairing runs strictly against a verified local `owner.sock`, pinning the
 *   exact `(owner_user_id, device_id, device_generation, identity_pubkey_ed25519)` tuple
 *   against BOTH cloud `my_host_devices` AND the verified local endpoint (re-checked
 *   after confirmation), and verifying that the P-256 `OwnerControlKey` is active in
 *   cloud `my_owner_control_keys` before calling `approve_control_key` with the
 *   main-process-only `ownerAuthToken`.
 * - Native agent launch records a private `0600` resumable operation journal keyed by
 *   `operationId` with stable idempotent `command_id` / `binding_id` values so retrying
 *   after a partial cloud or local bind failure never creates a duplicate agent seat.
 * - Remote hosts always retain full two-way SAS verification in Settings.
 * - Local provider CLI detection checks executable bits via `fs.accessSync(..., X_OK)`
 *   only and NEVER executes or spawns arbitrary user binaries.
 */
import { grantColdStartClearance } from "./hosting-choice.ts";
import { deriveDefaultRelayUrl, repairLegacyRelayUrl } from "./embedded-relay.js";
import { randomUUID } from "node:crypto";
import {
  accessSync,
  chmodSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, hostname } from "node:os";
import { delimiter, isAbsolute, join } from "node:path";
import { RUNTIME_MODES, type RuntimeMode } from "../../../../src/host/engine-adapter/types.js";
import { generateHostDeviceIdentity, type HostDeviceIdentity } from "../../../../src/host/broker/crypto.js";
import { BrokerIpcClient } from "../../../../src/host/broker/ipc.js";
import {
  BrokerPolicyError,
  DEFAULT_NEW_HOST_MAX_RUNTIME_MODE,
  type LocalBindingRecord,
  type TrustedControlKeyRecord,
  type TrustedDelegatedLeadKeyRecord,
  readPrivateBrokerJsonEntrySync,
  validateHostPolicy,
  validateTrustedDelegatedLeadKeyInput,
} from "../../../../src/host/broker/policy.js";
import {
  deriveHostIdentityFingerprints,
  deriveP256ControlKeyFingerprints,
} from "../../../../src/host/cli/fingerprints.js";
import {
  type BrokerLiveThreadBindingResolution,
  type BrokerOwnerStatusResult,
  getBrokerOwnerStatus,
} from "../../../../src/host/cli/owner-ipc.js";
import {
  ensureHostStateDir,
  ensureInitialHostPolicyFile,
  hasExistingHostIdentityOrEnrollment,
  readHostEnrollmentFile,
  readHostIdentityFile,
  readRequiredHostPolicyFile,
  writeHostEnrollmentFile,
  writeHostIdentityFile,
  type HostEnrollmentMetadata,
} from "../../../../src/host/cli/state.js";
import { withHostEnrollmentLock } from "../../../../src/host/cli/enrollment-lock.js";
import type { DesktopLocalHostStatus, EmbeddedHostSupervisor } from "./embedded-host.ts";

export interface DetectedLocalProvider {
  readonly id: string;
  readonly label: string;
  readonly engineProvider: string;
  readonly installed: boolean;
}

export interface LocalProviderCatalogEntry {
  readonly id: string;
  readonly label: string;
  readonly engineProvider: string;
  readonly binaries: readonly string[];
}

export const LOCAL_PROVIDER_CATALOG: readonly LocalProviderCatalogEntry[] = Object.freeze([
  Object.freeze({ id: "codex", label: "Codex", engineProvider: "codex", binaries: ["codex"] }),
  Object.freeze({ id: "claude", label: "Claude Code", engineProvider: "claudeAgent", binaries: ["claude"] }),
  Object.freeze({ id: "gemini", label: "Gemini CLI", engineProvider: "gemini", binaries: ["gemini"] }),
  Object.freeze({ id: "cursor", label: "Grok Build", engineProvider: "cursor", binaries: ["cursor-agent", "cursor"] }),
  Object.freeze({ id: "grok", label: "Grok", engineProvider: "grok", binaries: ["grok"] }),
  Object.freeze({ id: "opencode", label: "OpenCode", engineProvider: "opencode", binaries: ["opencode"] }),
  Object.freeze({ id: "fx", label: "fx", engineProvider: "fx", binaries: ["fx"] }),
  Object.freeze({ id: "kiro", label: "Kiro", engineProvider: "kiro", binaries: ["kiro-cli"] }),
  Object.freeze({ id: "muse", label: "Muse", engineProvider: "muse", binaries: ["muse"] }),
  Object.freeze({ id: "pi", label: "Pi", engineProvider: "pi", binaries: ["pi"] }),
  Object.freeze({ id: "antigravity", label: "Antigravity", engineProvider: "antigravity", binaries: ["agy"] }),
  Object.freeze({ id: "hermes", label: "Hermes", engineProvider: "hermes", binaries: ["hermes"] }),
  Object.freeze({ id: "openclaw", label: "OpenClaw", engineProvider: "openclaw", binaries: ["openclaw"] }),
]);

export const ALLOWED_NATIVE_AGENT_PROVIDERS: ReadonlySet<string> = Object.freeze(
  new Set(LOCAL_PROVIDER_CATALOG.map((entry) => entry.engineProvider)),
);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class LocalHostOnboardingError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "LocalHostOnboardingError";
    this.code = code;
  }
}

function isExecutableFile(candidate: string): boolean {
  try {
    accessSync(candidate, fsConstants.X_OK);
    const st = lstatSync(candidate);
    if (st.isFile()) return true;
    if (st.isSymbolicLink()) {
      const target = realpathSync(candidate);
      return lstatSync(target).isFile();
    }
    return false;
  } catch {
    return false;
  }
}

let cachedDetectedProviders: {
  readonly pathEnv: string;
  readonly home: string;
  readonly expiresAtMs: number;
  readonly providers: readonly DetectedLocalProvider[];
} | null = null;
const DETECT_LOCAL_PROVIDERS_TTL_MS = 10_000;

export function invalidateDetectedLocalProvidersCache(): void {
  cachedDetectedProviders = null;
}

/**
 * Inspect standard executable directories for supported local agent CLIs without
 * ever executing any discovered binary or exposing host filesystem paths to the renderer.
 */
export function detectInstalledLocalProviders(options: {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly userHome?: string;
  readonly isExecutableFn?: (candidatePath: string) => boolean;
  readonly refresh?: boolean;
} = {}): readonly DetectedLocalProvider[] {
  const isDefaultCall = !options.env && !options.userHome && !options.isExecutableFn;
  const env = options.env ?? process.env;
  const home = options.userHome ?? homedir();
  const pathEnv = env.PATH ?? "";
  if (
    isDefaultCall &&
    options.refresh !== true &&
    cachedDetectedProviders &&
    cachedDetectedProviders.pathEnv === pathEnv &&
    cachedDetectedProviders.home === home &&
    cachedDetectedProviders.expiresAtMs > Date.now()
  ) {
    return cachedDetectedProviders.providers;
  }
  const checkExec = options.isExecutableFn ?? isExecutableFile;
  const searchDirs = new Set<string>();

  for (const rawDir of pathEnv.split(delimiter)) {
    const dir = rawDir.trim();
    if (dir.length > 0 && isAbsolute(dir)) {
      searchDirs.add(dir);
    }
  }
  for (const fallback of [
    join(home, ".local", "bin"),
    join(home, ".npm-global", "bin"),
    join(home, ".bun", "bin"),
    "/opt/homebrew/bin",
    "/usr/local/bin",
  ]) {
    if (isAbsolute(fallback)) {
      searchDirs.add(fallback);
    }
  }

  const dirs = [...searchDirs];
  const providers = Object.freeze(
    LOCAL_PROVIDER_CATALOG.map((entry) => {
      const installed = entry.binaries.some((bin) =>
        dirs.some((dir) => checkExec(join(dir, bin))),
      );
      return Object.freeze({
        id: entry.id,
        label: entry.label,
        engineProvider: entry.engineProvider,
        installed,
      });
    }),
  );
  if (isDefaultCall) {
    cachedDetectedProviders = {
      pathEnv,
      home,
      expiresAtMs: Date.now() + DETECT_LOCAL_PROVIDERS_TTL_MS,
      providers,
    };
  }
  return providers;
}

export interface OnboardingCommandPort {
  command(input: {
    readonly commandId: string;
    readonly workspaceId: string;
    readonly scope?: "workspace" | "account";
    readonly command: Readonly<Record<string, unknown>>;
  }): Promise<Record<string, unknown>>;
  read(input: {
    readonly resource: string;
    readonly workspaceId?: string;
    readonly payload?: Readonly<Record<string, unknown>>;
  }): Promise<Record<string, unknown>>;
}

export interface BrokerOwnerIpcPort {
  getStatus(socketPath: string): Promise<BrokerOwnerStatusResult>;
  approveControlKey(
    socketPath: string,
    ownerAuthToken: string | null,
    key: Omit<TrustedControlKeyRecord, "approved_at" | "revoked_at">,
  ): Promise<TrustedControlKeyRecord>;
  approveDelegatedLeadKey?(
    socketPath: string,
    ownerAuthToken: string | null,
    key: Omit<TrustedDelegatedLeadKeyRecord, "approved_at" | "revoked_at">,
  ): Promise<TrustedDelegatedLeadKeyRecord>;
  revokeDelegatedLeadKeyLocally?(
    socketPath: string,
    ownerAuthToken: string | null,
    keyId: string,
  ): Promise<{ readonly revoked: boolean }>;
  addOrUpdateBinding(
    socketPath: string,
    ownerAuthToken: string | null,
    binding: LocalBindingRecord,
  ): Promise<LocalBindingRecord>;
  resolveLiveThreadBinding?(
    socketPath: string,
    ownerAuthToken: string | null,
    threadId: string,
  ): Promise<BrokerLiveThreadBindingResolution>;
  setPairingMode?(
    socketPath: string,
    ownerAuthToken: string | null,
    pairingMode: "account_auto" | "manual_sas",
  ): Promise<{ readonly pairing_mode: "account_auto" | "manual_sas"; readonly explicit: boolean }>;
}

interface PooledOwnerSocketEntry {
  readonly key: string;
  readonly socketPath: string;
  readonly ownerAuthToken: string | null;
  readonly client: BrokerIpcClient;
  readonly connectPromise: Promise<void>;
  connected: boolean;
  inFlight: number;
  idleTimer: ReturnType<typeof setTimeout> | null;
  draining: boolean;
  closed: boolean;
}

const POOLED_OWNER_SOCKET_IDLE_MS = 15_000;
const pooledOwnerSockets = new Map<string, PooledOwnerSocketEntry>();
const IDEMPOTENT_OWNER_IPC_METHODS = new Set<string>([
  "status",
  "resolve_stock_binding",
  "authorize_stock_settings",
  "list_stock_side_chats",
  "list_bindings",
  "resolve_live_thread_binding",
  "add_local_binding",
]);

function isOwnerIpcDisconnectError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code =
    "code" in err && typeof (err as { code?: unknown }).code === "string"
      ? (err as { code: string }).code
      : "";
  if (
    code === "ipc_closed" ||
    code === "ipc_not_connected" ||
    code === "EPIPE" ||
    code === "ECONNRESET" ||
    code === "ECONNREFUSED" ||
    code === "ENOENT"
  ) {
    return true;
  }
  const msg = err instanceof Error ? err.message : "";
  return /closed|not connected|disconnect|EPIPE|ECONNRESET|ECONNREFUSED|ENOENT/i.test(msg);
}

function isOwnerIpcAuthError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code =
    "code" in err && typeof (err as { code?: unknown }).code === "string"
      ? (err as { code: string }).code
      : "";
  return code === "owner_auth_required" || code === "unauthorized" || code === "invalid_owner_auth_token";
}

function ownerSocketPoolKey(socketPath: string, ownerAuthToken: string | null): string {
  return `${socketPath}\0${ownerAuthToken === null ? "null" : `tok:${ownerAuthToken}`}`;
}

function closePooledOwnerSocketEntry(entry: PooledOwnerSocketEntry): void {
  if (pooledOwnerSockets.get(entry.key) === entry) {
    pooledOwnerSockets.delete(entry.key);
  }
  if (entry.idleTimer) {
    clearTimeout(entry.idleTimer);
    entry.idleTimer = null;
  }
  if (entry.closed) return;
  entry.closed = true;
  entry.client.close();
}

function retirePooledOwnerSocketEntry(entry: PooledOwnerSocketEntry, forceClose: boolean): void {
  if (pooledOwnerSockets.get(entry.key) === entry) {
    pooledOwnerSockets.delete(entry.key);
  }
  if (entry.idleTimer) {
    clearTimeout(entry.idleTimer);
    entry.idleTimer = null;
  }
  if (forceClose || entry.inFlight <= 0) {
    closePooledOwnerSocketEntry(entry);
    return;
  }
  entry.draining = true;
}

export function closePooledOwnerSocket(socketPath?: string): void {
  if (!socketPath) {
    for (const entry of [...pooledOwnerSockets.values()]) {
      closePooledOwnerSocketEntry(entry);
    }
    pooledOwnerSockets.clear();
    return;
  }
  for (const entry of [...pooledOwnerSockets.values()]) {
    if (entry.socketPath === socketPath) {
      closePooledOwnerSocketEntry(entry);
    }
  }
}

function borrowPooledOwnerSocket(socketPath: string, ownerAuthToken: string | null): PooledOwnerSocketEntry {
  const key = ownerSocketPoolKey(socketPath, ownerAuthToken);
  // On non-null auth-token rotation (e.g. token-A -> token-B after broker restart),
  // immediately close and drop stale authenticated sockets bound to that exact socketPath.
  // Unauthenticated (`null`) status probes and active authenticated calls use separate
  // pool entries and must never evict or close each other mid-flight.
  if (ownerAuthToken !== null) {
    for (const candidate of [...pooledOwnerSockets.values()]) {
      if (
        candidate.socketPath === socketPath &&
        candidate.ownerAuthToken !== null &&
        candidate.ownerAuthToken !== ownerAuthToken
      ) {
        closePooledOwnerSocketEntry(candidate);
      }
    }
  }
  const existing = pooledOwnerSockets.get(key);
  if (existing && !existing.closed && !existing.draining) {
    if (existing.connected && !existing.client.isConnected()) {
      closePooledOwnerSocketEntry(existing);
    } else {
      if (existing.idleTimer) {
        clearTimeout(existing.idleTimer);
        existing.idleTimer = null;
      }
      return existing;
    }
  }
  const entry: PooledOwnerSocketEntry = {
    key,
    socketPath,
    ownerAuthToken,
    client: null as unknown as BrokerIpcClient,
    connectPromise: Promise.resolve(),
    connected: false,
    inFlight: 0,
    idleTimer: null,
    draining: false,
    closed: false,
  };
  const evict = () => {
    closePooledOwnerSocketEntry(entry);
  };
  const client = new BrokerIpcClient(
    socketPath,
    ownerAuthToken !== null
      ? { authField: "owner_auth_token", authToken: ownerAuthToken, onDisconnect: evict }
      : { onDisconnect: evict },
  );
  const connectPromise = client
    .connect()
    .then(() => {
      entry.connected = true;
    })
    .catch((err) => {
      evict();
      throw err;
    });
  Object.assign(entry, { client, connectPromise });
  pooledOwnerSockets.set(key, entry);
  return entry;
}

async function callViaPooledOwnerSocket<TResult>(
  socketPath: string,
  ownerAuthToken: string | null,
  method: string,
  params: Record<string, unknown>,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<TResult> {
  signal?.throwIfAborted();
  const entry = borrowPooledOwnerSocket(socketPath, ownerAuthToken);
  entry.inFlight += 1;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let onAbort: (() => void) | null = null;
  try {
    const work = (async () => {
      await entry.connectPromise;
      signal?.throwIfAborted();
      return await entry.client.call<TResult>(method, params);
    })();
    // Prevent unhandled rejections if timeout or caller abort wins the race.
    void work.catch(() => {});
    const timeout = new Promise<never>((_, rejectTimeout) => {
      timer = setTimeout(() => {
        retirePooledOwnerSocketEntry(entry, false);
        rejectTimeout(new LocalHostOnboardingError("broker_timeout", `Local broker ${method} timed out.`));
      }, timeoutMs);
      timer.unref?.();
    });
    const abortPromise = signal
      ? new Promise<never>((_, rejectAbort) => {
          onAbort = () => rejectAbort(signal.reason ?? new Error("Aborted"));
          if (signal.aborted) {
            onAbort();
            return;
          }
          signal.addEventListener("abort", onAbort, { once: true });
        })
      : null;
    return await Promise.race(abortPromise ? [work, timeout, abortPromise] : [work, timeout]);
  } catch (err) {
    if (!signal?.aborted || entry.closed) {
      const forceClose = isOwnerIpcDisconnectError(err) || isOwnerIpcAuthError(err);
      retirePooledOwnerSocketEntry(entry, forceClose);
    }
    throw err;
  } finally {
    if (signal && onAbort) {
      signal.removeEventListener("abort", onAbort);
    }
    if (timer) clearTimeout(timer);
    entry.inFlight = Math.max(0, entry.inFlight - 1);
    if (entry.draining && entry.inFlight === 0) {
      closePooledOwnerSocketEntry(entry);
    } else if (!entry.closed && entry.inFlight === 0 && pooledOwnerSockets.get(entry.key) === entry) {
      if (entry.idleTimer) clearTimeout(entry.idleTimer);
      entry.idleTimer = setTimeout(() => {
        if (entry.inFlight === 0 && pooledOwnerSockets.get(entry.key) === entry) {
          closePooledOwnerSocketEntry(entry);
        }
      }, POOLED_OWNER_SOCKET_IDLE_MS);
      entry.idleTimer.unref?.();
    }
  }
}

export async function callAuthenticatedOwnerSocket<TResult>(
  socketPath: string,
  ownerAuthToken: string | null,
  method: string,
  params: Record<string, unknown>,
  timeoutMs = 5_000,
  signal?: AbortSignal,
): Promise<TResult> {
  try {
    return await callViaPooledOwnerSocket<TResult>(socketPath, ownerAuthToken, method, params, timeoutMs, signal);
  } catch (err) {
    const retryable =
      !signal?.aborted &&
      IDEMPOTENT_OWNER_IPC_METHODS.has(method) &&
      isOwnerIpcDisconnectError(err);
    if (!retryable) throw err;
    const existing = pooledOwnerSockets.get(ownerSocketPoolKey(socketPath, ownerAuthToken));
    if (existing) {
      closePooledOwnerSocketEntry(existing);
    }
    return await callViaPooledOwnerSocket<TResult>(socketPath, ownerAuthToken, method, params, timeoutMs, signal);
  }
}

const RUNTIME_MODE_DIALOG_LABELS: Readonly<Record<RuntimeMode, string>> = Object.freeze({
  "approval-required": "Ask permission",
  "auto-accept-edits": "Auto-accept edits",
  auto: "Auto",
  "full-access": "Full access",
});

const RUNTIME_MODE_DIALOG_DESCRIPTIONS: Readonly<Record<RuntimeMode, string>> = Object.freeze({
  "approval-required": "Ask before edits and commands.",
  "auto-accept-edits": "Approve file edits automatically; ask before commands.",
  auto: "Approve safe edits and checks automatically; ask before risky commands.",
  "full-access": "Run commands with your user account's permissions without prompts (opt-in only).",
});

export interface ConfigureEmbeddedRuntimeLimitResult {
  readonly changed: boolean;
  readonly previousMaxRuntimeMode: RuntimeMode;
  readonly maxRuntimeMode: RuntimeMode;
}

export interface RuntimeLimitDialogOptions {
  readonly title: string;
  readonly message: string;
  readonly detail: string;
  readonly buttons: string[];
  readonly defaultId: number;
  readonly cancelId: number;
  readonly noLink: true;
}

export function formatRuntimeLimitDialogOptions(current: RuntimeMode): RuntimeLimitDialogOptions {
  const modeDescriptions = RUNTIME_MODES.map(
    (mode) => `${RUNTIME_MODE_DIALOG_LABELS[mode]}${mode === current ? " (Current)" : ""}: ${RUNTIME_MODE_DIALOG_DESCRIPTIONS[mode]}`,
  ).join("\n");
  return {
    title: "This Mac Runtime Limit",
    message: "Choose the highest permission level agents on this Mac can use",
    detail: [
      `This Mac maximum (current): ${RUNTIME_MODE_DIALOG_LABELS[current]}. Individual agents can still use a stricter agent permission.`,
      "",
      modeDescriptions,
    ].join("\n"),
    buttons: [
      "Cancel",
      ...RUNTIME_MODES.map((mode) =>
        mode === current
          ? `${RUNTIME_MODE_DIALOG_LABELS[mode]} (Current)`
          : RUNTIME_MODE_DIALOG_LABELS[mode],
      ),
    ],
    defaultId: 0,
    cancelId: 0,
    noLink: true,
  };
}

export function resolveRuntimeLimitDialogSelection(responseIndex: number): RuntimeMode | undefined {
  if (!Number.isInteger(responseIndex) || responseIndex < 1 || responseIndex > RUNTIME_MODES.length) {
    return undefined;
  }
  return RUNTIME_MODES[responseIndex - 1];
}

export interface ConfigureEmbeddedRuntimeLimitOptions {
  readonly brokerIpc?: Pick<BrokerOwnerIpcPort, "getStatus">;
  readonly updatePolicy?: (
    socketPath: string,
    ownerAuthToken: string,
    params: { readonly max_runtime_mode: RuntimeMode; readonly expected_max_runtime_mode: RuntimeMode },
  ) => Promise<unknown>;
}

/** Main-process native dialog action. Only the embedded host's verified socket and
 * per-boot owner token may change its policy. */
export async function configureEmbeddedRuntimeLimit(
  host: Pick<EmbeddedHostSupervisor, "getVerifiedOwnerSocketPath" | "getOwnerAuthToken">,
  userId: string,
  isCurrent: () => boolean,
  choose: (current: RuntimeMode) => Promise<RuntimeMode | undefined>,
  options: ConfigureEmbeddedRuntimeLimitOptions = {},
): Promise<ConfigureEmbeddedRuntimeLimitResult> {
  const socket = host.getVerifiedOwnerSocketPath();
  const token = host.getOwnerAuthToken();
  if (!socket || !token) throw new Error("Start the embedded host first.");
  const brokerIpc = options.brokerIpc ?? defaultBrokerOwnerIpcPort;
  const status = await brokerIpc.getStatus(socket);
  if (
    status.owner_user_id?.toLowerCase() !== userId.toLowerCase() ||
    !isCurrent() ||
    host.getVerifiedOwnerSocketPath() !== socket ||
    host.getOwnerAuthToken() !== token
  ) {
    throw new Error("Sign in as the owner of this host.");
  }
  const current = status.policy.max_runtime_mode;
  const next = await choose(current);
  // Revalidate caller context and verified host identity before returning ANY mode-bearing
  // result (including cancel/unchanged branches) or mutating policy.
  if (!isCurrent() || host.getVerifiedOwnerSocketPath() !== socket || host.getOwnerAuthToken() !== token) {
    throw new Error("The account or host changed. Open the setting again.");
  }
  if (!next || current === next) {
    return {
      changed: false,
      previousMaxRuntimeMode: current,
      maxRuntimeMode: current,
    };
  }
  const updatePolicy =
    options.updatePolicy ??
    ((socketPath, ownerAuthToken, params) =>
      callAuthenticatedOwnerSocket(socketPath, ownerAuthToken, "update_policy", params));
  await updatePolicy(socket, token, {
    max_runtime_mode: next,
    expected_max_runtime_mode: current,
  });
  // Post-update disclosure fence: revalidate caller context and host identity after broker
  // acknowledgement before returning previousMaxRuntimeMode/maxRuntimeMode.
  if (!isCurrent() || host.getVerifiedOwnerSocketPath() !== socket || host.getOwnerAuthToken() !== token) {
    throw new Error("The account or host changed. Open the setting again.");
  }
  return {
    changed: true,
    previousMaxRuntimeMode: current,
    maxRuntimeMode: next,
  };
}

export const defaultBrokerOwnerIpcPort: BrokerOwnerIpcPort = Object.freeze({
  getStatus: (socketPath: string) =>
    callAuthenticatedOwnerSocket<BrokerOwnerStatusResult>(socketPath, null, "status", {}, 5_000),
  setPairingMode: (
    socketPath: string,
    ownerAuthToken: string | null,
    pairingMode: "account_auto" | "manual_sas",
  ) =>
    callAuthenticatedOwnerSocket<{ readonly pairing_mode: "account_auto" | "manual_sas"; readonly explicit: boolean }>(
      socketPath,
      ownerAuthToken,
      "set_pairing_mode",
      { pairing_mode: pairingMode },
    ),
  approveControlKey: (
    socketPath: string,
    ownerAuthToken: string | null,
    key: Omit<TrustedControlKeyRecord, "revoked_at" | "approved_at">,
  ) =>
    callAuthenticatedOwnerSocket<TrustedControlKeyRecord>(
      socketPath,
      ownerAuthToken,
      "approve_control_key",
      { key },
    ),
  approveDelegatedLeadKey: (
    socketPath: string,
    ownerAuthToken: string | null,
    key: Omit<TrustedDelegatedLeadKeyRecord, "approved_at" | "revoked_at">,
  ) =>
    callAuthenticatedOwnerSocket<TrustedDelegatedLeadKeyRecord>(
      socketPath,
      ownerAuthToken,
      "approve_delegated_lead_key",
      { key },
    ),
  revokeDelegatedLeadKeyLocally: (
    socketPath: string,
    ownerAuthToken: string | null,
    keyId: string,
  ) =>
    callAuthenticatedOwnerSocket<{ readonly revoked: boolean }>(
      socketPath,
      ownerAuthToken,
      "revoke_delegated_lead_key_locally",
      { key_id: keyId },
    ),
  addOrUpdateBinding: (
    socketPath: string,
    ownerAuthToken: string | null,
    binding: LocalBindingRecord,
  ) =>
    callAuthenticatedOwnerSocket<LocalBindingRecord>(
      socketPath,
      ownerAuthToken,
      "add_local_binding",
      { binding },
    ),
  resolveLiveThreadBinding: (
    socketPath: string,
    ownerAuthToken: string | null,
    threadId: string,
  ) =>
    callAuthenticatedOwnerSocket<BrokerLiveThreadBindingResolution>(
      socketPath,
      ownerAuthToken,
      "resolve_live_thread_binding",
      { thread_id: threadId },
    ),
});

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export type PairableClientKind = "web" | "desktop" | "mobile" | "cli";

export const PAIRABLE_CLIENT_KINDS: ReadonlySet<string> = Object.freeze(
  new Set<PairableClientKind>(["web", "desktop", "mobile", "cli"]),
);

export type LocalHostConfirmationRequest =
  | { readonly kind: "pair_stock_client"; readonly clientSas: string }
  | { readonly kind: "resume_hosting" }
  | { readonly kind: "allow_account_devices" }
  | {
      readonly kind: "setup_local_host";
      readonly accountLabel?: string;
      readonly pairDesktop?: boolean;
      readonly maxRuntimeMode?: RuntimeMode;
      readonly userId: string;
      readonly label: string;
      readonly apiUrl: string;
    }
  | {
      readonly kind: "pair_local_host";
      readonly userId: string;
      readonly deviceId: string;
      readonly deviceGeneration: number;
      readonly hostSasFingerprint: string;
      readonly keyId: string;
      readonly keyFingerprintSha256: string;
      readonly clientSasFingerprint: string;
      readonly keyLabel: string;
      readonly clientKind: PairableClientKind;
      readonly clientKindAuthoritative: boolean;
    }
  | { readonly kind: "channel_exposure_notice" }
  | { readonly kind: "enable_channel_wake"; readonly workspaceId: string; readonly principalId: string; readonly provider: string }
  | {
      readonly kind: "launch_native_agent";
      readonly userId: string;
      readonly workspaceId: string;
      readonly name: string;
      readonly provider: string;
      readonly cwd: string;
      readonly deviceId: string;
    }
  | {
      readonly kind: "enroll_delegated_lead_key";
      readonly userId: string;
      readonly workspaceId: string;
      readonly leadPrincipalId: string;
      readonly grantId: string;
      readonly deviceId: string;
      readonly deviceGeneration: number;
      readonly hostSasFingerprint: string;
      readonly keyId: string;
      readonly keyFingerprintSha256: string;
      readonly keyLabel: string;
      readonly capabilities: readonly string[];
      readonly allowedProviders: readonly string[];
      readonly maxRuntimeMode: string;
      readonly allowedWorkspaceRoots: readonly string[];
    }
  | {
      readonly kind: "mcp_stdio_connector";
      readonly action: "add_or_update" | "enable" | "remove";
      readonly userId: string;
      readonly workspaceId: string;
      readonly name: string;
      readonly executablePath: string;
      readonly argv: readonly string[];
      readonly cwd: string;
    };

export type ConfirmLocalHostActionFn = (request: LocalHostConfirmationRequest) => Promise<boolean>;

export interface FormattedConfirmationDialog {
  readonly title: string;
  readonly message: string;
  readonly detail: string;
  readonly confirmButtonLabel: string;
}

export function formatLocalHostConfirmationDialog(
  request: LocalHostConfirmationRequest,
): FormattedConfirmationDialog {
  switch (request.kind) {
    case "setup_local_host": {
      const ceilingMode = request.maxRuntimeMode ?? DEFAULT_NEW_HOST_MAX_RUNTIME_MODE;
      const ceilingLabel = RUNTIME_MODE_DIALOG_LABELS[ceilingMode];
      return Object.freeze({
        title: "Set up this Mac",
        message: `Enroll "${request.label}" as a CommonSwarm local host?`,
        detail: [
          request.accountLabel || new URL(request.apiUrl).host,
          ...(request.pairDesktop ? ["Allow CommonSwarm Desktop on this Mac to launch agents."] : []),
          `Runtime limit: ${ceilingLabel} (Full access still requires explicit opt-in; change anytime in Settings).`,
        ].join("\n"),
        confirmButtonLabel: "Set up this Mac",
      });
    }
    case "resume_hosting":
      return {
        title: "Resume hosting",
        message: "Resume hosting on this Mac?",
        detail: "Agents for your account can run on this Mac again.",
        confirmButtonLabel: "Resume hosting",
      };
    case "allow_account_devices":
      return {
        title: "Pair devices automatically",
        message: "Let devices signed in to your account use this Mac without manual pairing?",
        detail: "You can require manual pairing again at any time.",
        confirmButtonLabel: "Pair automatically",
      };
    case "pair_stock_client":
      return {
        title: "Approve stock client",
        message: "Allow this client to use the local host?",
        detail: `Compare the fingerprint on the requesting client to ${request.clientSas}.`,
        confirmButtonLabel: "Approve client",
      };
    case "pair_local_host": {
      const clientKindText = request.clientKindAuthoritative
        ? request.clientKind
        : `${request.clientKind} (claimed)`;
      return Object.freeze({
        title: "Approve control key",
        message: `Approve "${request.keyLabel}" (${clientKindText}) for this Mac?`,
        detail: [
          "Compare the Client SAS below against the SAS shown on the requesting client before approving. A cloud key label alone is not enough.",
          "",
          `Client SAS: ${request.clientSasFingerprint}`,
          `Host SAS: ${request.hostSasFingerprint}`,
          `Client type: ${clientKindText}`,
          `Control key: ${request.keyId}`,
          `Key SHA-256: ${request.keyFingerprintSha256}`,
          `Device: ${request.deviceId} (gen ${request.deviceGeneration})`,
          `Account: ${request.userId}`,
          "",
          "After approving, confirm the Host SAS above on the requesting client to pin this Mac.",
        ].join("\n"),
        confirmButtonLabel: "Approve on this Mac",
      });
    }
    case "channel_exposure_notice":
      return {
        title: "Agent added to a channel",
        message: "This agent will read teammates' messages, so it now asks before running commands in this thread.",
        detail: "",
        confirmButtonLabel: "OK",
      };
    case "enable_channel_wake":
      return {
        title: "Allow your channel mentions on this Mac?",
        message: `Allow only your own channel mentions to wake this agent with ${request.provider}?`,
        detail: `Workspace: ${request.workspaceId}\nAgent: ${request.principalId}\nChannel turns run with approval required.`,
        confirmButtonLabel: "Allow my mentions",
      };
    case "launch_native_agent":
      return Object.freeze({
        title: "Launch local agent",
        message: `Create and bind "${request.name}" (${request.provider}) on this Mac?`,
        detail: [
          `Account: ${request.userId}`,
          `Workspace: ${request.workspaceId}`,
          `Device: ${request.deviceId}`,
          `CLI: ${request.provider}`,
          `Folder: ${request.cwd}`,
        ].join("\n"),
        confirmButtonLabel: "Create & Launch",
      });
    case "enroll_delegated_lead_key":
      return Object.freeze({
        title: "Approve delegated lead key",
        message: `Enroll delegated lead key "${request.keyLabel}" on this Mac?`,
        detail: [
          `Account: ${request.userId}`,
          `Workspace: ${request.workspaceId}`,
          `Workspace Lead: ${request.leadPrincipalId}`,
          `Grant: ${request.grantId}`,
          `Device: ${request.deviceId} (gen ${request.deviceGeneration})`,
          `Host SAS: ${request.hostSasFingerprint}`,
          `Delegated key: ${request.keyId}`,
          `Key SHA-256: ${request.keyFingerprintSha256}`,
          `Capabilities: ${request.capabilities.join(", ")}`,
          `Providers: ${request.allowedProviders.join(", ")}`,
          `Max runtime mode: ${request.maxRuntimeMode}`,
          `Workspace roots: ${request.allowedWorkspaceRoots.join(", ")}`,
        ].join("\n"),
        confirmButtonLabel: "Approve delegated key",
      });
    case "mcp_stdio_connector":
      return Object.freeze({
        title: "Confirm local MCP connector",
        message:
          request.action === "enable"
            ? `Enable local sandboxed MCP connector "${request.name}"?`
            : request.action === "remove"
              ? `Remove local MCP connector "${request.name}"?`
              : `Add local sandboxed MCP connector "${request.name}"?`,
        detail: [
          `Account: ${request.userId}`,
          `Workspace: ${request.workspaceId}`,
          `Executable: ${request.executablePath}`,
          `Arguments: ${request.argv.length > 0 ? request.argv.join(" ") : "(none)"}`,
          `Working directory: ${request.cwd}`,
        ].join("\n"),
        confirmButtonLabel:
          request.action === "remove" ? "Remove connector" : "Confirm local connector",
      });
  }
}

export interface PendingNativeAgentLaunchRecord {
  readonly operation_id: string;
  readonly user_id: string;
  readonly workspace_id: string;
  readonly name: string;
  readonly provider: string;
  readonly cwd: string;
  readonly device_id: string;
  readonly device_generation: number;
  readonly seat_command_id: string;
  readonly bind_command_id: string;
  readonly binding_id: string;
  readonly engine_launch_command_id: string;
  readonly engine_launch_thread_id: string;
  readonly principal_id: string | null;
  readonly binding_epoch: number | null;
  readonly engine_project_id?: string | null;
  readonly engine_thread_id?: string | null;
  readonly engine_workspace_root?: string | null;
  readonly owner_launch_runtime_mode?: RuntimeMode | null;
  readonly cloud_bound: boolean;
  readonly created_at_ms: number;
}

const PENDING_LAUNCH_JOURNAL_FILENAME = "pending-native-launches.json";
const PENDING_LAUNCH_TTL_MS = 24 * 60 * 60 * 1000;
const PENDING_LAUNCH_MAX_ENTRIES = 32;
const activeNativeLaunchOperations = new Set<string>();

function assertPendingLaunchTargetMatches(
  existing: PendingNativeAgentLaunchRecord,
  expected: {
    readonly userId: string;
    readonly workspaceId: string;
    readonly name: string;
    readonly provider: string;
    readonly cwd: string;
    readonly deviceId: string;
    readonly deviceGeneration: number;
  },
): void {
  if (
    existing.user_id.toLowerCase() !== expected.userId ||
    existing.workspace_id.toLowerCase() !== expected.workspaceId ||
    existing.name !== expected.name ||
    existing.provider !== expected.provider ||
    existing.cwd !== expected.cwd ||
    existing.device_id.toLowerCase() !== expected.deviceId ||
    existing.device_generation !== expected.deviceGeneration
  ) {
    throw new LocalHostOnboardingError(
      "operation_mismatch",
      "Retry operationId does not match the previously started agent launch target.",
    );
  }
}

function loadOrInitializePendingLaunchRecord(
  journalDir: string | undefined,
  params: {
    readonly operationId: string;
    readonly userId: string;
    readonly workspaceId: string;
    readonly name: string;
    readonly provider: string;
    readonly cwd: string;
    readonly deviceId: string;
    readonly deviceGeneration: number;
    readonly nowMs: number;
  },
): PendingNativeAgentLaunchRecord {
  const existing = journalDir
    ? readPendingLaunchJournal(journalDir, params.nowMs).find(
        (entry) => entry.operation_id.toLowerCase() === params.operationId,
      ) ?? null
    : null;
  if (existing) {
    assertPendingLaunchTargetMatches(existing, params);
    if (!existing.engine_launch_command_id || !existing.engine_launch_thread_id) {
      const upgraded: PendingNativeAgentLaunchRecord = {
        ...existing,
        engine_launch_command_id: existing.engine_launch_command_id || randomUUID(),
        engine_launch_thread_id: existing.engine_launch_thread_id || randomUUID(),
      };
      if (journalDir) {
        upsertPendingLaunchRecord(journalDir, upgraded, params.nowMs);
      }
      return upgraded;
    }
    return existing;
  }
  const seatCommandId = randomUUID();
  let bindCommandId = randomUUID();
  while (bindCommandId.toLowerCase() === seatCommandId.toLowerCase()) {
    bindCommandId = randomUUID();
  }
  const fresh: PendingNativeAgentLaunchRecord = {
    operation_id: params.operationId,
    user_id: params.userId,
    workspace_id: params.workspaceId,
    name: params.name,
    provider: params.provider,
    cwd: params.cwd,
    device_id: params.deviceId,
    device_generation: params.deviceGeneration,
    seat_command_id: seatCommandId,
    bind_command_id: bindCommandId,
    binding_id: randomUUID(),
    engine_launch_command_id: randomUUID(),
    engine_launch_thread_id: randomUUID(),
    principal_id: null,
    binding_epoch: null,
    cloud_bound: false,
    created_at_ms: params.nowMs,
  };
  if (journalDir) {
    upsertPendingLaunchRecord(journalDir, fresh, params.nowMs);
  }
  return fresh;
}

function pendingLaunchJournalPath(stateDir: string): string {
  return join(stateDir, PENDING_LAUNCH_JOURNAL_FILENAME);
}

function readPendingLaunchJournal(stateDir: string, nowMs: number): PendingNativeAgentLaunchRecord[] {
  const filePath = pendingLaunchJournalPath(stateDir);
  if (!existsSync(filePath)) return [];
  const st = lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new LocalHostOnboardingError(
      "unsafe_journal_path",
      "Pending launch journal path must be a regular non-symlink file.",
    );
  }
  try {
    const parsed = JSON.parse(readFileSync(filePath, "utf8")) as unknown;
    if (!Array.isArray(parsed)) return [];
    const cutoff = nowMs - PENDING_LAUNCH_TTL_MS;
    const valid: PendingNativeAgentLaunchRecord[] = [];
    for (const item of parsed) {
      const rec = asRecord(item);
      if (!rec) continue;
      if (
        typeof rec.operation_id === "string" &&
        UUID_RE.test(rec.operation_id) &&
        typeof rec.user_id === "string" &&
        typeof rec.workspace_id === "string" &&
        typeof rec.name === "string" &&
        typeof rec.provider === "string" &&
        typeof rec.cwd === "string" &&
        typeof rec.device_id === "string" &&
        typeof rec.device_generation === "number" &&
        typeof rec.seat_command_id === "string" &&
        UUID_RE.test(rec.seat_command_id) &&
        typeof rec.bind_command_id === "string" &&
        UUID_RE.test(rec.bind_command_id) &&
        typeof rec.binding_id === "string" &&
        UUID_RE.test(rec.binding_id) &&
        (rec.engine_launch_command_id === undefined ||
          (typeof rec.engine_launch_command_id === "string" && UUID_RE.test(rec.engine_launch_command_id))) &&
        (rec.engine_launch_thread_id === undefined ||
          (typeof rec.engine_launch_thread_id === "string" && UUID_RE.test(rec.engine_launch_thread_id))) &&
        (rec.principal_id === null || (typeof rec.principal_id === "string" && UUID_RE.test(rec.principal_id))) &&
        (rec.binding_epoch === null || typeof rec.binding_epoch === "number") &&
        typeof rec.cloud_bound === "boolean" &&
        typeof rec.created_at_ms === "number" &&
        rec.created_at_ms >= cutoff
      ) {
        valid.push(rec as unknown as PendingNativeAgentLaunchRecord);
      }
    }
    return valid.slice(-PENDING_LAUNCH_MAX_ENTRIES);
  } catch {
    return [];
  }
}

function writePendingLaunchJournal(
  stateDir: string,
  entries: readonly PendingNativeAgentLaunchRecord[],
): void {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const filePath = pendingLaunchJournalPath(stateDir);
  if (existsSync(filePath)) {
    const st = lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new LocalHostOnboardingError(
        "unsafe_journal_path",
        "Pending launch journal path must be a regular non-symlink file.",
      );
    }
  }
  const trimmed = entries.slice(-PENDING_LAUNCH_MAX_ENTRIES);
  const tmpPath = `${filePath}.${process.pid}.${randomUUID()}.tmp`;
  writeFileSync(tmpPath, JSON.stringify(trimmed, null, 2), { encoding: "utf8", mode: 0o600 });
  chmodSync(tmpPath, 0o600);
  try {
    renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup error on failed atomic rename.
    }
    throw err;
  }
}

function upsertPendingLaunchRecord(
  stateDir: string,
  record: PendingNativeAgentLaunchRecord,
  nowMs: number,
): void {
  const existing = readPendingLaunchJournal(stateDir, nowMs).filter(
    (entry) => entry.operation_id.toLowerCase() !== record.operation_id.toLowerCase(),
  );
  existing.push(record);
  writePendingLaunchJournal(stateDir, existing);
}

function removePendingLaunchRecord(stateDir: string, operationId: string, nowMs: number): void {
  const existing = readPendingLaunchJournal(stateDir, nowMs).filter(
    (entry) => entry.operation_id.toLowerCase() !== operationId.toLowerCase(),
  );
  if (existing.length === 0) {
    const filePath = pendingLaunchJournalPath(stateDir);
    try {
      if (existsSync(filePath)) unlinkSync(filePath);
    } catch {
      writePendingLaunchJournal(stateDir, existing);
    }
    return;
  }
  writePendingLaunchJournal(stateDir, existing);
}

export interface SetupEmbeddedLocalHostOptions {
  readonly confirmAction: ConfirmLocalHostActionFn;
  readonly label?: string;
  readonly accountLabel?: string;
  readonly pairDesktop?: boolean;
  /**
   * Set up again after removal. The server is asked first; only an explicit `device_revoked` for
   * this device archives the old identity and enrolls a fresh one. `policy.json` is kept.
   */
  readonly freshIdentity?: boolean;
  readonly userId: string;
  readonly apiUrl: string;
  readonly defaultRelayUrl?: string | null;
  readonly embeddedHost: EmbeddedHostSupervisor;
  readonly transport: OnboardingCommandPort;
  readonly assertCurrent: () => void;
  readonly brokerIpc?: BrokerOwnerIpcPort;
  readonly nowMs?: () => number;
}

export interface SetupEmbeddedLocalHostResult {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly label: string;
  readonly ownerUserId: string;
  readonly identityPubEd25519: string;
  readonly identitySasFingerprint: string;
  readonly secretBoxPubX25519: string;
  readonly secretBoxPubSig: string;
  readonly status: DesktopLocalHostStatus;
}

import {
  classifyLegacyHostLabelSource,
  isGenericHostLabel,
  readDefaultComputerName,
  sanitizeHostLabel,
  type HostLabelSource,
} from "../../../../src/host/cli/host-label.js";

export { classifyLegacyHostLabelSource, isGenericHostLabel, readDefaultComputerName, sanitizeHostLabel };
export type { HostLabelSource };

/**
 * Choose the host enrollment label: honor explicit custom labels and existing non-generic labels,
 * upgrading blank or generic placeholders ("This Mac", "Local host") to a distinct computer name.
 */
export function resolveDistinctHostLabel(input: {
  readonly requestedLabel?: string | null;
  readonly existingLabel?: string | null;
  /** `auto` lets the current computer name replace the saved label; `user` keeps it. */
  readonly existingLabelSource?: HostLabelSource | null;
  readonly computerName?: string | null;
  readonly hostName?: string | null;
}): string {
  const requested = sanitizeHostLabel(input.requestedLabel);
  if (requested && !isGenericHostLabel(requested)) {
    return requested;
  }
  const existing = sanitizeHostLabel(input.existingLabel);
  const computerFirst = input.existingLabelSource === "auto" && !isGenericHostLabel(input.computerName);
  if (existing && !isGenericHostLabel(existing) && !computerFirst) {
    return existing;
  }
  const computer = sanitizeHostLabel(input.computerName);
  if (computer && !isGenericHostLabel(computer)) {
    return computer;
  }
  const host = sanitizeHostLabel(input.hostName, { stripDomainSuffix: true });
  if (host && !isGenericHostLabel(host)) {
    return host;
  }
  return "This Mac";
}

export interface SyncGenericHostLabelOptions {
  readonly stateDir: string;
  readonly userId: string;
  readonly appVersion: string;
  readonly transport: Pick<OnboardingCommandPort, "command"> & Partial<Pick<OnboardingCommandPort, "read">>;
  readonly assertCurrent: () => void;
  readonly resolveComputerName?: () => string;
  readonly getHostname?: () => string;
  readonly nowMs?: () => number;
}

export interface SyncHostLabelResult {
  readonly updated: boolean;
  readonly label: string | null;
  readonly labelSource?: HostLabelSource;
  /** True only when the server explicitly refused this device with `device_revoked`. */
  readonly revoked?: boolean;
}

/** True when a command failed because the server explicitly revoked this host device. */
export function isDeviceRevokedError(err: unknown): boolean {
  const rec = (err ?? {}) as { readonly code?: unknown; readonly serverCode?: unknown };
  return rec.code === "device_revoked" || rec.serverCode === "device_revoked";
}

function readActiveOwnerDeviceRows(payload: Record<string, unknown>, userId: string): Record<string, unknown>[] {
  const rows = Array.isArray(payload.devices) ? payload.devices : [];
  return rows
    .map(asRecord)
    .filter((row): row is Record<string, unknown> => row !== null)
    .filter((row) => !row.revoked_at && String(row.owner_user_id ?? "").toLowerCase() === userId.toLowerCase());
}

/**
 * Keep the local host label truthful without rotating `device_id`, `device_generation`, or the
 * identity key:
 * - A label whose source is `auto` follows the macOS computer name; a `user` label never changes.
 * - Enrollments saved before `label_source` existed are classified once (placeholder, equal to the
 *   host name, or a duplicate of another active host of the same owner means auto) and the decision
 *   is persisted to `host_enrollment.json`.
 * - When the cloud directory no longer lists this device, one idempotent re-enroll asks the server
 *   directly; only an explicit `device_revoked` answer is reported as `revoked`.
 */
export async function syncGenericEmbeddedHostLabelIfNeeded(
  options: SyncGenericHostLabelOptions,
): Promise<SyncHostLabelResult> {
  options.assertCurrent();
  const paths = ensureHostStateDir(options.stateDir);
  const existingEnrollment = readHostEnrollmentFile(paths);
  const identity = readHostIdentityFile(paths);
  if (!existingEnrollment || !identity) {
    return { updated: false, label: existingEnrollment?.label ?? null };
  }
  if (existingEnrollment.owner_user_id.toLowerCase() !== options.userId.toLowerCase()) {
    return { updated: false, label: existingEnrollment.label };
  }
  if (existingEnrollment.device_id.toLowerCase() !== identity.deviceId.toLowerCase()) {
    return { updated: false, label: existingEnrollment.label };
  }

  let otherActiveLabels: string[] = [];
  let listedInCloud = true;
  if (options.transport.read) {
    const directory = await options.transport.read({ resource: "my_host_devices" });
    options.assertCurrent();
    const rows = readActiveOwnerDeviceRows(directory, options.userId);
    const localId = identity.deviceId.toLowerCase();
    listedInCloud = rows.some((row) => String(row.device_id ?? "").toLowerCase() === localId);
    otherActiveLabels = rows
      .filter((row) => String(row.device_id ?? "").toLowerCase() !== localId)
      .map((row) => (typeof row.label === "string" ? row.label : ""))
      .filter((label) => label.length > 0);
  }

  let hostName = "";
  try {
    hostName = options.getHostname ? options.getHostname() : hostname();
  } catch {
    hostName = "";
  }
  const labelSource: HostLabelSource =
    existingEnrollment.label_source ??
    classifyLegacyHostLabelSource({ label: existingEnrollment.label, hostName, otherActiveLabels });
  const computerName = sanitizeHostLabel(
    options.resolveComputerName ? options.resolveComputerName() : readDefaultComputerName(),
  );
  const nextLabel =
    labelSource === "auto" && computerName && !isGenericHostLabel(computerName)
      ? computerName
      : existingEnrollment.label;
  const labelChanges = nextLabel !== existingEnrollment.label;

  if (!labelChanges && listedInCloud) {
    if (existingEnrollment.label_source !== labelSource) {
      await patchOwnEnrollmentUnderLock(paths, existingEnrollment, { label_source: labelSource });
    }
    return { updated: false, label: existingEnrollment.label, labelSource };
  }

  options.assertCurrent();
  try {
    await options.transport.command({
      commandId: randomUUID(),
      workspaceId: "account",
      scope: "account",
      command: {
        kind: "enroll_host_device",
        device_id: identity.deviceId,
        label: nextLabel,
        device_generation: identity.deviceGeneration,
        identity_pubkey_ed25519: identity.identityPubEd25519,
        secret_box_pubkey_x25519: identity.secretBoxPubX25519,
        secret_box_pubkey_sig: identity.secretBoxPubSig,
        engine_version: options.appVersion || existingEnrollment.engine_version,
      },
    });
  } catch (err) {
    if (isDeviceRevokedError(err)) {
      return { updated: false, label: existingEnrollment.label, labelSource, revoked: true };
    }
    throw err;
  }
  options.assertCurrent();
  await patchOwnEnrollmentUnderLock(paths, existingEnrollment, {
    label: nextLabel,
    label_source: labelSource,
    updated_at: new Date((options.nowMs ?? (() => Date.now()))()).toISOString(),
  });
  return { updated: labelChanges, label: nextLabel, labelSource };
}

/**
 * Change label fields of the enrollment this caller read earlier. The cloud call in between ran
 * without the installation lock, so the file is read again under it: the change is applied to
 * what is there now, and only while that is still the same device, generation and owner. An
 * enrollment another writer published in the meantime is left exactly as it is.
 */
async function patchOwnEnrollmentUnderLock(
  paths: ReturnType<typeof ensureHostStateDir>,
  expected: HostEnrollmentMetadata,
  patch: Partial<Pick<HostEnrollmentMetadata, "label" | "label_source" | "updated_at">>,
): Promise<boolean> {
  return await withHostEnrollmentLock(paths.stateDir, async () => {
    const live = readHostEnrollmentFile(paths);
    if (
      !live ||
      String(live.device_id).toLowerCase() !== expected.device_id.toLowerCase() ||
      live.device_generation !== expected.device_generation ||
      String(live.owner_user_id).toLowerCase() !== expected.owner_user_id.toLowerCase()
    ) {
      return false;
    }
    writeHostEnrollmentFile(paths, { ...live, ...patch });
    return true;
  });
}

export interface RenameEmbeddedLocalHostOptions {
  readonly stateDir: string;
  readonly userId: string;
  readonly appVersion: string;
  readonly label: string;
  readonly transport: Pick<OnboardingCommandPort, "command">;
  readonly assertCurrent: () => void;
  readonly nowMs?: () => number;
}

/**
 * Rename this Mac's host. Main supplies the identity; the caller supplies only the label. The label
 * becomes `user` sourced, so it no longer follows the computer name.
 */
export async function renameEmbeddedLocalHost(
  options: RenameEmbeddedLocalHostOptions,
): Promise<{ readonly label: string }> {
  options.assertCurrent();
  const label = sanitizeHostLabel(options.label);
  if (!label || isGenericHostLabel(label)) {
    throw new LocalHostOnboardingError("invalid_label", "Enter a name for this Mac.");
  }
  const paths = ensureHostStateDir(options.stateDir);
  const enrollment = readHostEnrollmentFile(paths);
  const identity = readHostIdentityFile(paths);
  if (!enrollment || !identity || enrollment.device_id.toLowerCase() !== identity.deviceId.toLowerCase()) {
    throw new LocalHostOnboardingError("not_enrolled", "This Mac is not set up as a host.");
  }
  if (enrollment.owner_user_id.toLowerCase() !== options.userId.toLowerCase()) {
    throw new LocalHostOnboardingError("account_mismatch", "This Mac's host belongs to a different account.");
  }
  try {
    await options.transport.command({
      commandId: randomUUID(),
      workspaceId: "account",
      scope: "account",
      command: {
        kind: "enroll_host_device",
        device_id: identity.deviceId,
        label,
        device_generation: identity.deviceGeneration,
        identity_pubkey_ed25519: identity.identityPubEd25519,
        secret_box_pubkey_x25519: identity.secretBoxPubX25519,
        secret_box_pubkey_sig: identity.secretBoxPubSig,
        engine_version: options.appVersion || enrollment.engine_version,
      },
    });
  } catch (err) {
    if (isDeviceRevokedError(err)) {
      throw new LocalHostOnboardingError("device_revoked", "This Mac was removed.");
    }
    throw err;
  }
  options.assertCurrent();
  const applied = await patchOwnEnrollmentUnderLock(paths, enrollment, {
    label,
    label_source: "user",
    updated_at: new Date((options.nowMs ?? (() => Date.now()))()).toISOString(),
  });
  if (!applied) throw new LocalHostOnboardingError("not_enrolled", "This Mac's host changed. Try again.");
  return { label };
}

/**
 * Enroll this Mac as a user-scoped Host Device, start the bundled engine + broker,
 * and cross-verify cloud identity against the live local `owner.sock`.
 */
export async function setupEmbeddedLocalHost(
  options: SetupEmbeddedLocalHostOptions,
): Promise<SetupEmbeddedLocalHostResult> {
  options.assertCurrent();

  const initialStatus = options.embeddedHost.getStatus();
  if (initialStatus.mode !== "embedded") {
    throw new LocalHostOnboardingError(
      "embedded_mode_required",
      `Local setup is only available in embedded mode (current mode: ${initialStatus.mode}).`,
    );
  }

  const paths = ensureHostStateDir(options.embeddedHost.stateDir);
  const existingEnrollment = readHostEnrollmentFile(paths);
  if (
    existingEnrollment?.owner_user_id &&
    existingEnrollment.owner_user_id.toLowerCase() !== options.userId.toLowerCase()
  ) {
    throw new LocalHostOnboardingError(
      "account_mismatch",
      "This Mac's local host is already enrolled under a different account.",
    );
  }
  const existingHostState = hasExistingHostIdentityOrEnrollment(paths);
  const pairingExisting = Boolean(existingEnrollment && options.pairDesktop);
  const existingLabelSource: HostLabelSource | undefined = existingEnrollment
    ? (existingEnrollment.label_source ??
      classifyLegacyHostLabelSource({ label: existingEnrollment.label, hostName: safeHostname() }))
    : undefined;
  const requestedLabel = pairingExisting ? "" : sanitizeHostLabel(options.label);
  const requestedByUser = Boolean(requestedLabel) && !isGenericHostLabel(requestedLabel);
  const label = resolveDistinctHostLabel({
    requestedLabel: pairingExisting ? undefined : options.label,
    existingLabel: existingEnrollment?.label,
    existingLabelSource: existingLabelSource ?? null,
    computerName: readDefaultComputerName(),
  });
  const labelSource: HostLabelSource =
    requestedByUser ||
    (existingLabelSource === "user" && label === sanitizeHostLabel(existingEnrollment?.label))
      ? "user"
      : "auto";

  // Existing hosts must keep their persisted policy.json (never synthesize defaults on missing policy).
  // Only an explicit fresh enrollment defaults a missing policy.json to Auto.
  // Pin both policy presence and ceiling across confirmation so drift during the dialog is rejected.
  let hadPersistedPolicyBeforeConfirm: boolean;
  let setupMaxRuntimeMode: RuntimeMode;
  if (existingHostState) {
    setupMaxRuntimeMode = readRequiredHostPolicyFile(paths).max_runtime_mode;
    hadPersistedPolicyBeforeConfirm = true;
  } else {
    let policyEntry:
      | { readonly exists: true; readonly value: unknown }
      | { readonly exists: false };
    try {
      policyEntry = readPrivateBrokerJsonEntrySync<unknown>(paths.policyPath);
    } catch (err) {
      if (err instanceof BrokerPolicyError) throw err;
      throw new BrokerPolicyError(
        "invalid_policy",
        `Host policy at ${paths.policyPath} is unreadable or invalid JSON. Restore policy.json or recover host policy explicitly.`,
        400,
      );
    }
    hadPersistedPolicyBeforeConfirm = policyEntry.exists;
    setupMaxRuntimeMode = policyEntry.exists
      ? validateHostPolicy(policyEntry.value).max_runtime_mode
      : DEFAULT_NEW_HOST_MAX_RUNTIME_MODE;
  }

  const confirmed = await options.confirmAction({
    kind: "setup_local_host",
    ...(options.accountLabel ? { accountLabel: options.accountLabel } : {}),
    ...(options.pairDesktop ? { pairDesktop: true } : {}),
    maxRuntimeMode: setupMaxRuntimeMode,
    userId: options.userId.toLowerCase(),
    label,
    apiUrl: options.apiUrl,
  });
  options.assertCurrent();
  if (confirmed !== true) {
    throw new LocalHostOnboardingError(
      "confirmation_required",
      "Explicit user confirmation is required to set up this Mac.",
    );
  }

  if (hasExistingHostIdentityOrEnrollment(paths) !== existingHostState) {
    throw new LocalHostOnboardingError(
      "policy_changed",
      "Local host enrollment state changed during setup confirmation. Please review and try again.",
    );
  }

  if (hadPersistedPolicyBeforeConfirm) {
    const postConfirmPolicy = readRequiredHostPolicyFile(paths);
    if (postConfirmPolicy.max_runtime_mode !== setupMaxRuntimeMode) {
      throw new LocalHostOnboardingError(
        "policy_changed",
        "Local host runtime limit changed during setup confirmation. Please review and try again.",
      );
    }
  } else {
    const ensured = ensureInitialHostPolicyFile(paths, { freshEnrollment: true });
    if (!ensured.created || ensured.policy.max_runtime_mode !== setupMaxRuntimeMode) {
      throw new LocalHostOnboardingError(
        "policy_changed",
        "Local host policy was created or changed during setup confirmation. Please review and try again.",
      );
    }
  }

  let identity = readHostIdentityFile(paths);
  if (!identity) {
    if (existingEnrollment) throw new LocalHostOnboardingError("identity_missing", "Local host identity is missing.");
    identity = generateHostDeviceIdentity({ deviceGeneration: 1 });
    writeHostIdentityFile(paths, identity);
  }

  const enrollIdentity = async (target: HostDeviceIdentity, enrollLabel: string) =>
    options.transport.command({
      commandId: randomUUID(),
      workspaceId: "account",
      scope: "account",
      command: {
        kind: "enroll_host_device",
        device_id: target.deviceId,
        label: enrollLabel,
        device_generation: target.deviceGeneration,
        identity_pubkey_ed25519: target.identityPubEd25519,
        secret_box_pubkey_x25519: target.secretBoxPubX25519,
        secret_box_pubkey_sig: target.secretBoxPubSig,
        engine_version: initialStatus.appVersion,
      },
    });

  // Set up again: ask the server about the current identity first (an idempotent re-enroll).
  // Only an explicit `device_revoked` answer archives it and creates a fresh host identity.
  let rotated = false;
  let freshResponse: Record<string, unknown> | null = null;
  if (options.freshIdentity && existingEnrollment) {
    try {
      freshResponse = await enrollIdentity(identity, label);
    } catch (err) {
      if (!isDeviceRevokedError(err)) throw err;
      options.assertCurrent();
      identity = await archiveRevokedHostIdentity(paths, options.embeddedHost, options.nowMs ?? Date.now);
      rotated = true;
      freshResponse = null;
    }
    options.assertCurrent();
  }
  const reuseExisting = pairingExisting && !rotated && freshResponse === null;
  const localFp = deriveHostIdentityFingerprints(identity.identityPubEd25519);

  let cloudDevice: Record<string, unknown> | null;
  if (freshResponse) {
    cloudDevice = asRecord(freshResponse.device);
  } else if (reuseExisting) {
    const directory = await options.transport.read({ resource: "my_host_devices" });
    options.assertCurrent();
    const id = identity.deviceId.toLowerCase();
    cloudDevice = Array.isArray(directory.devices)
      ? directory.devices.map(asRecord).find((row) => row?.device_id === id && !row.revoked_at) ?? null
      : null;
  } else {
    let cloudResponse: Record<string, unknown>;
    try {
      cloudResponse = await enrollIdentity(identity, label);
    } catch (err) {
      if (isDeviceRevokedError(err)) {
        throw new LocalHostOnboardingError("device_revoked", "This Mac was removed.");
      }
      throw err;
    }
    options.assertCurrent();
    cloudDevice = asRecord(cloudResponse.device);
  }
  const cloudDeviceId = typeof cloudDevice?.device_id === "string" ? cloudDevice.device_id.toLowerCase() : "";
  const cloudOwnerUserId = typeof cloudDevice?.owner_user_id === "string" ? cloudDevice.owner_user_id.toLowerCase() : "";
  const cloudEd25519 =
    typeof cloudDevice?.identity_pubkey_ed25519 === "string" ? cloudDevice.identity_pubkey_ed25519 : "";
  const cloudGeneration =
    typeof cloudDevice?.device_generation === "number" ? cloudDevice.device_generation : identity.deviceGeneration;
  if (reuseExisting && (cloudDevice?.device_generation !== identity.deviceGeneration ||
      existingEnrollment?.device_generation !== identity.deviceGeneration || existingEnrollment.device_id !== identity.deviceId)) {
    throw new LocalHostOnboardingError("device_generation_mismatch", "Local enrollment no longer matches this host generation.");
  }
  const cloudLabel = typeof cloudDevice?.label === "string" && cloudDevice.label.trim() ? cloudDevice.label.trim() : label;

  if (cloudDeviceId !== identity.deviceId.toLowerCase()) {
    throw new LocalHostOnboardingError("device_id_mismatch", "Cloud enrollment device ID does not match local host identity.");
  }
  if (cloudOwnerUserId !== options.userId.toLowerCase()) {
    throw new LocalHostOnboardingError("account_mismatch", "Cloud enrollment owner does not match the active account.");
  }
  if (cloudEd25519 !== identity.identityPubEd25519) {
    throw new LocalHostOnboardingError("identity_key_mismatch", "Cloud enrollment Ed25519 key does not match local host key.");
  }

  if (!reuseExisting) {
    const nowIso = new Date((options.nowMs ?? Date.now)()).toISOString();
    const relayUrl =
      (existingEnrollment && repairLegacyRelayUrl(options.apiUrl, existingEnrollment)) ??
      existingEnrollment?.relay_url ??
      options.defaultRelayUrl ?? options.embeddedHost.defaultRelayUrl ??
      deriveDefaultRelayUrl(options.apiUrl);

    writeHostEnrollmentFile(paths, {
      version: 1,
      device_id: identity.deviceId,
      device_generation: cloudGeneration,
      owner_user_id: cloudOwnerUserId,
      label: cloudLabel,
      label_source: labelSource,
      cloud_url: options.apiUrl,
      relay_url: relayUrl,
      engine_version: initialStatus.appVersion,
      enrolled_at: rotated ? nowIso : (existingEnrollment?.enrolled_at ?? nowIso),
      updated_at: nowIso,
    });
  }

  // What the cloud answered above, in this call, is what is kept: its enroll answer or its own
  // active device row, field by field. The supervisor compares that with the identity on disk,
  // so a row that differs from it in any key or in the generation starts nothing.
  grantColdStartClearance(paths.stateDir, {
    apiUrl: options.apiUrl,
    ownerUserId: cloudOwnerUserId,
    deviceId: cloudDeviceId,
    deviceGeneration: cloudDevice?.device_generation,
    identityPubEd25519: cloudEd25519,
    secretBoxPubX25519: cloudDevice?.secret_box_pubkey_x25519,
    secretBoxPubSig: cloudDevice?.secret_box_pubkey_sig,
  });
  const startedStatus = await options.embeddedHost.start();
  options.assertCurrent();

  if (startedStatus.state !== "running") {
    throw new LocalHostOnboardingError(
      startedStatus.errorCode ?? "embedded_host_start_failed",
      startedStatus.errorMessage ?? "Local host runtime did not reach running state.",
    );
  }

  const verifiedSocket = options.embeddedHost.getVerifiedOwnerSocketPath();
  if (!verifiedSocket) {
    throw new LocalHostOnboardingError("owner_socket_unverified", "Local host owner socket could not be verified after startup.");
  }

  const brokerIpc = options.brokerIpc ?? defaultBrokerOwnerIpcPort;
  const brokerStatus = await brokerIpc.getStatus(verifiedSocket);
  options.assertCurrent();

  if (
    brokerStatus.device_id.toLowerCase() !== identity.deviceId.toLowerCase() ||
    brokerStatus.device_generation !== cloudGeneration ||
    (brokerStatus.owner_user_id ?? "").toLowerCase() !== options.userId.toLowerCase() ||
    brokerStatus.identity_pubkey_ed25519 !== identity.identityPubEd25519
  ) {
    throw new LocalHostOnboardingError(
      "local_endpoint_identity_mismatch",
      "Verified local owner socket identity does not match cloud host enrollment.",
    );
  }

  return Object.freeze({
    deviceId: identity.deviceId,
    deviceGeneration: cloudGeneration,
    label: cloudLabel,
    ownerUserId: cloudOwnerUserId,
    identityPubEd25519: identity.identityPubEd25519,
    identitySasFingerprint: localFp.sasFingerprint,
    secretBoxPubX25519: identity.secretBoxPubX25519,
    secretBoxPubSig: identity.secretBoxPubSig,
    status: startedStatus,
  });
}

function safeHostname(): string {
  try {
    return hostname();
  } catch {
    return "";
  }
}

/**
 * Archive a revoked host identity beside the originals (`*.revoked-<time>`) and write a fresh one.
 * Stops the embedded host first. `policy.json` and engine data stay in place.
 */
async function archiveRevokedHostIdentity(
  paths: ReturnType<typeof ensureHostStateDir>,
  embeddedHost: Pick<EmbeddedHostSupervisor, "stop">,
  nowMs: () => number,
): Promise<HostDeviceIdentity> {
  await embeddedHost.stop();
  const stamp = new Date(nowMs()).toISOString().replace(/[:.]/gu, "-");
  for (const file of [
    paths.identityPath,
    paths.enrollmentPath,
    paths.bindingsPath,
    paths.trustedControlKeysPath,
    paths.pendingReconciliationsPath,
  ]) {
    if (existsSync(file)) renameSync(file, `${file}.revoked-${stamp}`);
  }
  const identity = generateHostDeviceIdentity({ deviceGeneration: 1 });
  writeHostIdentityFile(paths, identity);
  return identity;
}

export interface PairLocalHostControlKeyOptions {
  readonly confirmAction: ConfirmLocalHostActionFn;
  readonly userId: string;
  readonly expectedDeviceId: string;
  readonly expectedDeviceGeneration: number;
  readonly expectedIdentityPubEd25519: string;
  readonly keyId: string;
  readonly publicKeyP256: string;
  readonly label: string;
  readonly clientKind: PairableClientKind;
  readonly embeddedHost: EmbeddedHostSupervisor;
  readonly transport: OnboardingCommandPort;
  readonly assertCurrent: () => void;
  readonly brokerIpc?: BrokerOwnerIpcPort;
}

export interface PairLocalHostControlKeyResult {
  readonly paired: true;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly identityPubEd25519: string;
  readonly identitySasFingerprint: string;
  readonly approvedKeyId: string;
}

interface VerifiedCloudPairingState {
  readonly derivedClientKey: ReturnType<typeof deriveP256ControlKeyFingerprints>;
  readonly clientKind: PairableClientKind;
  readonly clientKindAuthoritative: boolean;
}

async function verifyCloudHostAndKeyForPairing(
  options: Pick<
    PairLocalHostControlKeyOptions,
    | "userId"
    | "expectedDeviceId"
    | "expectedDeviceGeneration"
    | "expectedIdentityPubEd25519"
    | "keyId"
    | "publicKeyP256"
    | "clientKind"
    | "transport"
    | "assertCurrent"
  >,
): Promise<VerifiedCloudPairingState> {
  // Verify the host device exists, is unrevoked, and matches exact (owner_user_id, device_id,
  // device_generation, identity_pubkey_ed25519) in cloud `my_host_devices`.
  const devicesResponse = await options.transport.read({ resource: "my_host_devices" });
  options.assertCurrent();

  const rawDevices = Array.isArray(devicesResponse.devices) ? devicesResponse.devices : [];
  const matchingCloudDevice = rawDevices
    .map(asRecord)
    .find(
      (entry) =>
        entry !== null &&
        typeof entry.device_id === "string" &&
        entry.device_id.toLowerCase() === options.expectedDeviceId.toLowerCase(),
    );
  if (!matchingCloudDevice) {
    throw new LocalHostOnboardingError(
      "cloud_host_not_found",
      "Local host device is not registered in the active cloud account.",
    );
  }
  if (matchingCloudDevice.revoked_at !== null && matchingCloudDevice.revoked_at !== undefined) {
    throw new LocalHostOnboardingError(
      "cloud_host_revoked",
      "Refusing to pair a revoked host device.",
    );
  }
  if (
    typeof matchingCloudDevice.owner_user_id === "string" &&
    matchingCloudDevice.owner_user_id.toLowerCase() !== options.userId.toLowerCase()
  ) {
    throw new LocalHostOnboardingError(
      "account_mismatch",
      "Cloud host device belongs to a different account.",
    );
  }
  if (
    matchingCloudDevice.device_generation !== options.expectedDeviceGeneration ||
    matchingCloudDevice.identity_pubkey_ed25519 !== options.expectedIdentityPubEd25519
  ) {
    throw new LocalHostOnboardingError(
      "cloud_host_identity_mismatch",
      "Cloud host device identity or generation does not match local owner socket.",
    );
  }

  // Verify the control key exists, is unrevoked, belongs to this user, and matches P-256 bytes in cloud.
  const keysResponse = await options.transport.read({ resource: "my_owner_control_keys" });
  options.assertCurrent();

  const rawKeys = Array.isArray(keysResponse.keys)
    ? keysResponse.keys
    : Array.isArray(keysResponse.control_keys)
      ? keysResponse.control_keys
      : [];
  const matchingCloudKey = rawKeys
    .map(asRecord)
    .find(
      (row) =>
        row !== null &&
        typeof row.key_id === "string" &&
        row.key_id.toLowerCase() === options.keyId.toLowerCase(),
    );
  if (!matchingCloudKey) {
    throw new LocalHostOnboardingError(
      "control_key_not_registered",
      "Control key is not registered in the active cloud account.",
    );
  }
  if (matchingCloudKey.revoked_at !== null && matchingCloudKey.revoked_at !== undefined) {
    throw new LocalHostOnboardingError("control_key_revoked", "Refusing to approve a revoked control key.");
  }
  if (
    typeof matchingCloudKey.user_id === "string" &&
    matchingCloudKey.user_id.toLowerCase() !== options.userId.toLowerCase()
  ) {
    throw new LocalHostOnboardingError("account_mismatch", "Control key belongs to a different cloud account.");
  }
  let derivedClientKey;
  let derivedCloudKey;
  try {
    derivedClientKey = deriveP256ControlKeyFingerprints(options.publicKeyP256);
    derivedCloudKey = deriveP256ControlKeyFingerprints(
      typeof matchingCloudKey.public_key_p256 === "string" ? matchingCloudKey.public_key_p256 : "",
    );
  } catch {
    throw new LocalHostOnboardingError(
      "control_key_invalid",
      "Control key P-256 public key bytes are invalid.",
    );
  }
  if (
    derivedClientKey.canonicalPublicKey !== derivedCloudKey.canonicalPublicKey ||
    derivedClientKey.fingerprintSha256 !== derivedCloudKey.fingerprintSha256
  ) {
    throw new LocalHostOnboardingError(
      "control_key_mismatch",
      "Cloud control key P-256 bytes do not match the client key.",
    );
  }
  if (
    typeof matchingCloudKey.fingerprint_sha256 === "string" &&
    matchingCloudKey.fingerprint_sha256.trim().toLowerCase() !== derivedClientKey.fingerprintSha256
  ) {
    throw new LocalHostOnboardingError(
      "control_key_fingerprint_mismatch",
      "Cloud control key fingerprint does not match byte-derived P-256 fingerprint.",
    );
  }

  const rawCloudClientKind =
    typeof matchingCloudKey.client_kind === "string" ? matchingCloudKey.client_kind.trim().toLowerCase() : "";
  let clientKind: PairableClientKind = options.clientKind;
  let clientKindAuthoritative = false;
  if (PAIRABLE_CLIENT_KINDS.has(rawCloudClientKind)) {
    const cloudKind = rawCloudClientKind as PairableClientKind;
    if (cloudKind !== options.clientKind) {
      throw new LocalHostOnboardingError(
        "control_key_client_kind_mismatch",
        "Requested client kind does not match the cloud-registered control key.",
      );
    }
    clientKind = cloudKind;
    clientKindAuthoritative = true;
  }

  return {
    derivedClientKey,
    clientKind,
    clientKindAuthoritative,
  };
}

/**
 * Direct host-local control-key approval for the verified local `owner.sock`
 * (supports approving both this Desktop client and the owner's remote clients).
 * Requires main-process-owned user confirmation displaying BOTH byte-derived
 * Client SAS and Host SAS, verifies exact `(owner_user_id, device_id,
 * device_generation, identity_pubkey_ed25519)` and active cloud key bytes
 * BOTH before and after confirmation, and re-checks account generation across
 * every `await`. Requesting remote clients still verify Host SAS before pinning.
 */
export async function pairLocalHostControlKey(
  options: PairLocalHostControlKeyOptions,
): Promise<PairLocalHostControlKeyResult> {
  if (!UUID_RE.test(options.expectedDeviceId) || !UUID_RE.test(options.keyId)) {
    throw new LocalHostOnboardingError("invalid_pairing_request", "Expected valid device and control key UUIDs.");
  }
  if (!Number.isSafeInteger(options.expectedDeviceGeneration) || options.expectedDeviceGeneration < 1) {
    throw new LocalHostOnboardingError("invalid_pairing_request", "Expected positive integer device generation.");
  }
  if (!options.expectedIdentityPubEd25519.trim() || !options.publicKeyP256.trim()) {
    throw new LocalHostOnboardingError("invalid_pairing_request", "Missing required Ed25519 or P-256 public key.");
  }
  if (!PAIRABLE_CLIENT_KINDS.has(options.clientKind)) {
    throw new LocalHostOnboardingError("invalid_pairing_request", "Unsupported clientKind for local host pairing.");
  }
  options.assertCurrent();

  const verifiedSocket = options.embeddedHost.getVerifiedOwnerSocketPath();
  if (!verifiedSocket) {
    throw new LocalHostOnboardingError(
      "local_host_unavailable",
      "Verified local host owner socket is unavailable; refusing direct local pairing.",
    );
  }

  const brokerIpc = options.brokerIpc ?? defaultBrokerOwnerIpcPort;
  const brokerStatus = await brokerIpc.getStatus(verifiedSocket);
  options.assertCurrent();

  if ((brokerStatus.owner_user_id ?? "").toLowerCase() !== options.userId.toLowerCase()) {
    throw new LocalHostOnboardingError(
      "account_mismatch",
      "Local host owner account does not match the active signed-in account.",
    );
  }
  if (
    brokerStatus.device_id.toLowerCase() !== options.expectedDeviceId.toLowerCase() ||
    brokerStatus.device_generation !== options.expectedDeviceGeneration ||
    brokerStatus.identity_pubkey_ed25519 !== options.expectedIdentityPubEd25519
  ) {
    throw new LocalHostOnboardingError(
      "local_endpoint_identity_mismatch",
      "Local host Ed25519 identity or generation does not match the confirmed host.",
    );
  }

  const preCloud = await verifyCloudHostAndKeyForPairing(options);
  const hostFp = deriveHostIdentityFingerprints(options.expectedIdentityPubEd25519);
  const keyLabel = options.label.trim().slice(0, 80) || "CommonSwarm Client";

  const confirmed = await options.confirmAction({
    kind: "pair_local_host",
    userId: options.userId.toLowerCase(),
    deviceId: brokerStatus.device_id.toLowerCase(),
    deviceGeneration: brokerStatus.device_generation,
    hostSasFingerprint: hostFp.sasFingerprint,
    keyId: options.keyId.toLowerCase(),
    keyFingerprintSha256: preCloud.derivedClientKey.fingerprintSha256,
    clientSasFingerprint: preCloud.derivedClientKey.sasFingerprint,
    keyLabel,
    clientKind: preCloud.clientKind,
    clientKindAuthoritative: preCloud.clientKindAuthoritative,
  });
  options.assertCurrent();
  if (confirmed !== true) {
    throw new LocalHostOnboardingError(
      "confirmation_required",
      "Explicit user confirmation is required to approve this control key.",
    );
  }

  // Post-dialog re-verification: re-read active cloud host + control key state (catches post-dialog
  // revocation or key mutation) AND re-verify local owner socket path + live broker identity.
  const postCloud = await verifyCloudHostAndKeyForPairing(options);
  if (
    postCloud.derivedClientKey.canonicalPublicKey !== preCloud.derivedClientKey.canonicalPublicKey ||
    postCloud.derivedClientKey.fingerprintSha256 !== preCloud.derivedClientKey.fingerprintSha256
  ) {
    throw new LocalHostOnboardingError(
      "control_key_mismatch",
      "Control key bytes changed during confirmation; refusing approval.",
    );
  }

  const recheckedSocket = options.embeddedHost.getVerifiedOwnerSocketPath();
  if (!recheckedSocket || recheckedSocket !== verifiedSocket) {
    throw new LocalHostOnboardingError(
      "local_host_unavailable",
      "Verified local host owner socket changed during pairing; refusing approval.",
    );
  }
  const recheckedStatus = await brokerIpc.getStatus(recheckedSocket);
  options.assertCurrent();
  if (
    (recheckedStatus.owner_user_id ?? "").toLowerCase() !== options.userId.toLowerCase() ||
    recheckedStatus.device_id.toLowerCase() !== options.expectedDeviceId.toLowerCase() ||
    recheckedStatus.device_generation !== options.expectedDeviceGeneration ||
    recheckedStatus.identity_pubkey_ed25519 !== options.expectedIdentityPubEd25519
  ) {
    throw new LocalHostOnboardingError(
      "local_endpoint_identity_mismatch",
      "Local host identity changed before key approval; refusing approval.",
    );
  }

  const ownerAuthToken = options.embeddedHost.getOwnerAuthToken();
  await brokerIpc.approveControlKey(recheckedSocket, ownerAuthToken, {
    key_id: options.keyId.toLowerCase(),
    algorithm: "ecdsa-p256",
    public_key: postCloud.derivedClientKey.canonicalPublicKey,
    fingerprint_sha256: postCloud.derivedClientKey.fingerprintSha256,
    label: keyLabel,
  });
  options.assertCurrent();

  return Object.freeze({
    paired: true,
    deviceId: recheckedStatus.device_id.toLowerCase(),
    deviceGeneration: recheckedStatus.device_generation,
    identityPubEd25519: options.expectedIdentityPubEd25519,
    identitySasFingerprint: hostFp.sasFingerprint,
    approvedKeyId: options.keyId.toLowerCase(),
  });
}

export interface LaunchNativeLocalAgentOptions {
  readonly confirmAction: ConfirmLocalHostActionFn;
  readonly operationId?: string;
  readonly userId: string;
  readonly workspaceId: string;
  readonly name: string;
  readonly provider: string;
  readonly cwd?: string;
  readonly model?: string;
  readonly effort?: string;
  readonly runtimeMode?: RuntimeMode;
  readonly launchEngineThread?: (input: {
    readonly operationId: string;
    readonly engineLaunchCommandId: string;
    readonly engineThreadId: string;
    /** Present when the journal already recorded this engine thread as committed (reconcile-only). */
    readonly existingThreadId?: string;
    /** Present when the journal already recorded this engine project as committed. */
    readonly expectedProjectId?: string;
    readonly name: string;
    readonly provider: string;
    readonly cwd: string;
    readonly model?: string;
    readonly effort?: string;
    readonly runtimeMode?: RuntimeMode;
    readonly deviceId: string;
    readonly deviceGeneration: number;
  }) => Promise<{
    readonly projectId: string;
    readonly threadId: string;
    readonly workspaceRoot: string;
    readonly runtimeMode: RuntimeMode;
  }>;
  readonly embeddedHost: EmbeddedHostSupervisor;
  readonly transport: OnboardingCommandPort;
  readonly assertCurrent: () => void;
  readonly brokerIpc?: BrokerOwnerIpcPort;
  readonly userHome?: string;
  readonly nowMs?: () => number;
  /**
   * When true, attempt the single-RTT atomic `create_and_bind_agent_thread` cloud command
   * first and fall back transparently to 2-step `create_agent_principal` + `bind_agent_thread`
   * if the server returns 400 / invalid_request or does not recognize it.
   */
  readonly preferAtomicCloudBind?: boolean;
  readonly onAtomicCloudBindUnsupported?: () => void;
}

export interface LaunchNativeLocalAgentResult {
  readonly operationId: string;
  readonly principalId: string;
  readonly name: string;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly provider: string;
  readonly projectId?: string;
  readonly engineThreadId?: string | null;
  readonly workspaceRoot?: string;
}

/**
 * Create a workspace agent seat and bind it directly to this Mac's verified local
 * embedded/hardened Host Broker in one user-confirmed, resumable flow.
 *
 * Retry consistency: persists a private `0600` operation record keyed by `operationId`
 * in `embeddedHost.stateDir` with stable `seat_command_id`, `bind_command_id`, and
 * `binding_id`, recording `principal_id` and `cloud_bound` after each step so retrying
 * after a partial cloud or local bind failure never creates a duplicate agent seat.
 */
export async function launchNativeLocalAgent(
  options: LaunchNativeLocalAgentOptions,
): Promise<LaunchNativeLocalAgentResult> {
  if (!UUID_RE.test(options.workspaceId)) {
    throw new LocalHostOnboardingError("invalid_workspace_id", "A valid active workspace is required.");
  }
  const operationId = (options.operationId ?? randomUUID()).toLowerCase();
  if (!UUID_RE.test(operationId)) {
    throw new LocalHostOnboardingError("invalid_operation_id", "Expected a valid UUID operationId.");
  }
  const name = options.name.trim();
  if (name.length < 1 || name.length > 80) {
    throw new LocalHostOnboardingError("invalid_agent_name", "Agent name must be 1 to 80 characters.");
  }
  if (!ALLOWED_NATIVE_AGENT_PROVIDERS.has(options.provider)) {
    throw new LocalHostOnboardingError("invalid_provider", `Unsupported local provider: ${options.provider}`);
  }

  const rawCwd = options.cwd?.trim() || options.userHome || homedir();
  if (!isAbsolute(rawCwd) || /[\x00-\x1f\x7f]/.test(rawCwd)) {
    throw new LocalHostOnboardingError("invalid_cwd", "Workspace folder must be a clean absolute path.");
  }
  let resolvedCwd: string;
  try {
    const st = lstatSync(rawCwd);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new LocalHostOnboardingError("invalid_cwd", "Workspace folder must be a real non-symlink directory.");
    }
    resolvedCwd = realpathSync(rawCwd);
  } catch (err) {
    if (err instanceof LocalHostOnboardingError) throw err;
    throw new LocalHostOnboardingError("invalid_cwd", "Workspace folder does not exist.");
  }

  options.assertCurrent();

  const journalDir = options.embeddedHost.stateDir;
  const opLockKey = `${journalDir ?? ""}:${operationId}`;
  if (activeNativeLaunchOperations.has(opLockKey)) {
    throw new LocalHostOnboardingError(
      "operation_in_progress",
      "An agent launch with this operationId is already in progress.",
    );
  }
  activeNativeLaunchOperations.add(opLockKey);

  try {
    const mapBrokerIpcDisconnect = (err: unknown): never => {
      if (err instanceof LocalHostOnboardingError) throw err;
      if (isOwnerIpcDisconnectError(err)) {
        throw new LocalHostOnboardingError(
          "local_host_unavailable",
          "Local host connection was interrupted. Wait a moment and try again, or restart the local host in Settings.",
        );
      }
      throw err;
    };
    const verifiedSocket = options.embeddedHost.getVerifiedOwnerSocketPath();
    if (!verifiedSocket) {
      throw new LocalHostOnboardingError("local_host_unavailable", "Local host is not running.");
    }
    const brokerIpc = options.brokerIpc ?? defaultBrokerOwnerIpcPort;
    const brokerStatus = await brokerIpc.getStatus(verifiedSocket).catch(mapBrokerIpcDisconnect);
    options.assertCurrent();

    const normalizedUserId = options.userId.toLowerCase();
    const normalizedWorkspaceId = options.workspaceId.toLowerCase();
    const normalizedDeviceId = brokerStatus.device_id.toLowerCase();

    if ((brokerStatus.owner_user_id ?? "").toLowerCase() !== normalizedUserId) {
      throw new LocalHostOnboardingError(
        "account_mismatch",
        "Local host owner account does not match the active signed-in account.",
      );
    }

    const nowMs = (options.nowMs ?? Date.now)();
    const targetParams = {
      operationId,
      userId: normalizedUserId,
      workspaceId: normalizedWorkspaceId,
      name,
      provider: options.provider,
      cwd: resolvedCwd,
      deviceId: normalizedDeviceId,
      deviceGeneration: brokerStatus.device_generation,
      nowMs,
    };

    // Fast pre-confirm check if a prior attempt already exists for a different target.
    if (journalDir) {
      const preExisting =
        readPendingLaunchJournal(journalDir, nowMs).find(
          (entry) => entry.operation_id.toLowerCase() === operationId,
        ) ?? null;
      if (preExisting) {
        assertPendingLaunchTargetMatches(preExisting, targetParams);
      }
    }

    const confirmed = await options.confirmAction({
      kind: "launch_native_agent",
      userId: normalizedUserId,
      workspaceId: normalizedWorkspaceId,
      name,
      provider: options.provider,
      cwd: resolvedCwd,
      deviceId: normalizedDeviceId,
    });
    options.assertCurrent();
    if (confirmed !== true) {
      throw new LocalHostOnboardingError(
        "confirmation_required",
        "Explicit confirmation is required to create an agent.",
      );
    }

    // Atomically load or initialize the durable record strictly AFTER confirmation while holding the operation lock.
    let record = loadOrInitializePendingLaunchRecord(journalDir, {
      ...targetParams,
      nowMs: (options.nowMs ?? Date.now)(),
    });

    // 0. Open project and launch or reconcile the real native engine thread whenever the embedded
    //    engine launcher hook is wired. Even when `record.engine_thread_id` was already persisted
    //    in the journal, recovery must revalidate authoritative engine mode against live policy
    //    before completing cloud or local bindings.
    let launchedRuntimeMode: RuntimeMode | undefined = record.owner_launch_runtime_mode ?? undefined;
    if (record.engine_workspace_root) {
      resolvedCwd = record.engine_workspace_root;
    }
    const runEngineLaunchOrReconcile = async (requireExisting: boolean) => {
      if (!options.launchEngineThread) {
        if (record.engine_thread_id || record.engine_project_id) {
          throw new LocalHostOnboardingError(
            "local_host_unavailable",
            "Local engine verifier is unavailable for journaled native agent recovery.",
          );
        }
        return;
      }
      if (record.engine_thread_id && record.engine_thread_id !== record.engine_launch_thread_id) {
        throw new LocalHostOnboardingError(
          "engine_thread_mismatch",
          "Journaled engine thread identity does not match the launch record.",
        );
      }
      const existingThreadId = requireExisting
        ? (record.engine_thread_id ?? record.engine_launch_thread_id)
        : record.engine_thread_id;
      const launched = await options.launchEngineThread({
        operationId,
        engineLaunchCommandId: record.engine_launch_command_id,
        engineThreadId: record.engine_launch_thread_id,
        ...(existingThreadId ? { existingThreadId } : {}),
        ...(record.engine_project_id ? { expectedProjectId: record.engine_project_id } : {}),
        name,
        provider: options.provider,
        cwd: resolvedCwd,
        ...(options.model ? { model: options.model } : {}),
        ...(options.effort ? { effort: options.effort } : {}),
        ...(options.runtimeMode ? { runtimeMode: options.runtimeMode } : {}),
        deviceId: normalizedDeviceId,
        deviceGeneration: brokerStatus.device_generation,
      });
      options.assertCurrent();
      if (launched.threadId !== record.engine_launch_thread_id) {
        throw new LocalHostOnboardingError(
          "engine_thread_mismatch",
          "Local engine returned an unexpected thread identity for this agent launch.",
        );
      }
      if (record.engine_project_id && launched.projectId !== record.engine_project_id) {
        throw new LocalHostOnboardingError(
          "engine_thread_mismatch",
          "Local engine project identity changed during agent launch recovery.",
        );
      }
      resolvedCwd = launched.workspaceRoot;
      launchedRuntimeMode = launched.runtimeMode;
      const changed =
        record.engine_project_id !== launched.projectId ||
        record.engine_thread_id !== launched.threadId ||
        record.engine_workspace_root !== launched.workspaceRoot ||
        record.owner_launch_runtime_mode !== launched.runtimeMode;
      if (changed) {
        record = {
          ...record,
          engine_project_id: launched.projectId,
          engine_thread_id: launched.threadId,
          engine_workspace_root: launched.workspaceRoot,
          owner_launch_runtime_mode: launched.runtimeMode,
        };
        if (journalDir) {
          upsertPendingLaunchRecord(journalDir, record, (options.nowMs ?? Date.now)());
        }
      }
    };
    await runEngineLaunchOrReconcile(Boolean(record.engine_thread_id));
    const hadPrincipalBeforeCloud = Boolean(record.principal_id);

    const boundProjectId = record.engine_project_id ?? resolvedCwd;
    const boundThreadId = record.engine_thread_id ?? null;
    const wakeThreadMode = boundThreadId ? "inbox" : "new_thread";

    let principalId = record.principal_id;
    let confirmedBindingId = record.binding_id.toLowerCase();
    let bindingEpoch = record.binding_epoch ?? 1;

    // Fast path: when neither the seat nor binding has committed yet and atomic cloud bind is
    // enabled with distinct seat/bind command IDs, commit both in a single atomic Edge transaction.
    // Older servers that return 400 / invalid_request fall back seamlessly to the 2-step flow below.
    if (
      options.preferAtomicCloudBind &&
      !principalId &&
      !record.cloud_bound &&
      record.bind_command_id.toLowerCase() !== record.seat_command_id.toLowerCase()
    ) {
      let atomicResponse: Record<string, unknown> | null = null;
      let fallbackToTwoStep = false;
      try {
        atomicResponse = await options.transport.command({
          commandId: record.seat_command_id,
          workspaceId: options.workspaceId,
          scope: "workspace",
          command: {
            kind: "create_and_bind_agent_thread",
            name,
            bind_command_id: record.bind_command_id,
            binding_id: record.binding_id,
            device_id: normalizedDeviceId,
            device_generation: brokerStatus.device_generation,
            engine_env_id: "local",
            engine_project_id: boundProjectId,
            ...(boundThreadId ? { engine_thread_id: boundThreadId } : {}),
            wake_thread_mode: wakeThreadMode,
            inbound_policy: "owner_only",
          },
        });
      } catch (err) {
        const status =
          err && typeof err === "object" && "status" in err && typeof (err as { status?: unknown }).status === "number"
            ? (err as { status: number }).status
            : null;
        const code =
          err && typeof err === "object" && "code" in err && typeof (err as { code?: unknown }).code === "string"
            ? (err as { code: string }).code
            : "";
        const message = err instanceof Error ? err.message : String(err);
        const isUnsupportedAtomicCommand =
          status === 400 &&
          (code === "unknown_command" ||
            code === "unsupported_command" ||
            ((code === "" || code === "invalid_request" || code === "http_400") &&
              /unknown\s+command(?:\s+kind)?|unsupported\s+command|unexpected(?:\s+cloud)?\s+command/i.test(message)));
        if (isUnsupportedAtomicCommand) {
          fallbackToTwoStep = true;
          options.onAtomicCloudBindUnsupported?.();
        } else {
          throw err;
        }
      }
      options.assertCurrent();
      if (!fallbackToTwoStep) {
        const seatObj = atomicResponse
          ? (asRecord(atomicResponse.principal) ?? asRecord(atomicResponse.agent) ?? atomicResponse)
          : null;
        const parsedPrincipalId = (
          typeof seatObj?.principal_id === "string" && UUID_RE.test(seatObj.principal_id)
            ? seatObj.principal_id
            : typeof seatObj?.id === "string" && UUID_RE.test(seatObj.id)
              ? seatObj.id
              : ""
        ).toLowerCase();
        const cloudBinding = atomicResponse ? asRecord(atomicResponse.binding) : null;
        const returnedBindingId =
          typeof cloudBinding?.binding_id === "string" && UUID_RE.test(cloudBinding.binding_id)
            ? cloudBinding.binding_id.toLowerCase()
            : "";
        const returnedBindingEpoch =
          typeof cloudBinding?.binding_epoch === "number" &&
          Number.isSafeInteger(cloudBinding.binding_epoch) &&
          cloudBinding.binding_epoch >= 1
            ? cloudBinding.binding_epoch
            : null;
        if (
          !parsedPrincipalId ||
          !cloudBinding ||
          !returnedBindingId ||
          returnedBindingId !== record.binding_id.toLowerCase() ||
          returnedBindingEpoch === null
        ) {
          throw new LocalHostOnboardingError(
            "agent_bind_failed",
            "Cloud returned a malformed create_and_bind_agent_thread response.",
          );
        }
        principalId = parsedPrincipalId;
        confirmedBindingId = returnedBindingId;
        bindingEpoch = returnedBindingEpoch;
        record = {
          ...record,
          principal_id: principalId,
          binding_id: confirmedBindingId,
          binding_epoch: bindingEpoch,
          cloud_bound: true,
        };
        if (journalDir) {
          upsertPendingLaunchRecord(journalDir, record, (options.nowMs ?? Date.now)());
        }
      }
    }

    // 1. Create the agent principal seat inside the active workspace (or resume from journal / idempotent command_id).
    if (!principalId) {
      const seatResponse = await options.transport.command({
        commandId: record.seat_command_id,
        workspaceId: options.workspaceId,
        scope: "workspace",
        command: {
          kind: "create_agent_principal",
          name,
        },
      });
      options.assertCurrent();

      const seatObj = asRecord(seatResponse.principal) ?? asRecord(seatResponse.agent) ?? seatResponse;
      principalId =
        (typeof seatObj?.principal_id === "string" && UUID_RE.test(seatObj.principal_id)
          ? seatObj.principal_id
          : typeof seatObj?.id === "string" && UUID_RE.test(seatObj.id)
            ? seatObj.id
            : ""
        ).toLowerCase();
      if (!principalId) {
        throw new LocalHostOnboardingError("agent_create_failed", "Cloud did not return a valid agent principal_id.");
      }
      record = { ...record, principal_id: principalId };
      if (journalDir) {
        upsertPendingLaunchRecord(journalDir, record, (options.nowMs ?? Date.now)());
      }
    }

    // 2. Register the cloud agent thread binding against this verified host device (or resume).
    //    If seat creation ran above, re-verify live engine mode and policy ceiling immediately
    //    before committing the cloud binding.
    if (!record.cloud_bound) {
      if (!hadPrincipalBeforeCloud && (options.launchEngineThread || record.engine_thread_id)) {
        await runEngineLaunchOrReconcile(true);
      }
      const bindResponse = await options.transport.command({
        commandId: record.bind_command_id,
        workspaceId: "account",
        scope: "account",
        command: {
          kind: "bind_agent_thread",
          binding_id: record.binding_id,
          principal_id: principalId,
          primary_workspace_id: normalizedWorkspaceId,
          device_id: normalizedDeviceId,
          device_generation: brokerStatus.device_generation,
          engine_env_id: "local",
          engine_project_id: boundProjectId,
          ...(boundThreadId ? { engine_thread_id: boundThreadId } : {}),
          wake_thread_mode: wakeThreadMode,
          inbound_policy: "owner_only",
        },
      });
      options.assertCurrent();

      const cloudBinding = asRecord(bindResponse.binding);
      confirmedBindingId =
        (typeof cloudBinding?.binding_id === "string" ? cloudBinding.binding_id : record.binding_id).toLowerCase();
      bindingEpoch =
        typeof cloudBinding?.binding_epoch === "number" && Number.isSafeInteger(cloudBinding.binding_epoch)
          ? cloudBinding.binding_epoch
          : 1;
      record = {
        ...record,
        binding_id: confirmedBindingId,
        binding_epoch: bindingEpoch,
        cloud_bound: true,
      };
      if (journalDir) {
        upsertPendingLaunchRecord(journalDir, record, (options.nowMs ?? Date.now)());
      }
    }

    // 3. Re-verify owner.sock, broker identity, and live engine mode/policy immediately before
    //    committing the local binding.
    const recheckedSocket = options.embeddedHost.getVerifiedOwnerSocketPath();
    if (!recheckedSocket || recheckedSocket !== verifiedSocket) {
      throw new LocalHostOnboardingError(
        "local_host_unavailable",
        "Verified local host owner socket changed during agent launch; refusing local bind.",
      );
    }
    const recheckedStatus = await brokerIpc.getStatus(recheckedSocket).catch(mapBrokerIpcDisconnect);
    options.assertCurrent();
    if (
      (recheckedStatus.owner_user_id ?? "").toLowerCase() !== normalizedUserId ||
      recheckedStatus.device_id.toLowerCase() !== normalizedDeviceId ||
      recheckedStatus.device_generation !== brokerStatus.device_generation
    ) {
      throw new LocalHostOnboardingError(
        "local_endpoint_identity_mismatch",
        "Local host identity changed before local agent bind; refusing local bind.",
      );
    }
    if (options.launchEngineThread || record.engine_thread_id) {
      await runEngineLaunchOrReconcile(true);
    }
    const finalSocket = options.embeddedHost.getVerifiedOwnerSocketPath();
    if (!finalSocket || finalSocket !== verifiedSocket) {
      throw new LocalHostOnboardingError(
        "local_host_unavailable",
        "Verified local host owner socket changed after final engine check; refusing local bind.",
      );
    }
    const ownerAuthToken = options.embeddedHost.getOwnerAuthToken();
    await brokerIpc
      .addOrUpdateBinding(finalSocket, ownerAuthToken, {
        binding_id: confirmedBindingId,
        binding_epoch: bindingEpoch,
        workspace_id: normalizedWorkspaceId,
        principal_id: principalId,
        engine_env_id: "local",
        engine_project_id: boundProjectId,
        engine_thread_id: boundThreadId,
        wake_thread_mode: wakeThreadMode,
        workspace_root: resolvedCwd,
        provider: options.provider,
        inbound_policy: "owner_only",
        ...(launchedRuntimeMode ? { owner_launch_runtime_mode: launchedRuntimeMode } : {}),
      })
      .catch(mapBrokerIpcDisconnect);
    options.assertCurrent();

    if (journalDir) {
      removePendingLaunchRecord(journalDir, operationId, (options.nowMs ?? Date.now)());
    }

    return Object.freeze({
      operationId,
      principalId,
      name,
      bindingId: confirmedBindingId,
      bindingEpoch,
      deviceId: normalizedDeviceId,
      deviceGeneration: brokerStatus.device_generation,
      provider: options.provider,
      ...(record.engine_project_id ? { projectId: record.engine_project_id } : {}),
      ...(boundThreadId ? { engineThreadId: boundThreadId } : {}),
      workspaceRoot: resolvedCwd,
    });
  } finally {
    activeNativeLaunchOperations.delete(opLockKey);
  }
}

export interface EnrollDelegatedLeadKeyOptions {
  readonly userId: string;
  readonly key: Omit<TrustedDelegatedLeadKeyRecord, "approved_at" | "revoked_at">;
  readonly embeddedHost: Pick<EmbeddedHostSupervisor, "getVerifiedOwnerSocketPath" | "getOwnerAuthToken">;
  readonly confirmAction: ConfirmLocalHostActionFn;
  readonly assertCurrent: () => void;
  readonly brokerIpc?: BrokerOwnerIpcPort;
}

/**
 * Desktop-local delegated lead key enrollment:
 * 1. Validates cryptographic key shape, SHA-256 fingerprint, capability allowlist, and ceilings.
 * 2. Verifies the live local `owner.sock` Broker identity and owner account.
 * 3. Requires explicit native OS confirmation (`enroll_delegated_lead_key`) showing full scope.
 * 4. Re-verifies `owner.sock` and host identity after confirmation, then commits strictly over
 *    authenticated local `owner.sock` IPC (`approve_delegated_lead_key`).
 */
export async function enrollDelegatedLeadKeyWithConfirmation(
  options: EnrollDelegatedLeadKeyOptions,
): Promise<TrustedDelegatedLeadKeyRecord> {
  const normalizedUserId = options.userId.trim().toLowerCase();
  const validated = validateTrustedDelegatedLeadKeyInput(options.key);
  const brokerIpc = options.brokerIpc ?? defaultBrokerOwnerIpcPort;
  if (typeof brokerIpc.approveDelegatedLeadKey !== "function") {
    throw new LocalHostOnboardingError(
      "delegated_key_ipc_unavailable",
      "Local broker owner IPC port does not support delegated lead key enrollment.",
    );
  }

  const verifiedSocket = options.embeddedHost.getVerifiedOwnerSocketPath();
  if (!verifiedSocket) {
    throw new LocalHostOnboardingError(
      "local_host_unavailable",
      "Local host owner socket is unavailable; start this Mac's host before enrolling a delegated lead key.",
    );
  }
  const initialStatus = await brokerIpc.getStatus(verifiedSocket);
  options.assertCurrent();
  if ((initialStatus.owner_user_id ?? "").toLowerCase() !== normalizedUserId) {
    throw new LocalHostOnboardingError(
      "local_endpoint_identity_mismatch",
      "Local host belongs to a different account; refusing delegated lead key enrollment.",
    );
  }

  const approved = await options.confirmAction({
    kind: "enroll_delegated_lead_key",
    userId: normalizedUserId,
    workspaceId: validated.workspace_id,
    leadPrincipalId: validated.lead_principal_id,
    grantId: validated.grant_id,
    deviceId: initialStatus.device_id,
    deviceGeneration: initialStatus.device_generation,
    hostSasFingerprint: initialStatus.identity_sas,
    keyId: validated.key_id,
    keyFingerprintSha256: validated.fingerprint_sha256,
    keyLabel: validated.label,
    capabilities: validated.max_capabilities,
    allowedProviders: validated.allowed_providers,
    maxRuntimeMode: validated.max_runtime_mode,
    allowedWorkspaceRoots: validated.allowed_workspace_roots,
  });
  options.assertCurrent();
  if (!approved) {
    throw new LocalHostOnboardingError("user_cancelled", "Delegated lead key enrollment was cancelled.");
  }

  const recheckedSocket = options.embeddedHost.getVerifiedOwnerSocketPath();
  if (!recheckedSocket || recheckedSocket !== verifiedSocket) {
    throw new LocalHostOnboardingError(
      "local_host_unavailable",
      "Verified local host owner socket changed during confirmation; refusing enrollment.",
    );
  }
  const recheckedStatus = await brokerIpc.getStatus(recheckedSocket);
  options.assertCurrent();
  if (
    (recheckedStatus.owner_user_id ?? "").toLowerCase() !== normalizedUserId ||
    recheckedStatus.device_id.toLowerCase() !== initialStatus.device_id.toLowerCase() ||
    recheckedStatus.device_generation !== initialStatus.device_generation
  ) {
    throw new LocalHostOnboardingError(
      "local_endpoint_identity_mismatch",
      "Local host identity changed during confirmation; refusing delegated lead key enrollment.",
    );
  }

  const ownerAuthToken = options.embeddedHost.getOwnerAuthToken();
  return await brokerIpc.approveDelegatedLeadKey(recheckedSocket, ownerAuthToken, validated);
}
