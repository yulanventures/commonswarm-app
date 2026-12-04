/**
 * Strict environment allowlist and explicit scrub rules for the separated host process model
 * (Engine, Host Broker, Bridge, and child sessions).
 *
 * Blocks login-shell credential leaks and untrusted ACP override variables while preserving
 * explicit benign runtime requirements (`PATH`, `NODE_EXTRA_CA_CERTS`, and minimal POSIX vars).
 */
import { homedir } from "node:os";
import { isAbsolute, normalize, resolve } from "node:path";

export type HostProcessRole = "engine" | "broker" | "bridge" | "child";

/** Explicit minimal allowlist copied from parent environment when present. */
export const PARITY_ENV_ALLOWLIST: ReadonlySet<string> = Object.freeze(
  new Set([
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TERM",
    "NODE_EXTRA_CA_CERTS",
  ]),
);

/** Exact environment variable names explicitly scrubbed across all host roles. */
export const PARITY_ENV_SCRUB_EXACT: ReadonlySet<string> = Object.freeze(
  new Set([
    "CLAUDE_CODE_OAUTH_TOKEN",
    "GOG_KEYRING_PASSWORD",
    "NODE_OPTIONS",
    "PYTHONOPTIMIZE",
    "OP_SERVICE_ACCOUNT_TOKEN",
    "CLAUDECODE",
    "ANTIGRAVITY_CSRF_TOKEN",
    "CODEX_THREAD_ID",
    "CODEX_SANDBOX",
    "T3CODE_RELAY_URL",
    "T3CODE_LAN",
  ]),
);

/** Prefix families explicitly scrubbed from inherited environments. */
export const PARITY_ENV_SCRUB_PREFIXES: readonly string[] = Object.freeze([
  "CLAUDE_CODE_",
  "T3_ACP_MCP_",
  "T3CODE_",
  "CODEX_",
  "HERMES_T3_",
  "CLERK_",
  "SWARM_",
]);

/** Secondary deny regex for credential-like names (applied after explicit benign allowlist check). */
const SENSITIVE_NAME_RE =
  /(?:^|_)(?:SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|API_KEY|KEYRING|CSRF|AUTH|COOKIE)(?:_|$)/i;

/** Controlled variables injected exclusively by the Engine launcher (never inherited). */
export const ENGINE_CONTROLLED_ENV_KEYS: ReadonlySet<string> = Object.freeze(
  new Set(["T3CODE_HOME", "T3CODE_OTEL_SDK_DISABLED"]),
);

export function isParityEnvKeyScrubbed(key: string, role: HostProcessRole = "broker"): boolean {
  if (PARITY_ENV_SCRUB_EXACT.has(key)) return true;
  if (role === "engine" && ENGINE_CONTROLLED_ENV_KEYS.has(key)) return false;
  for (const prefix of PARITY_ENV_SCRUB_PREFIXES) {
    if (key.startsWith(prefix)) return true;
  }
  if (!PARITY_ENV_ALLOWLIST.has(key)) return true;
  if (key !== "NODE_EXTRA_CA_CERTS" && SENSITIVE_NAME_RE.test(key)) return true;
  return false;
}

function buildBaseScrubbedEnv(
  parentEnv: NodeJS.ProcessEnv | Record<string, string | undefined>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(parentEnv)) {
    if (typeof value !== "string") continue;
    if (isParityEnvKeyScrubbed(key, "broker")) continue;
    out[key] = value;
  }
  return out;
}

/** Build a strictly allowlisted environment for the Host Broker process. */
export function buildScrubbedBrokerEnv(
  parentEnv: NodeJS.ProcessEnv | Record<string, string | undefined> = process.env,
): Record<string, string> {
  return buildBaseScrubbedEnv(parentEnv);
}

/** Build a strictly allowlisted environment for the untrusted network-facing Bridge process. */
export function buildScrubbedBridgeEnv(
  parentEnv: NodeJS.ProcessEnv | Record<string, string | undefined> = process.env,
): Record<string, string> {
  return buildBaseScrubbedEnv(parentEnv);
}

/** Build a strictly allowlisted environment for a child provider/tool session. */
export function buildScrubbedChildEnv(
  parentEnv: NodeJS.ProcessEnv | Record<string, string | undefined> = process.env,
): Record<string, string> {
  return buildBaseScrubbedEnv(parentEnv);
}

/**
 * Validate that an isolated engine state directory never points at legacy `~/.t3`.
 */
export function assertIsolatedEngineHome(engineHome: string, userHome: string = homedir()): string {
  if (!isAbsolute(engineHome) || /[\x00-\x1f\x7f]/.test(engineHome)) {
    throw new Error("Engine home must be an absolute path without control characters.");
  }
  const normalizedHome = normalize(resolve(engineHome));
  const legacyT3 = normalize(resolve(userHome, ".t3"));
  if (normalizedHome === legacyT3 || normalizedHome.startsWith(`${legacyT3}/`)) {
    throw new Error("Engine home must be isolated from legacy ~/.t3.");
  }
  return normalizedHome;
}

/**
 * Build the Engine process environment: strict allowlist + controlled `T3CODE_HOME` and
 * `T3CODE_OTEL_SDK_DISABLED=1`. Any inherited `T3CODE_*` (including `T3CODE_HOME`,
 * `T3CODE_RELAY_URL`, `T3CODE_LAN`) is ignored and replaced cleanly.
 */
export function buildScrubbedEngineEnv(
  parentEnv: NodeJS.ProcessEnv | Record<string, string | undefined>,
  options: { readonly engineHome: string; readonly userHome?: string },
): Record<string, string> {
  const safeHome = assertIsolatedEngineHome(options.engineHome, options.userHome ?? parentEnv.HOME ?? homedir());
  const out = buildBaseScrubbedEnv(parentEnv);
  out.T3CODE_HOME = safeHome;
  out.T3CODE_OTEL_SDK_DISABLED = "1";
  return out;
}

export interface EnvAuditResult {
  readonly ok: boolean;
  readonly role: HostProcessRole;
  readonly leakedKeys: readonly string[];
  readonly missingRequired: readonly string[];
}

/**
 * Audit a constructed environment against the role's allowlist/scrub invariants.
 */
export function auditEnvironmentHygiene(
  env: Record<string, string | undefined>,
  role: HostProcessRole,
): EnvAuditResult {
  const leakedKeys: string[] = [];
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) continue;
    if (isParityEnvKeyScrubbed(key, role)) {
      leakedKeys.push(key);
    }
  }
  const missingRequired: string[] = [];
  if (role === "engine") {
    if (!env.T3CODE_HOME) missingRequired.push("T3CODE_HOME");
    if (env.T3CODE_OTEL_SDK_DISABLED !== "1") missingRequired.push("T3CODE_OTEL_SDK_DISABLED=1");
  }
  return {
    ok: leakedKeys.length === 0 && missingRequired.length === 0,
    role,
    leakedKeys: leakedKeys.sort(),
    missingRequired,
  };
}
