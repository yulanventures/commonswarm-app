/**
 * Hardened local stdio MCP connector admission & OS-sandboxed launcher (Gates 12, 13, 14).
 *
 * Security invariants:
 * - Gate 12: Adding or modifying stdio executable, argv, environment, cwd, or grants
 *   requires local native owner confirmation ONLY. Unconditionally rejects remote owners,
 *   delegated peers, and model-driven registration.
 * - Gate 13: Spawns a pinned absolute executable with literal argv (`shell: false`),
 *   approved canonical cwd, and a fresh allowlisted environment enforcing ALL `engine-pin`
 *   forbidden exact names and prefixes AFTER overlays. Prohibits shell and interpreter
 *   escape configurations under ordinary grants.
 * - Gate 14: Enforces OS sandbox (`macos-seatbelt` via `/usr/bin/sandbox-exec` or
 *   `linux-bwrap` via `/usr/bin/bwrap`), filesystem/network limits, and process lifetime.
 *   Refuses launch (`sandbox_unavailable`) if the declared sandbox cannot be enforced.
 */
import { ENGINE_ENV_PREFIX } from "../parity-env.js";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { accessSync, chmodSync, constants, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import {
  McpGatewayError,
  type LocalStdioMcpConnectorConfig,
  type McpManagementActor,
  type StdioSandboxKind,
} from "./types.js";

/** Mirrors `deploy/host-engine/engine-pin.json` runtimeContract forbidden env rules + dynamic linker/shell guards. */
export const STDIO_FORBIDDEN_ENV_EXACT: readonly string[] = Object.freeze([
  `${ENGINE_ENV_PREFIX}RELAY_URL`,
  `${ENGINE_ENV_PREFIX}LAN`,
  "CLAUDE_CODE_OAUTH_TOKEN",
  "GOG_KEYRING_PASSWORD",
  "NODE_OPTIONS",
  "PYTHONOPTIMIZE",
  "PYTHONPATH",
  "PYTHONSTARTUP",
  "OP_SERVICE_ACCOUNT_TOKEN",
  "CLAUDECODE",
  "ANTIGRAVITY_CSRF_TOKEN",
  "CODEX_THREAD_ID",
  "CODEX_SANDBOX",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "BASH_ENV",
  "ENV",
  "ZDOTDIR",
  "IFS",
]);

export const STDIO_FORBIDDEN_ENV_PREFIXES: readonly string[] = Object.freeze([
  "CLERK_",
  `${ENGINE_ENV_PREFIX}RELAY_`,
  "CLAUDE_CODE_",
  "T3_ACP_MCP_",
  "HERMES_T3_",
  "SWARM_",
  "DYLD_",
  "BASH_FUNC_",
]);

const BASE_ALLOWLIST_ENV_KEYS = new Set(["PATH", "HOME", "TMPDIR", "LANG"]);

const FORBIDDEN_SHELL_AND_ESCAPE_EXECUTABLES = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "csh",
  "tcsh",
  "ksh",
  "mksh",
  "ash",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "osascript",
  "env",
  "sudo",
  "su",
  "doas",
  "ssh",
  "scp",
  "sftp",
  "nc",
  "ncat",
  "netcat",
  "socat",
  "curl",
  "wget",
  "perl",
  "ruby",
  "php",
  "awk",
  "gawk",
  "mawk",
  "expect",
  "xargs",
  "find",
  "eval",
  "exec",
]);

const INTERPRETER_EXECUTABLES = new Set([
  "node",
  "nodejs",
  "python",
  "python2",
  "python3",
  "deno",
  "bun",
]);

const INTERPRETER_ESCAPE_FLAGS = new Set([
  "-e",
  "--eval",
  "-p",
  "--print",
  "-c",
  "-i",
  "--interactive",
  "-m",
  "--require",
  "-r",
  "--import",
  "--loader",
  "--experimental-loader",
  "eval",
  "repl",
]);

export const DEFAULT_STDIO_MAX_LIFETIME_MS = 10 * 60_000;
export const HARD_STDIO_MAX_LIFETIME_MS = 60 * 60_000;

/**
 * Gate 12: Require local native owner confirmation to add or modify any local stdio connector
 * (executable, argv, env, cwd, or grants). Unconditionally denies remote owners, delegated
 * peers, and model-driven registration.
 */
export function assertLocalNativeStdioAuthority(actor: McpManagementActor): void {
  if (actor.kind === "remote_owner" || actor.kind === "relay_client" || actor.kind === "lan_client") {
    throw new McpGatewayError(
      "stdio_remote_denied",
      "Remote owners and non-local callers cannot register or modify local stdio MCP connectors.",
      403,
    );
  }
  if (actor.kind === "delegated_peer") {
    throw new McpGatewayError(
      "stdio_delegated_denied",
      "Delegated peers cannot register or modify local stdio MCP connectors.",
      403,
    );
  }
  if (actor.kind === "model_tool") {
    throw new McpGatewayError(
      "stdio_model_denied",
      "Model-driven registration or mutation of local stdio MCP connectors is strictly forbidden.",
      403,
    );
  }
  if (actor.kind !== "local_owner" || actor.trustSource !== "local_owner_ipc" || !actor.localNativeOwnerConfirmed) {
    throw new McpGatewayError(
      "stdio_confirmation_required",
      "Adding or changing a local stdio MCP connector requires explicit local native owner confirmation.",
      403,
    );
  }
}

function isPathWithinRoots(canonicalPath: string, allowedRoots: readonly string[]): boolean {
  for (const root of allowedRoots) {
    let realRoot: string;
    try {
      realRoot = realpathSync(root);
    } catch {
      continue;
    }
    const rel = relative(realRoot, canonicalPath);
    if (rel === "" || (!rel.startsWith(`..${sep}`) && rel !== ".." && !isAbsolute(rel))) {
      return true;
    }
  }
  return false;
}

/**
 * Check whether `canonicalPath` overlaps any excluded private state root in EITHER direction
 * (inside the private root, equal to it, or an ancestor containing the private root).
 */
function overlapsExcludedPrivateRoots(
  canonicalPath: string,
  excludedPrivateRoots: readonly string[] | undefined,
): boolean {
  if (!excludedPrivateRoots || excludedPrivateRoots.length === 0) return false;
  for (const rawExcluded of excludedPrivateRoots) {
    if (!rawExcluded || !isAbsolute(rawExcluded)) continue;
    let realExcluded: string;
    try {
      realExcluded = realpathSync(rawExcluded);
    } catch {
      realExcluded = resolve(rawExcluded);
    }
    const relChild = relative(realExcluded, canonicalPath);
    const insideExcluded =
      relChild === "" || (!relChild.startsWith(`..${sep}`) && relChild !== ".." && !isAbsolute(relChild));
    if (insideExcluded) return true;

    const relAncestor = relative(canonicalPath, realExcluded);
    const containsExcluded =
      relAncestor === "" || (!relAncestor.startsWith(`..${sep}`) && relAncestor !== ".." && !isAbsolute(relAncestor));
    if (containsExcluded) return true;
  }
  return false;
}

/**
 * Gate 13: Validate pinned executable, literal argv, approved canonical cwd, and
 * shell/interpreter escape restrictions.
 */
export function validateStdioConnectorSpec(input: {
  readonly executablePath: string;
  readonly executableSha256?: string;
  readonly argv: readonly string[];
  readonly cwd: string;
  readonly env: Readonly<Record<string, string>>;
  readonly allowedWorkspaceRoots: readonly string[];
  readonly excludedPrivateRoots?: readonly string[];
  readonly baseProcessEnv?: NodeJS.ProcessEnv;
  readonly forbiddenEnvExact?: readonly string[];
  readonly forbiddenEnvPrefixes?: readonly string[];
}): {
  readonly canonicalExecutable: string;
  readonly canonicalCwd: string;
  readonly literalArgv: readonly string[];
  readonly cleanEnv: Readonly<Record<string, string>>;
} {
  if (!input.executablePath || !isAbsolute(input.executablePath) || /[\x00-\x1f\x7f]/.test(input.executablePath)) {
    throw new McpGatewayError(
      "stdio_executable_invalid",
      "Local stdio executable must be a pinned absolute path without control characters.",
      400,
    );
  }
  let canonicalExecutable: string;
  try {
    canonicalExecutable = realpathSync(input.executablePath);
    const st = lstatSync(canonicalExecutable);
    if (!st.isFile() || st.isSymbolicLink()) {
      throw new Error("not regular file");
    }
    if ((st.mode & 0o022) !== 0) {
      throw new Error("group or world writable executable rejected");
    }
    accessSync(canonicalExecutable, constants.X_OK);
  } catch (err) {
    throw new McpGatewayError(
      "stdio_executable_invalid",
      `Pinned stdio executable is invalid or not safely executable: ${err instanceof Error ? err.message : String(err)}`,
      403,
    );
  }

  if (input.executableSha256 !== undefined) {
    if (!/^[0-9a-f]{64}$/i.test(input.executableSha256)) {
      throw new McpGatewayError("stdio_executable_invalid", "executableSha256 must be a 64-hex SHA-256 digest.", 400);
    }
    const actualSha = createHash("sha256").update(readFileSync(canonicalExecutable)).digest("hex");
    if (actualSha.toLowerCase() !== input.executableSha256.toLowerCase()) {
      throw new McpGatewayError(
        "stdio_executable_invalid",
        "Pinned stdio executable SHA-256 digest mismatch.",
        403,
      );
    }
  }

  const execBase = basename(canonicalExecutable).toLowerCase();
  if (FORBIDDEN_SHELL_AND_ESCAPE_EXECUTABLES.has(execBase)) {
    throw new McpGatewayError(
      "stdio_shell_escape_denied",
      `Shell or escape executable "${execBase}" is prohibited under ordinary stdio connector grants.`,
      403,
    );
  }

  if (!Array.isArray(input.argv) || input.argv.length > 64) {
    throw new McpGatewayError("invalid_input", "stdio argv must be an array of at most 64 literal arguments.", 400);
  }
  const literalArgv: string[] = [];
  for (const arg of input.argv) {
    if (typeof arg !== "string" || arg.includes("\x00") || arg.length > 4096) {
      throw new McpGatewayError("invalid_input", "stdio argv entries must be bounded non-NUL strings.", 400);
    }
    literalArgv.push(arg);
  }

  if (INTERPRETER_EXECUTABLES.has(execBase)) {
    for (const arg of literalArgv) {
      const flag = arg.split("=")[0]?.toLowerCase() ?? "";
      if (INTERPRETER_ESCAPE_FLAGS.has(flag)) {
        throw new McpGatewayError(
          "stdio_shell_escape_denied",
          `Interpreter escape argument "${arg}" is prohibited for "${execBase}" under ordinary grants.`,
          403,
        );
      }
    }
    // Require a pinned absolute script file inside approved workspace roots (never interactive stdin/eval).
    const firstNonFlag = literalArgv.find((a) => !a.startsWith("-"));
    if (!firstNonFlag || !isAbsolute(firstNonFlag)) {
      throw new McpGatewayError(
        "stdio_shell_escape_denied",
        `Interpreter "${execBase}" requires a pinned absolute script path under approved roots.`,
        403,
      );
    }
    let realScript: string;
    try {
      realScript = realpathSync(firstNonFlag);
      const st = lstatSync(realScript);
      if (!st.isFile()) throw new Error("not a file");
    } catch {
      throw new McpGatewayError(
        "stdio_executable_invalid",
        `Interpreter script path "${firstNonFlag}" does not exist or is not a regular file.`,
        403,
      );
    }
    if (
      !isPathWithinRoots(realScript, input.allowedWorkspaceRoots) ||
      overlapsExcludedPrivateRoots(realScript, input.excludedPrivateRoots)
    ) {
      throw new McpGatewayError(
        "stdio_cwd_denied",
        `Interpreter script "${realScript}" is outside approved workspace roots or overlaps private state.`,
        403,
      );
    }
  }

  // Approved canonical cwd validation
  if (!input.cwd || !isAbsolute(input.cwd) || /[\x00-\x1f\x7f]/.test(input.cwd)) {
    throw new McpGatewayError("stdio_cwd_denied", "stdio cwd must be an approved absolute directory path.", 403);
  }
  let canonicalCwd: string;
  try {
    canonicalCwd = realpathSync(input.cwd);
    const st = lstatSync(canonicalCwd);
    if (!st.isDirectory()) throw new Error("not directory");
  } catch {
    throw new McpGatewayError("stdio_cwd_denied", "stdio cwd does not exist or is not a directory.", 403);
  }
  if (overlapsExcludedPrivateRoots(canonicalCwd, input.excludedPrivateRoots)) {
    throw new McpGatewayError(
      "stdio_cwd_denied",
      `stdio cwd "${canonicalCwd}" overlaps private host/desktop state and is forbidden.`,
      403,
    );
  }
  if (!isPathWithinRoots(canonicalCwd, input.allowedWorkspaceRoots)) {
    throw new McpGatewayError("stdio_cwd_denied", `stdio cwd "${canonicalCwd}" escapes approved workspace roots.`, 403);
  }

  // Build fresh allowlisted environment and enforce forbidden exact names & prefixes AFTER overlays.
  const forbiddenExact = new Set(
    (input.forbiddenEnvExact ?? STDIO_FORBIDDEN_ENV_EXACT).map((k) => k.toUpperCase()),
  );
  const forbiddenPrefixes = (input.forbiddenEnvPrefixes ?? STDIO_FORBIDDEN_ENV_PREFIXES).map((p) =>
    p.toUpperCase(),
  );
  const isForbiddenEnvKey = (name: string): boolean => {
    const upper = name.toUpperCase();
    if (forbiddenExact.has(upper)) return true;
    return forbiddenPrefixes.some((prefix) => upper.startsWith(prefix));
  };

  const baseEnv = input.baseProcessEnv ?? process.env;
  const cleanEnv: Record<string, string> = {};
  for (const key of BASE_ALLOWLIST_ENV_KEYS) {
    const val = baseEnv[key];
    if (typeof val === "string" && val.length > 0 && !isForbiddenEnvKey(key)) {
      cleanEnv[key] = val;
    }
  }
  if (!cleanEnv.PATH) {
    cleanEnv.PATH = "/usr/bin:/bin:/usr/sbin:/sbin";
  }

  for (const [rawKey, rawVal] of Object.entries(input.env ?? {})) {
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(rawKey)) {
      throw new McpGatewayError("stdio_env_forbidden", `Invalid stdio environment variable name: "${rawKey}".`, 400);
    }
    if (typeof rawVal !== "string" || rawVal.includes("\x00") || rawVal.length > 16_384) {
      throw new McpGatewayError("stdio_env_forbidden", `Invalid stdio environment value for "${rawKey}".`, 400);
    }
    if (isForbiddenEnvKey(rawKey)) {
      throw new McpGatewayError(
        "stdio_env_forbidden",
        `Environment variable "${rawKey}" is forbidden by engine-pin security policy.`,
        403,
      );
    }
    cleanEnv[rawKey] = rawVal;
  }

  // Final post-overlay scrub check: guarantee zero forbidden names or prefixes survive.
  for (const key of Object.keys(cleanEnv)) {
    if (isForbiddenEnvKey(key)) {
      throw new McpGatewayError(
        "stdio_env_forbidden",
        `Forbidden environment variable "${key}" survived overlay.`,
        403,
      );
    }
  }

  return {
    canonicalExecutable,
    canonicalCwd,
    literalArgv: Object.freeze(literalArgv),
    cleanEnv: Object.freeze(cleanEnv),
  };
}

function escapeSeatbeltString(value: string): string {
  return value.replaceAll("\\", "\\\\").replaceAll('"', '\\"');
}

function collectAncestorLiterals(paths: readonly string[]): readonly string[] {
  const seen = new Set<string>(["/"]);
  for (const p of paths) {
    let cur = dirname(p);
    while (cur && cur !== "/" && !seen.has(cur)) {
      seen.add(cur);
      const next = dirname(cur);
      if (next === cur) break;
      cur = next;
    }
  }
  return [...seen].sort();
}

function detectExecutableRuntimeReadSubpaths(canonicalExecutable: string): readonly string[] {
  const out: string[] = [];
  if (canonicalExecutable.startsWith("/opt/homebrew/")) {
    out.push(
      "/opt/homebrew/Cellar",
      "/opt/homebrew/opt",
      "/opt/homebrew/lib",
      "/opt/homebrew/etc",
    );
  } else if (canonicalExecutable.startsWith("/usr/local/")) {
    out.push(
      "/usr/local/Cellar",
      "/usr/local/opt",
      "/usr/local/lib",
      "/usr/local/etc",
    );
  } else if (canonicalExecutable.startsWith("/nix/store/")) {
    out.push("/nix/store");
  }
  return out;
}

export function renderMacosSeatbeltProfile(input: {
  readonly canonicalExecutable: string;
  readonly canonicalCwd: string;
  readonly scratchDir: string;
  readonly allowedReadPaths?: readonly string[];
}): string {
  const execEsc = escapeSeatbeltString(input.canonicalExecutable);
  const cwdEsc = escapeSeatbeltString(input.canonicalCwd);
  const scratchEsc = escapeSeatbeltString(input.scratchDir);
  const extraRuntime = detectExecutableRuntimeReadSubpaths(input.canonicalExecutable);
  const approvedReads = (input.allowedReadPaths ?? []).filter((p) => isAbsolute(p) && p !== "/");

  const ancestorPaths = collectAncestorLiterals([
    input.canonicalExecutable,
    input.canonicalCwd,
    input.scratchDir,
    ...extraRuntime,
    ...approvedReads,
  ]);
  const ancestorRules = ancestorPaths.map((p) => `(literal "${escapeSeatbeltString(p)}")`).join(" ");

  const narrowReadSubpaths = [
    "/System/Library",
    "/System/Cryptexes",
    "/System/Volumes/Preboot/Cryptexes",
    "/usr/lib",
    "/usr/share",
    "/Library/Apple",
    "/private/var/db/dyld",
    "/private/var/db/timezone",
    "/private/etc/ssl",
    "/dev",
    ...extraRuntime,
    ...approvedReads,
    input.canonicalCwd,
    input.scratchDir,
  ];
  const uniqueSubpaths = [...new Set(narrowReadSubpaths)];
  const readSubpathRules = uniqueSubpaths.map((p) => `  (subpath "${escapeSeatbeltString(p)}")`).join("\n");

  return [
    "(version 1)",
    "(deny default)",
    "(allow process-exec)",
    "(allow process-fork)",
    "(allow signal (target self))",
    "(allow sysctl-read)",
    `(allow file-read-metadata ${ancestorRules})`,
    "(allow file-read*",
    '  (literal "/")',
    '  (literal "/private/etc/localtime")',
    `  (literal "${execEsc}")`,
    readSubpathRules,
    ")",
    `(allow file-write* (subpath "${cwdEsc}") (subpath "${scratchEsc}") (literal "/dev/null"))`,
    "(deny network*)",
  ].join("\n");
}

export function renderLinuxBwrapArgs(input: {
  readonly canonicalExecutable: string;
  readonly canonicalCwd: string;
  readonly scratchDir: string;
  readonly literalArgv: readonly string[];
  readonly allowedReadPaths?: readonly string[];
}): readonly string[] {
  const args: string[] = [
    "--die-with-parent",
    "--new-session",
    "--unshare-net",
    "--unshare-pid",
    "--unshare-ipc",
    "--unshare-uts",
    "--tmpfs",
    "/",
    "--proc",
    "/proc",
    "--dev",
    "/dev",
    "--ro-bind-try",
    "/usr",
    "/usr",
    "--ro-bind-try",
    "/lib",
    "/lib",
    "--ro-bind-try",
    "/lib64",
    "/lib64",
    "--ro-bind-try",
    "/bin",
    "/bin",
    "--ro-bind-try",
    "/sbin",
    "/sbin",
    "--ro-bind-try",
    "/etc/ld.so.cache",
    "/etc/ld.so.cache",
    "--ro-bind-try",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf",
    "--ro-bind-try",
    "/etc/ld.so.conf.d",
    "/etc/ld.so.conf.d",
    "--ro-bind-try",
    "/etc/localtime",
    "/etc/localtime",
    "--ro-bind-try",
    "/etc/ssl/certs",
    "/etc/ssl/certs",
    "--ro-bind-try",
    "/etc/ca-certificates",
    "/etc/ca-certificates",
  ];

  // Bind executable read-only when it resides outside the already-mounted standard system prefixes.
  const inStandardPrefix =
    input.canonicalExecutable.startsWith("/usr/") ||
    input.canonicalExecutable.startsWith("/bin/") ||
    input.canonicalExecutable.startsWith("/sbin/");
  if (!inStandardPrefix) {
    args.push("--ro-bind", input.canonicalExecutable, input.canonicalExecutable);
  }
  for (const extra of detectExecutableRuntimeReadSubpaths(input.canonicalExecutable)) {
    args.push("--ro-bind-try", extra, extra);
  }
  for (const extra of input.allowedReadPaths ?? []) {
    if (isAbsolute(extra) && extra !== "/") {
      args.push("--ro-bind", extra, extra);
    }
  }

  args.push(
    "--bind",
    input.canonicalCwd,
    input.canonicalCwd,
    "--bind",
    input.scratchDir,
    "/tmp",
    "--setenv",
    "TMPDIR",
    "/tmp",
    "--setenv",
    "TEMP",
    "/tmp",
    "--setenv",
    "TMP",
    "/tmp",
    "--setenv",
    "HOME",
    "/tmp",
    "--chdir",
    input.canonicalCwd,
    "--",
    input.canonicalExecutable,
    ...input.literalArgv,
  );
  return Object.freeze(args);
}

export interface SandboxCommandPlan {
  readonly sandbox: StdioSandboxKind;
  readonly command: string;
  readonly args: readonly string[];
  readonly cwd: string;
  readonly scratchDir: string;
  readonly ownsScratchDir: boolean;
  readonly env: Readonly<Record<string, string>>;
  readonly maxLifetimeMs: number;
}

/**
 * Gate 14: Build an OS-sandboxed command plan for a validated stdio connector.
 * Refuses launch (`sandbox_unavailable`) if the declared OS sandbox binary is
 * missing, non-executable, or incompatible with the current platform.
 * Isolates a per-child 0700 scratch directory and limits filesystem reads strictly
 * to the approved workspace, pinned executable/runtime libraries, and scratch.
 */
export function buildSandboxedStdioPlan(input: {
  readonly connector: Pick<
    LocalStdioMcpConnectorConfig,
    "executablePath" | "executableSha256" | "argv" | "cwd" | "env" | "sandbox" | "maxLifetimeMs"
  >;
  readonly allowedWorkspaceRoots: readonly string[];
  readonly excludedPrivateRoots?: readonly string[];
  readonly allowedReadPaths?: readonly string[];
  readonly scratchDir?: string;
  readonly platform?: NodeJS.Platform;
  readonly sandboxBinaryOverride?: string;
  readonly baseProcessEnv?: NodeJS.ProcessEnv;
}): SandboxCommandPlan {
  const validated = validateStdioConnectorSpec({
    executablePath: input.connector.executablePath,
    ...(input.connector.executableSha256 !== undefined ? { executableSha256: input.connector.executableSha256 } : {}),
    argv: input.connector.argv,
    cwd: input.connector.cwd,
    env: input.connector.env,
    allowedWorkspaceRoots: input.allowedWorkspaceRoots,
    ...(input.excludedPrivateRoots ? { excludedPrivateRoots: input.excludedPrivateRoots } : {}),
    ...(input.baseProcessEnv ? { baseProcessEnv: input.baseProcessEnv } : {}),
  });

  const platform = input.platform ?? process.platform;
  const maxLifetimeMs = Math.min(
    Math.max(1_000, input.connector.maxLifetimeMs || DEFAULT_STDIO_MAX_LIFETIME_MS),
    HARD_STDIO_MAX_LIFETIME_MS,
  );

  let scratchDir: string;
  let ownsScratchDir = false;
  if (input.scratchDir) {
    scratchDir = realpathSync(input.scratchDir);
  } else {
    const baseTmp = realpathSync(tmpdir());
    scratchDir = mkdtempSync(join(baseTmp, "cs-mcp-scratch-"));
    chmodSync(scratchDir, 0o700);
    ownsScratchDir = true;
  }

  const cleanupScratchOnError = () => {
    if (ownsScratchDir) {
      try {
        rmSync(scratchDir, { recursive: true, force: true });
      } catch {
        // Ignore cleanup errors.
      }
    }
  };

  if (input.connector.sandbox === "macos-seatbelt") {
    if (platform !== "darwin") {
      cleanupScratchOnError();
      throw new McpGatewayError(
        "sandbox_unavailable",
        `Declared sandbox "macos-seatbelt" cannot be enforced on platform "${platform}".`,
        403,
      );
    }
    const sandboxBin = input.sandboxBinaryOverride ?? "/usr/bin/sandbox-exec";
    try {
      accessSync(sandboxBin, constants.X_OK);
    } catch {
      cleanupScratchOnError();
      throw new McpGatewayError(
        "sandbox_unavailable",
        `Declared macOS Seatbelt binary "${sandboxBin}" is unavailable; refusing unsandboxed launch.`,
        403,
      );
    }
    const profile = renderMacosSeatbeltProfile({
      canonicalExecutable: validated.canonicalExecutable,
      canonicalCwd: validated.canonicalCwd,
      scratchDir,
      ...(input.allowedReadPaths ? { allowedReadPaths: input.allowedReadPaths } : {}),
    });
    const isolatedEnv: Record<string, string> = {
      ...validated.cleanEnv,
      TMPDIR: scratchDir,
      TEMP: scratchDir,
      TMP: scratchDir,
      HOME: scratchDir,
    };
    return {
      sandbox: "macos-seatbelt",
      command: sandboxBin,
      args: Object.freeze(["-p", profile, "--", validated.canonicalExecutable, ...validated.literalArgv]),
      cwd: validated.canonicalCwd,
      scratchDir,
      ownsScratchDir,
      env: Object.freeze(isolatedEnv),
      maxLifetimeMs,
    };
  }

  if (input.connector.sandbox === "linux-bwrap") {
    if (platform !== "linux") {
      cleanupScratchOnError();
      throw new McpGatewayError(
        "sandbox_unavailable",
        `Declared sandbox "linux-bwrap" cannot be enforced on platform "${platform}".`,
        403,
      );
    }
    const sandboxBin = input.sandboxBinaryOverride ?? "/usr/bin/bwrap";
    try {
      accessSync(sandboxBin, constants.X_OK);
    } catch {
      cleanupScratchOnError();
      throw new McpGatewayError(
        "sandbox_unavailable",
        `Declared Linux bubblewrap binary "${sandboxBin}" is unavailable; refusing unsandboxed launch.`,
        403,
      );
    }
    const bwrapArgs = renderLinuxBwrapArgs({
      canonicalExecutable: validated.canonicalExecutable,
      canonicalCwd: validated.canonicalCwd,
      scratchDir,
      literalArgv: validated.literalArgv,
      ...(input.allowedReadPaths ? { allowedReadPaths: input.allowedReadPaths } : {}),
    });
    const isolatedEnv: Record<string, string> = {
      ...validated.cleanEnv,
      TMPDIR: "/tmp",
      TEMP: "/tmp",
      TMP: "/tmp",
      HOME: "/tmp",
    };
    return {
      sandbox: "linux-bwrap",
      command: sandboxBin,
      args: bwrapArgs,
      cwd: validated.canonicalCwd,
      scratchDir,
      ownsScratchDir,
      env: Object.freeze(isolatedEnv),
      maxLifetimeMs,
    };
  }

  cleanupScratchOnError();
  throw new McpGatewayError("sandbox_unavailable", "Unknown or unsupported stdio OS sandbox profile.", 403);
}

export interface ManagedStdioChild {
  readonly child: ChildProcess;
  readonly plan: SandboxCommandPlan;
  readonly terminate: (reason?: string) => void;
}

/**
 * Spawn a sandboxed local stdio MCP child with `shell: false`, hard lifetime timeout,
 * isolated scratch cleanup, and automatic SIGTERM -> SIGKILL cleanup on abort or revocation (Gate 14).
 */
export function spawnSandboxedStdioConnector(
  plan: SandboxCommandPlan,
  signal?: AbortSignal,
): ManagedStdioChild {
  const cleanupScratch = () => {
    if (!plan.ownsScratchDir) return;
    try {
      rmSync(plan.scratchDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors.
    }
  };
  if (signal?.aborted) {
    cleanupScratch();
    throw new McpGatewayError("request_aborted", "Refusing to spawn stdio connector on already-aborted signal.", 499);
  }
  const child = spawn(plan.command, [...plan.args], {
    cwd: plan.cwd,
    env: { ...plan.env },
    shell: false,
    stdio: ["pipe", "pipe", "pipe"],
  });

  let terminated = false;
  let forceKillTimer: ReturnType<typeof setTimeout> | null = null;

  const terminate = () => {
    if (terminated) return;
    terminated = true;
    clearTimeout(lifetimeTimer);
    if (!child.killed && child.exitCode === null) {
      try {
        child.kill("SIGTERM");
      } catch {
        // Ignore ESRCH
      }
      forceKillTimer = setTimeout(() => {
        if (child.exitCode === null) {
          try {
            child.kill("SIGKILL");
          } catch {
            // Ignore ESRCH
          }
        }
      }, 2_000);
      forceKillTimer.unref?.();
    } else {
      cleanupScratch();
    }
  };

  const lifetimeTimer = setTimeout(() => {
    terminate();
  }, plan.maxLifetimeMs);
  lifetimeTimer.unref?.();

  const onAbort = () => terminate();
  signal?.addEventListener("abort", onAbort, { once: true });
  child.once("exit", () => {
    clearTimeout(lifetimeTimer);
    if (forceKillTimer) clearTimeout(forceKillTimer);
    signal?.removeEventListener("abort", onAbort);
    cleanupScratch();
  });

  return { child, plan, terminate };
}
