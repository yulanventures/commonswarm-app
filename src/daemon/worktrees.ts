/**
 * Confined Git worktree management for the local `cswarm` daemon (Phase B2, blueprint §5 & §7).
 *
 * Security boundaries:
 * - Every `repoRoot` and `worktreePath` MUST resolve strictly inside registered workspace roots.
 * - Uses `execFile("git", ...)` ONLY (never `shell: true`) with scrubbed environment
 *   (`GIT_TERMINAL_PROMPT=0`, stripped `NODE_OPTIONS` / `LD_PRELOAD` / `DYLD_*`).
 * - Strict branch/ref allowlist prevents git option injection (`-foo`, `..`, `@{`, etc.).
 * - Never removes the primary repository root; verifies target is a tracked worktree.
 */
import { execFile } from "node:child_process";
import { lstat, realpath } from "node:fs/promises";
import { basename, dirname, isAbsolute, join } from "node:path";
import { promisify } from "node:util";
import {
  DaemonSecurityError,
  confinePathInsideRoots,
  isPathConfinedInside,
  redactDaemonSecret,
} from "./auth.js";
import type { LocalWorktreeRecord } from "./types.js";

const execFileAsync = promisify(execFile);

export const DAEMON_GIT_TIMEOUT_MS = 15_000;
const MAX_GIT_OUTPUT_BYTES = 256 * 1024;
const SAFE_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/;
const SAFE_LEAF_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export function buildSanitizedGitEnv(baseEnv: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(baseEnv)) {
    if (v === undefined) continue;
    const upper = k.toUpperCase();
    if (
      upper === "NODE_OPTIONS" ||
      upper === "LD_PRELOAD" ||
      upper === "LD_LIBRARY_PATH" ||
      upper.startsWith("DYLD_") ||
      upper.startsWith("GIT_") ||
      upper.startsWith("CSWARM_") ||
      upper.startsWith("SUPABASE_") ||
      upper.endsWith("_TOKEN") ||
      upper.endsWith("_SECRET") ||
      upper.endsWith("_KEY")
    ) {
      continue;
    }
    out[k] = v;
  }
  out.GIT_TERMINAL_PROMPT = "0";
  out.LC_ALL = "C";
  return out;
}

export function validateSafeGitRef(rawRef: string, label: string): string {
  if (typeof rawRef !== "string" || !SAFE_BRANCH_RE.test(rawRef)) {
    throw new DaemonSecurityError("invalid_git_ref", `${label} is not a valid git ref.`, 400);
  }
  if (
    rawRef.startsWith("-") ||
    rawRef.includes("..") ||
    rawRef.includes("@{") ||
    rawRef.includes("//") ||
    rawRef.endsWith("/") ||
    rawRef.endsWith(".") ||
    rawRef.endsWith(".lock")
  ) {
    throw new DaemonSecurityError("invalid_git_ref", `${label} contains forbidden git ref syntax.`, 400);
  }
  return rawRef;
}

async function runGit(cwd: string, args: readonly string[], maxBuffer = MAX_GIT_OUTPUT_BYTES): Promise<string> {
  try {
    const { stdout } = await execFileAsync(
      "git",
      ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", ...args],
      {
        cwd,
        env: buildSanitizedGitEnv(),
        timeout: DAEMON_GIT_TIMEOUT_MS,
        maxBuffer,
        encoding: "utf8",
      },
    );
    return stdout;
  } catch (error) {
    const err = error as { stderr?: string; message?: string; code?: string };
    const detail = err.stderr?.trim() || err.message || "git command failed";
    throw new DaemonSecurityError("git_command_failed", redactDaemonSecret(detail), 400);
  }
}

export async function resolveConfinedGitRepo(
  repoRoot: string,
  canonicalWorkspaceRoots: readonly string[],
): Promise<string> {
  const confined = await confinePathInsideRoots(repoRoot, canonicalWorkspaceRoots);
  const topLevelRaw = (await runGit(confined, ["rev-parse", "--show-toplevel"])).trim();
  const canonicalTop = await realpath(topLevelRaw).catch(() => null);
  if (!canonicalTop) {
    throw new DaemonSecurityError("invalid_git_repo", "Resolved git top-level directory does not exist.", 400);
  }
  const inside = canonicalWorkspaceRoots.some((root) => isPathConfinedInside(canonicalTop, root));
  if (!inside) {
    throw new DaemonSecurityError("repo_outside_workspace_root", "Git repository root escapes registered workspace roots.", 403);
  }
  return canonicalTop;
}

export function parseWorktreePorcelain(raw: string, primaryRoot: string): LocalWorktreeRecord[] {
  const blocks = raw.trim().split(/\r?\n\r?\n+/).filter((b) => b.trim().length > 0);
  const out: LocalWorktreeRecord[] = [];
  for (const block of blocks) {
    let wtPath = "";
    let headSha = "";
    let branch: string | null = null;
    let isBare = false;
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith("worktree ")) wtPath = line.slice("worktree ".length).trim();
      else if (line.startsWith("HEAD ")) headSha = line.slice("HEAD ".length).trim();
      else if (line.startsWith("branch ")) {
        const ref = line.slice("branch ".length).trim();
        branch = ref.startsWith("refs/heads/") ? ref.slice("refs/heads/".length) : ref;
      } else if (line === "bare") {
        isBare = true;
      }
    }
    if (wtPath) {
      out.push(
        Object.freeze({
          path: wtPath,
          headSha,
          branch,
          isMain: wtPath === primaryRoot,
          isBare,
        }),
      );
    }
  }
  return out;
}

export async function listLocalWorktrees(
  repoRoot: string,
  canonicalWorkspaceRoots: readonly string[],
): Promise<readonly LocalWorktreeRecord[]> {
  const canonicalRepo = await resolveConfinedGitRepo(repoRoot, canonicalWorkspaceRoots);
  const raw = await runGit(canonicalRepo, ["worktree", "list", "--porcelain"]);
  const parsed = parseWorktreePorcelain(raw, canonicalRepo);
  const canonicalized: LocalWorktreeRecord[] = [];
  for (const wt of parsed) {
    const resolved = await realpath(wt.path).catch(() => null);
    if (!resolved) continue;
    if (!canonicalWorkspaceRoots.some((root) => isPathConfinedInside(resolved, root))) {
      continue;
    }
    canonicalized.push(
      Object.freeze({
        ...wt,
        path: resolved,
        isMain: resolved === canonicalRepo,
      }),
    );
  }
  return canonicalized;
}

async function confineNewWorktreePath(
  candidatePath: string,
  canonicalWorkspaceRoots: readonly string[],
): Promise<string> {
  if (!isAbsolute(candidatePath) || /[\x00-\x1f\x7f]/.test(candidatePath)) {
    throw new DaemonSecurityError("invalid_worktree_path", "worktreePath must be an absolute path.", 400);
  }
  const leaf = basename(candidatePath);
  if (!SAFE_LEAF_RE.test(leaf) || leaf === "." || leaf === "..") {
    throw new DaemonSecurityError("invalid_worktree_path", "worktreePath directory name is invalid.", 400);
  }
  const parentDir = dirname(candidatePath);
  const confinedParent = await confinePathInsideRoots(parentDir, canonicalWorkspaceRoots);
  const existingTarget = await lstat(join(confinedParent, leaf)).catch(() => null);
  if (existingTarget) {
    throw new DaemonSecurityError("worktree_path_exists", "Target worktree path already exists.", 409);
  }
  return join(confinedParent, leaf);
}

export async function createLocalWorktree(input: {
  readonly repoRoot: string;
  readonly worktreePath: string;
  readonly branch: string;
  readonly baseRef?: string;
  readonly canonicalWorkspaceRoots: readonly string[];
}): Promise<LocalWorktreeRecord> {
  const canonicalRepo = await resolveConfinedGitRepo(input.repoRoot, input.canonicalWorkspaceRoots);
  const branch = validateSafeGitRef(input.branch, "branch");
  const baseRef = input.baseRef ? validateSafeGitRef(input.baseRef, "baseRef") : "HEAD";
  const targetPath = await confineNewWorktreePath(input.worktreePath, input.canonicalWorkspaceRoots);

  await runGit(canonicalRepo, ["worktree", "add", "-b", branch, "--", targetPath, baseRef]);
  const all = await listLocalWorktrees(canonicalRepo, input.canonicalWorkspaceRoots);
  const resolvedTarget = await realpath(targetPath);
  const created = all.find((w) => w.path === resolvedTarget);
  if (!created) {
    throw new DaemonSecurityError("worktree_create_failed", "Worktree was not reported after creation.", 500);
  }
  return created;
}

export async function removeLocalWorktree(input: {
  readonly repoRoot: string;
  readonly worktreePath: string;
  readonly force?: boolean;
  readonly canonicalWorkspaceRoots: readonly string[];
}): Promise<{ readonly removed: true; readonly path: string }> {
  const canonicalRepo = await resolveConfinedGitRepo(input.repoRoot, input.canonicalWorkspaceRoots);
  const confinedTarget = await confinePathInsideRoots(input.worktreePath, input.canonicalWorkspaceRoots);
  if (confinedTarget === canonicalRepo) {
    throw new DaemonSecurityError("cannot_remove_main_worktree", "Refused to remove the primary repository worktree.", 403);
  }
  const existing = await listLocalWorktrees(canonicalRepo, input.canonicalWorkspaceRoots);
  const tracked = existing.find((w) => w.path === confinedTarget);
  if (!tracked || tracked.isMain) {
    throw new DaemonSecurityError("worktree_not_found", "Target path is not a removable worktree of this repository.", 404);
  }
  const args = input.force
    ? ["worktree", "remove", "--force", "--", confinedTarget]
    : ["worktree", "remove", "--", confinedTarget];
  await runGit(canonicalRepo, args);
  return Object.freeze({ removed: true, path: confinedTarget });
}
