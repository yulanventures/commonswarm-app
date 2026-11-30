/**
 * Bounded structured Git diff reader for the local `cswarm` daemon (Phase B2, blueprint §5 & §7).
 *
 * Security boundaries:
 * - `cwd` strictly confined inside registered workspace roots and verified as a Git repo.
 * - Optional `baseRef` strictly validated (`validateSafeGitRef`) — zero flag injection.
 * - Optional `paths` strictly validated as relative paths with zero traversal or leading `-`,
 *   always separated with `--`.
 * - Output capped at 512 KiB (`truncated: true`) so huge diffs cannot OOM daemon or UI.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { DaemonSecurityError, redactDaemonSecret } from "./auth.js";
import type {
  LocalDiffFile,
  LocalDiffHunk,
  LocalDiffLine,
  LocalDiffSnapshot,
} from "./types.js";
import {
  DAEMON_GIT_TIMEOUT_MS,
  buildSanitizedGitEnv,
  resolveConfinedGitRepo,
  validateSafeGitRef,
} from "./worktrees.js";

const execFileAsync = promisify(execFile);

export const MAX_DAEMON_DIFF_BYTES = 512 * 1024;
const MAX_DIFF_PATHS = 50;

function validateRelativeDiffPath(rawPath: string): string {
  if (
    typeof rawPath !== "string" ||
    rawPath.length === 0 ||
    rawPath.length > 512 ||
    rawPath.startsWith("/") ||
    rawPath.startsWith("-") ||
    rawPath.includes("\\") ||
    /[\x00-\x1f\x7f]/.test(rawPath)
  ) {
    throw new DaemonSecurityError("invalid_diff_path", `Invalid relative diff path: ${String(rawPath)}.`, 400);
  }
  const parts = rawPath.split("/");
  if (parts.some((p) => p === ".." || p === ".")) {
    throw new DaemonSecurityError("invalid_diff_path", `Path traversal is forbidden in diff paths: ${rawPath}.`, 400);
  }
  return rawPath;
}

export function parseUnifiedDiff(rawDiff: string): {
  readonly files: readonly LocalDiffFile[];
  readonly totalAdditions: number;
  readonly totalDeletions: number;
} {
  const lines = rawDiff.split(/\r?\n/);
  const files: LocalDiffFile[] = [];
  let totalAdditions = 0;
  let totalDeletions = 0;

  let currentPath: string | null = null;
  let currentStatus: LocalDiffFile["status"] = "modified";
  let currentAdditions = 0;
  let currentDeletions = 0;
  let currentHunks: LocalDiffHunk[] = [];
  let activeHunkHeader: string | null = null;
  let activeHunkLines: LocalDiffLine[] = [];

  const flushHunk = () => {
    if (activeHunkHeader !== null) {
      currentHunks.push(
        Object.freeze({
          header: activeHunkHeader,
          lines: Object.freeze([...activeHunkLines]),
        }),
      );
      activeHunkHeader = null;
      activeHunkLines = [];
    }
  };

  const flushFile = () => {
    flushHunk();
    if (currentPath !== null) {
      files.push(
        Object.freeze({
          path: currentPath,
          status: currentStatus,
          additions: currentAdditions,
          deletions: currentDeletions,
          hunks: Object.freeze([...currentHunks]),
        }),
      );
      currentPath = null;
      currentStatus = "modified";
      currentAdditions = 0;
      currentDeletions = 0;
      currentHunks = [];
    }
  };

  for (const line of lines) {
    if (line.startsWith("diff --git ")) {
      flushFile();
      const match = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
      currentPath = match ? match[2]! : line.slice("diff --git ".length);
      currentStatus = "modified";
      continue;
    }
    if (currentPath === null) continue;

    if (line.startsWith("new file mode ")) {
      currentStatus = "added";
      continue;
    }
    if (line.startsWith("deleted file mode ")) {
      currentStatus = "deleted";
      continue;
    }
    if (line.startsWith("rename to ")) {
      currentStatus = "renamed";
      currentPath = line.slice("rename to ".length);
      continue;
    }
    if (line.startsWith("@@ ")) {
      flushHunk();
      activeHunkHeader = line;
      continue;
    }
    if (activeHunkHeader === null) continue;

    if (line.startsWith("+") && !line.startsWith("+++ ")) {
      currentAdditions += 1;
      totalAdditions += 1;
      activeHunkLines.push(Object.freeze({ kind: "add", content: line.slice(1) }));
    } else if (line.startsWith("-") && !line.startsWith("--- ")) {
      currentDeletions += 1;
      totalDeletions += 1;
      activeHunkLines.push(Object.freeze({ kind: "remove", content: line.slice(1) }));
    } else if (line.startsWith(" ")) {
      activeHunkLines.push(Object.freeze({ kind: "context", content: line.slice(1) }));
    }
  }
  flushFile();

  return {
    files: Object.freeze(files),
    totalAdditions,
    totalDeletions,
  };
}

export async function readLocalDiff(input: {
  readonly cwd: string;
  readonly baseRef?: string;
  readonly paths?: readonly string[];
  readonly maxBytes?: number;
  readonly canonicalWorkspaceRoots: readonly string[];
}): Promise<LocalDiffSnapshot> {
  const confinedCwd = await resolveConfinedGitRepo(input.cwd, input.canonicalWorkspaceRoots);
  const baseRef = input.baseRef ? validateSafeGitRef(input.baseRef, "baseRef") : "HEAD";
  const safePaths: string[] = [];
  if (input.paths !== undefined) {
    if (!Array.isArray(input.paths) || input.paths.length > MAX_DIFF_PATHS) {
      throw new DaemonSecurityError("invalid_diff_path", `paths must be an array of at most ${MAX_DIFF_PATHS} entries.`, 400);
    }
    for (const p of input.paths) {
      safePaths.push(validateRelativeDiffPath(p));
    }
  }

  const byteCap = Math.min(Math.max(input.maxBytes ?? MAX_DAEMON_DIFF_BYTES, 1024), MAX_DAEMON_DIFF_BYTES);
  const args = [
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "diff.external=false",
    "diff",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--unified=3",
    baseRef,
    "--",
    ...safePaths,
  ];

  let rawStdout = "";
  let truncated = false;
  try {
    const res = await execFileAsync("git", args, {
      cwd: confinedCwd,
      env: buildSanitizedGitEnv(),
      timeout: DAEMON_GIT_TIMEOUT_MS,
      maxBuffer: byteCap + 64 * 1024,
      encoding: "utf8",
    });
    rawStdout = res.stdout;
  } catch (error) {
    const err = error as { code?: string; stdout?: string; stderr?: string; message?: string };
    if (err.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER") {
      rawStdout = typeof err.stdout === "string" ? err.stdout : "";
      truncated = true;
    } else {
      throw new DaemonSecurityError(
        "git_diff_failed",
        redactDaemonSecret(err.stderr?.trim() || err.message || "git diff failed"),
        400,
      );
    }
  }

  if (Buffer.byteLength(rawStdout, "utf8") > byteCap) {
    rawStdout = Buffer.from(rawStdout, "utf8").subarray(0, byteCap).toString("utf8");
    truncated = true;
  }

  const parsed = parseUnifiedDiff(rawStdout);
  return Object.freeze({
    cwd: confinedCwd,
    baseRef,
    files: parsed.files,
    totalAdditions: parsed.totalAdditions,
    totalDeletions: parsed.totalDeletions,
    truncated,
  });
}
