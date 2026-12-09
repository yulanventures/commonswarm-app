#!/usr/bin/env node
/**
 * Repeatable upstream sync inspector driven by `shell/UPSTREAM_PIN.json`.
 *
 * Read-only: compares the pinned upstream commit against upstream `main`, classifies
 * upstream files against stripped surfaces (auth SaaS, cloud relay, upstream server,
 * trademarks/brand assets), and verifies `shell/` hygiene remains clean.
 */
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkShellTrademarkHygiene } from "./check-trademark-hygiene.mjs";
import { isDeniedMirrorPath } from "./upstream-mirror.mjs";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_SHELL_ROOT = resolve(SCRIPT_DIR, "..");

const STRIPPED_PATH_PATTERNS = [
  /(?:^|\/)apps\/server(?:\/|$)/i,
  /(?:^|\/)packages\/(?:auth|clerk|connect|relay)(?:\/|$)/i,
  /(?:clerk|relay|wordmark|favicon|icon|logo|brand)/i,
];

export function loadUpstreamPin(shellRoot = DEFAULT_SHELL_ROOT) {
  const raw = readFileSync(join(shellRoot, "UPSTREAM_PIN.json"), "utf8");
  const pin = JSON.parse(raw);
  if (
    typeof pin?.upstreamRepository !== "string" ||
    !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(pin.upstreamRepository) ||
    typeof pin?.pinnedCommit !== "string" ||
    !/^[0-9a-f]{40}$/i.test(pin.pinnedCommit)
  ) {
    throw new Error("Invalid UPSTREAM_PIN.json: requires upstreamRepository (owner/repo) and 40-hex pinnedCommit.");
  }
  return pin;
}

export function classifyUpstreamFiles(files = []) {
  const candidateFiles = [];
  const strippedFiles = [];
  for (const entry of files) {
    const filename = typeof entry === "string" ? entry : String(entry?.filename ?? "");
    if (!filename) continue;
    if (STRIPPED_PATH_PATTERNS.some((re) => re.test(filename))) {
      strippedFiles.push(filename);
    } else {
      candidateFiles.push(filename);
    }
  }
  return {
    candidateFiles: candidateFiles.sort(),
    strippedFiles: strippedFiles.sort(),
  };
}

export function summarizeUpstreamComparison(pin, comparison, mirror = null) {
  const commits = Array.isArray(comparison?.commits)
    ? comparison.commits.map((c) => ({
        sha: String(c?.sha ?? "").slice(0, 12),
        subject: String(c?.commit?.message ?? "").split("\n")[0] ?? "",
        date: String(c?.commit?.committer?.date ?? ""),
      }))
    : [];
  const { candidateFiles, strippedFiles } = classifyUpstreamFiles(comparison?.files ?? []);
  const changed = new Set((comparison?.files ?? []).map((f) => (typeof f === "string" ? f : String(f?.filename ?? ""))));
  const mirroredChanged = [...changed].filter((path) =>
    Object.hasOwn(mirror?.mirrored ?? {}, path) ||
    (!Object.hasOwn(mirror?.wrapped ?? {}, path) && mirror?.roots?.some((root) =>
      root.mode === "denylist" && path.startsWith(root.upstream) && !isDeniedMirrorPath(mirror, path))),
  ).sort();
  const wrappedChanged = Object.keys(mirror?.wrapped ?? {}).filter((path) => changed.has(path)).sort();
  const shimmedChanged = Object.keys(mirror?.shimmed ?? {}).filter((path) => changed.has(path)).sort();
  return {
    mirroredChanged,
    wrappedChanged,
    shimmedChanged,
    upstreamRepository: pin.upstreamRepository,
    pinnedCommit: pin.pinnedCommit,
    aheadBy: Number(comparison?.ahead_by ?? commits.length),
    behindBy: Number(comparison?.behind_by ?? 0),
    status: String(comparison?.status ?? "unknown"),
    commits,
    candidateFiles,
    strippedFiles,
  };
}

function loadMirrorManifestIfPresent(shellRoot) {
  try {
    return JSON.parse(readFileSync(join(shellRoot, "UPSTREAM_MIRROR.json"), "utf8"));
  } catch {
    return null;
  }
}

export async function runUpstreamSyncCheck(options = {}) {
  const shellRoot = options.shellRoot ?? DEFAULT_SHELL_ROOT;
  const branch = options.branch ?? "main";
  const fetchFn = options.fetchFn ?? globalThis.fetch;
  const pin = loadUpstreamPin(shellRoot);

  const hygiene = checkShellTrademarkHygiene(shellRoot);
  if (!hygiene.ok) {
    throw new Error(`Refusing upstream check: shell hygiene failed (${hygiene.violations.length} violation(s)).`);
  }

  const url = `https://api.github.com/repos/${pin.upstreamRepository}/compare/${pin.pinnedCommit}...${encodeURIComponent(branch)}`;
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "commonswarm-upstream-sync-check/1.0",
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }
  const res = await fetchFn(url, { headers });
  if (!res.ok) {
    throw new Error(`Upstream compare request failed with HTTP ${res.status} (${url}).`);
  }
  const body = await res.json();
  return {
    hygiene: { ok: true, scannedFiles: hygiene.scannedFiles },
    report: summarizeUpstreamComparison(pin, body, loadMirrorManifestIfPresent(shellRoot)),
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const jsonMode = process.argv.includes("--json");
  const result = await runUpstreamSyncCheck();
  if (jsonMode) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    const { report, hygiene } = result;
    console.log(
      `Upstream ${report.upstreamRepository}: ${report.aheadBy} commit(s) ahead of ${report.pinnedCommit.slice(0, 12)} (status=${report.status}; shell hygiene PASS across ${hygiene.scannedFiles} files).`,
    );
    console.log(
      `Files: ${report.candidateFiles.length} safe candidate(s), ${report.strippedFiles.length} touching stripped surfaces (must NOT import).`,
    );
    console.log(
      `Mirror: ${report.mirroredChanged.length} mirrored file(s) changed upstream (re-sync), ${report.wrappedChanged.length} wrapped file(s) changed (review the wrapper), ${report.shimmedChanged.length} shimmed file(s) changed (review the shim).`,
    );
    for (const p of report.mirroredChanged) console.log(`  ~ ${p}`);
    for (const p of report.wrappedChanged) console.log(`  ^ ${p}`);
    for (const p of report.shimmedChanged) console.log(`  ! ${p}`);
    for (const c of report.commits.slice(0, 20)) {
      console.log(`  - ${c.sha} ${c.subject}`);
    }
  }
}
