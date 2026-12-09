import type {
  OrchestrationV2AppThread,
  ThreadLinkedPullRequest,
  ThreadPullRequestKey,
  ThreadPullRequestLink,
} from "../../generated/contracts/index.ts";

function normalizeHost(host: string): string {
  return host.trim().toLowerCase() || "unknown";
}

function normalizeRepository(repository: string): string {
  return repository
    .trim()
    .replace(/^\/+|\/+$/g, "")
    .replace(/\.git$/i, "")
    .toLowerCase();
}

function normalizePullRequestKey(key: ThreadPullRequestKey): string {
  return `${normalizeHost(key.host)}/${normalizeRepository(key.repository)}#${key.number}`;
}

function legacyPullRequestKey(linked: ThreadLinkedPullRequest): ThreadPullRequestKey {
  let host = "unknown";
  try {
    host = new URL(linked.url).hostname || "unknown";
  } catch {
    host = "unknown";
  }
  return {
    host: normalizeHost(host),
    repository: normalizeRepository(linked.repository),
    number: linked.number,
  };
}

function threadPullRequestsOf(thread: OrchestrationV2AppThread): ReadonlyArray<ThreadPullRequestLink> {
  if (thread.pullRequests !== undefined) {
    return thread.pullRequests;
  }
  const linked = thread.linkedPullRequest ?? null;
  if (linked === null) {
    return [];
  }
  return [
    {
      ...legacyPullRequestKey(linked),
      url: linked.url,
      source: "manual",
      linkedAt: "1970-01-01T00:00:00.000Z",
      snapshot: null,
      stack: null,
    },
  ];
}

/**
 * Pure CommonSwarm shim for upstream `client-runtime/src/threadPullRequests.ts`.
 * Replaces the matching pull request link on a thread without dragging in upstream source-control registries.
 */
export function applyThreadPullRequestLinkUpdate(
  thread: OrchestrationV2AppThread,
  updated: ThreadPullRequestLink,
): OrchestrationV2AppThread {
  const updatedKey = normalizePullRequestKey(updated);
  return {
    ...thread,
    pullRequests: threadPullRequestsOf(thread).map((link) =>
      normalizePullRequestKey(link) === updatedKey ? updated : link,
    ),
  };
}
