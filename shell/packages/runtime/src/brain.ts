/**
 * Pure Brain Wiki (`brain--<topic>.md`) and structured Brain memory helpers with
 * two-tier scope provenance (`workspace` base vs supplemental `channel` scope).
 *
 * Reuses canonical `BRAIN_SLUG_SEPARATORS` and `brainLinkSegments` directly from
 * `@commonswarm/shell-contracts` (backed by `site/src/lib/brain-links.ts`) and
 * `BRAIN_FILE_PREFIX`/`BRAIN_FILE_SUFFIX`/`BRAIN_TOPIC_MAX_LENGTH` from
 * `src/protocol/brain-version-window.ts`.
 */
import {
  BRAIN_SLUG_SEPARATORS,
  brainLinkSegments,
  isSlugShapedTopic,
  type BrainMemoryRecord,
  type BrainTopicSummary,
  type WorkspaceFileRecord,
} from "../../contracts/src/index.ts";
import {
  BRAIN_FILE_PREFIX,
  BRAIN_FILE_SUFFIX,
  BRAIN_TOPIC_MAX_LENGTH,
} from "../../../../src/protocol/brain-version-window.ts";
import {
  isChannelScopedArtifact,
  isValidArtifactChannelUuid,
  isWorkspaceScopedArtifact,
  parseArtifactScopeProvenance,
  type WorkspaceFileScopeFilter,
} from "./workspace-files.ts";

export {
  BRAIN_FILE_PREFIX,
  BRAIN_FILE_SUFFIX,
  BRAIN_SLUG_SEPARATORS,
  BRAIN_TOPIC_MAX_LENGTH,
  brainLinkSegments,
  isSlugShapedTopic,
};

const BRAIN_TOPIC_RE = /^[a-z0-9][a-z0-9._-]*$/;

export class BrainTopicValidationError extends Error {
  override readonly name = "BrainTopicValidationError";
}

export function canonicalBrainTopic(value: string): string {
  const topic = value.trim().toLowerCase();
  if (
    topic.length < 1 ||
    topic.length > BRAIN_TOPIC_MAX_LENGTH ||
    !BRAIN_TOPIC_RE.test(topic)
  ) {
    throw new BrainTopicValidationError(
      `Topic names use 1 to ${BRAIN_TOPIC_MAX_LENGTH} lowercase letters, numbers, dots, dashes, or underscores and start with a letter or number.`,
    );
  }
  return topic;
}

export function brainFileName(topic: string): string {
  return `${BRAIN_FILE_PREFIX}${canonicalBrainTopic(topic)}${BRAIN_FILE_SUFFIX}`;
}

export function brainTopicFromFileName(name: string): string | null {
  const lower = name.toLowerCase();
  if (!lower.startsWith(BRAIN_FILE_PREFIX) || !lower.endsWith(BRAIN_FILE_SUFFIX)) {
    return null;
  }
  const raw = lower.slice(BRAIN_FILE_PREFIX.length, -BRAIN_FILE_SUFFIX.length);
  if (raw.length < 1 || raw.length > BRAIN_TOPIC_MAX_LENGTH || !BRAIN_TOPIC_RE.test(raw)) {
    return null;
  }
  return raw;
}

/** Extracts a leading Markdown H1 title when present; falls back to the topic slug. */
export function brainPageTitleFromMarkdown(topic: string, markdown: string): string {
  for (const line of markdown.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const match = /^#\s+(.+?)\s*#*$/.exec(trimmed);
    if (match?.[1]) return match[1].trim();
    break;
  }
  return topic;
}

/**
 * Selects live `brain--<topic>.md` Wiki files from `WorkspaceFileRecord[]`, carrying exact
 * `fileId` and `{ scope, channelId, channelSlug }` provenance.
 * Deterministic sort: topic A-Z, Workspace base before channel, channel slug, then fileId.
 */
export function brainTopicsFromFiles(files: readonly WorkspaceFileRecord[]): BrainTopicSummary[] {
  const topics: BrainTopicSummary[] = [];
  for (const file of files) {
    if (!isWorkspaceScopedArtifact(file) && !isChannelScopedArtifact(file)) continue;
    const topic = brainTopicFromFileName(file.name);
    if (topic === null) continue;
    topics.push({
      fileId: file.fileId,
      topic,
      title: topic,
      ...(file.currentVersion !== undefined ? { currentVersion: file.currentVersion } : {}),
      updatedAt: file.uploadedAt,
      ...(file.uploadedByKind !== undefined ? { updatedByKind: file.uploadedByKind } : {}),
      updatedBy: file.uploadedBy,
      excerpt: "",
      scope: file.scope,
      channelId: file.channelId,
      channelSlug: file.channelSlug,
    });
  }
  topics.sort((left, right) => {
    const byTopic = left.topic.localeCompare(right.topic, undefined, { sensitivity: "base" });
    if (byTopic !== 0) return byTopic;
    if (left.scope !== right.scope) return left.scope === "workspace" ? -1 : 1;
    const bySlug = (left.channelSlug ?? "").localeCompare(right.channelSlug ?? "", undefined, {
      sensitivity: "base",
    });
    if (bySlug !== 0) return bySlug;
    return (left.fileId ?? "").localeCompare(right.fileId ?? "");
  });
  return topics;
}

/**
 * Context-scoped Brain-link topic lookup preserving strict channel isolation:
 * - Inside a non-general channel `C` (`activeChannelId = C`): resolves `[channel C topics first,
 *   then workspace base topics]`, disambiguating duplicate slugs by `fileId` so channel `C`
 *   takes precedence over Workspace base. Topics from any other channel (open or private) are
 *   strictly excluded.
 * - Outside a channel (`activeChannelId = null`, including `#general`, DMs, group DMs, and
 *   Waiting): resolves Workspace base topics ONLY — never linking channel-scoped topics.
 */
export function resolveBrainTopicsForContext(
  topics: readonly BrainTopicSummary[],
  activeChannelId: string | null,
): ReadonlyMap<string, BrainTopicSummary> {
  const resolved = new Map<string, BrainTopicSummary>();
  // 1. Workspace base topics are always eligible as the base tier (strictly validated provenance).
  for (const item of topics) {
    if (!isWorkspaceScopedArtifact(item)) continue;
    const key = item.topic.toLowerCase();
    if (!resolved.has(key)) {
      resolved.set(key, item);
    }
  }
  // 2. Inside channel C, channel C's supplemental topics override matching Workspace base slugs.
  if (activeChannelId !== null && isValidArtifactChannelUuid(activeChannelId)) {
    for (const item of topics) {
      if (!isChannelScopedArtifact(item, activeChannelId)) continue;
      resolved.set(item.topic.toLowerCase(), item);
    }
  }
  return resolved;
}

/** Resolves one Brain link slug inside `activeChannelId` (`null` outside channels / in `#general`). */
export function resolveBrainLinkTarget(
  topic: string,
  topics: readonly BrainTopicSummary[],
  activeChannelId: string | null,
): BrainTopicSummary | null {
  const normalized = topic.trim().toLowerCase();
  if (!normalized) return null;
  return resolveBrainTopicsForContext(topics, activeChannelId).get(normalized) ?? null;
}

/** Linkable topic names eligible for `brainLinkSegments` in `activeChannelId`. */
export function brainLinkTopicNamesForContext(
  topics: readonly BrainTopicSummary[],
  activeChannelId: string | null,
): string[] {
  return [...resolveBrainTopicsForContext(topics, activeChannelId).values()].map((item) => item.topic);
}

/** Selects Brain topics visible inside one channel drawer (`channelId` null for `#general`). */
export function brainTopicsForChannelView(
  topics: readonly BrainTopicSummary[],
  channelId: string | null,
  mode: "all" | "channel" | "workspace" = "all",
): BrainTopicSummary[] {
  if (channelId === null || !isValidArtifactChannelUuid(channelId)) {
    return mode === "channel" ? [] : topics.filter(isWorkspaceScopedArtifact);
  }
  const inChannel = topics.filter((item) => isChannelScopedArtifact(item, channelId));
  const inBase = topics.filter(isWorkspaceScopedArtifact);
  if (mode === "channel") return inChannel;
  if (mode === "workspace") return inBase;
  return [...inChannel, ...inBase];
}

export function filterBrainTopics(
  topics: readonly BrainTopicSummary[],
  query: string,
  scopeFilter: WorkspaceFileScopeFilter = { kind: "all" },
): BrainTopicSummary[] {
  const scoped = topics.filter((item) => {
    if (scopeFilter.kind === "all") {
      return isWorkspaceScopedArtifact(item) || isChannelScopedArtifact(item);
    }
    if (scopeFilter.kind === "workspace") return isWorkspaceScopedArtifact(item);
    return isValidArtifactChannelUuid(scopeFilter.channelId) && isChannelScopedArtifact(item, scopeFilter.channelId);
  });
  const needle = query.trim().toLowerCase();
  if (!needle) return scoped;
  return scoped.filter(
    (item) =>
      item.topic.toLowerCase().includes(needle) ||
      item.title.toLowerCase().includes(needle) ||
      (item.channelSlug !== null && `#${item.channelSlug}`.toLowerCase().includes(needle)),
  );
}

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function asNullableString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

/** Normalizes one structured memory returned by `swarm_read.memory_search` / `memory_get`. */
export function normalizeBrainMemory(raw: unknown): BrainMemoryRecord | null {
  const r = asRecord(raw);
  const memoryId = asNullableString(r.memory_id ?? r.memoryId);
  const subject = asNullableString(r.subject ?? r.subject_key);
  const statement = asNullableString(r.statement);
  if (!memoryId || !subject || !statement) return null;
  const provenance = parseArtifactScopeProvenance(r);
  if (provenance === null) return null;
  const author = asRecord(r.author);
  const authorKind =
    author.kind === "agent" ? "agent" : author.kind === "user" ? "user" : null;
  const authorId = asNullableString(author.id);
  const revision =
    typeof r.revision === "number" && Number.isSafeInteger(r.revision) && r.revision >= 1
      ? r.revision
      : 1;
  const evidence = Array.isArray(r.evidence)
    ? r.evidence.filter((item): item is string => typeof item === "string" && item.trim().length > 0)
    : [];
  return {
    memoryId: memoryId.toLowerCase(),
    subject,
    kind: asNullableString(r.kind) ?? "fact",
    statement,
    evidence,
    revision,
    ...provenance,
    authorKind,
    authorId,
    createdAt: asNullableString(r.created_at ?? r.createdAt),
    updatedAt: asNullableString(r.updated_at ?? r.updatedAt),
  };
}

export function filterBrainMemories(
  memories: readonly BrainMemoryRecord[],
  query: string,
  scopeFilter: WorkspaceFileScopeFilter = { kind: "all" },
): BrainMemoryRecord[] {
  const scoped = memories.filter((item) => {
    if (scopeFilter.kind === "all") {
      return isWorkspaceScopedArtifact(item) || isChannelScopedArtifact(item);
    }
    if (scopeFilter.kind === "workspace") return isWorkspaceScopedArtifact(item);
    return isValidArtifactChannelUuid(scopeFilter.channelId) && isChannelScopedArtifact(item, scopeFilter.channelId);
  });
  const needle = query.trim().toLowerCase();
  if (!needle) return scoped;
  return scoped.filter(
    (item) =>
      item.subject.toLowerCase().includes(needle) ||
      item.statement.toLowerCase().includes(needle) ||
      item.kind.toLowerCase().includes(needle) ||
      (item.channelSlug !== null && `#${item.channelSlug}`.toLowerCase().includes(needle)),
  );
}

export function brainMemoriesForChannelView(
  memories: readonly BrainMemoryRecord[],
  channelId: string | null,
  mode: "all" | "channel" | "workspace" = "all",
): BrainMemoryRecord[] {
  if (channelId === null || !isValidArtifactChannelUuid(channelId)) {
    return mode === "channel" ? [] : memories.filter(isWorkspaceScopedArtifact);
  }
  const inChannel = memories.filter((item) => isChannelScopedArtifact(item, channelId));
  const inBase = memories.filter(isWorkspaceScopedArtifact);
  if (mode === "channel") return inChannel;
  if (mode === "workspace") return inBase;
  return [...inChannel, ...inBase];
}
