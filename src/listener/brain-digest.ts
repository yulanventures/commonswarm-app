import { isAbsolute, join } from "node:path";
import type { BrainTopicSnapshot } from "../cloud/brain.js";
import { BRAIN_TOPIC_MAX_LENGTH } from "../protocol/brain-version-window.js";
import {
  readSecureJsonFile,
  readSecureJsonFileIfPresent,
  withFileLock,
  writeSecureJsonFile,
} from "../cloud/storage.js";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const TOPIC_RE = /^[a-z0-9][a-z0-9._-]*$/;
const BRAIN_DIGEST_FILE = "brain-digest.json";
const BRAIN_DIGEST_LOCK = "brain-digest";
const MAX_BRAIN_DIGEST_STATE_BYTES = 128 * 1024;
const MAX_BRAIN_DIGEST_TOPICS = 2_048;
const BRAIN_DIGEST_LOCK_TIMEOUT_MS = 250;
const BRAIN_DIGEST_TOPIC_LIMIT = 2;
export const BRAIN_DIGEST_RENDER_LIMIT = 5;

export function isValidBrainTopicSlug(value: unknown): value is string {
  return typeof value === "string" &&
    value.length >= 1 &&
    value.length <= BRAIN_TOPIC_MAX_LENGTH &&
    TOPIC_RE.test(value);
}

export interface BrainDigestChangedTopic {
  topic: string;
  version: number;
  updated_at: string;
}

export interface BrainDigestMemoryCounts {
  memoryCount: number;
  staleMemoryCount: number;
}

export interface BrainDigestPreview {
  topic_count: number;
  changed_topics: BrainDigestChangedTopic[];
  truncated_count: number;
}

export interface StoredBrainDigestTopics {
  topicCount: number;
  topics: Array<{ topic: string; version: number }>;
  truncatedCount: number;
}

interface BrainDigestState {
  version: 1;
  principalId: string;
  topicVersions: Record<string, number>;
}

function normalizeTopicSnapshot(
  topic: BrainTopicSnapshot,
): BrainDigestChangedTopic | null {
  if (
    !isValidBrainTopicSlug(topic.topic) ||
    typeof topic.version !== "number" ||
    !Number.isSafeInteger(topic.version) ||
    topic.version < 1 ||
    typeof topic.updatedAt !== "string"
  ) {
    return null;
  }
  const timestampMs = Date.parse(topic.updatedAt);
  if (!Number.isFinite(timestampMs)) return null;
  return {
    topic: topic.topic,
    version: topic.version,
    updated_at: new Date(timestampMs).toISOString(),
  };
}

function boundedDisplayLimit(limit: number): number {
  if (!Number.isSafeInteger(limit) || limit < 1) {
    return BRAIN_DIGEST_RENDER_LIMIT;
  }
  return Math.min(limit, BRAIN_DIGEST_RENDER_LIMIT);
}

function nonNegativeSafeInt(value: number): number {
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function parseState(raw: string): BrainDigestState {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new Error("stored brain digest state is malformed");
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("stored brain digest state is malformed");
  }
  const row = value as Record<string, unknown>;
  const topicVersions = row.topicVersions;
  if (
    row.version !== 1 ||
    typeof row.principalId !== "string" || !UUID_RE.test(row.principalId) ||
    !topicVersions || typeof topicVersions !== "object" ||
    Array.isArray(topicVersions) ||
    Object.keys(topicVersions).length > MAX_BRAIN_DIGEST_TOPICS
  ) {
    throw new Error("stored brain digest state is malformed");
  }
  for (const [topic, version] of Object.entries(topicVersions)) {
    if (
      !isValidBrainTopicSlug(topic) ||
      typeof version !== "number" ||
      !Number.isSafeInteger(version) || version < 1
    ) {
      throw new Error("stored brain digest state is malformed");
    }
  }
  return {
    version: 1,
    principalId: row.principalId.toLowerCase(),
    topicVersions: topicVersions as Record<string, number>,
  };
}

function currentState(
  principalId: string,
  topics: readonly BrainTopicSnapshot[],
): BrainDigestState {
  if (topics.length > MAX_BRAIN_DIGEST_TOPICS) {
    throw new Error("brain digest has too many topics");
  }
  const topicVersions: Record<string, number> = {};
  for (const topic of topics) {
    if (
      !isValidBrainTopicSlug(topic.topic) ||
      !Number.isSafeInteger(topic.version) || topic.version < 1 ||
      !Number.isFinite(Date.parse(topic.updatedAt)) ||
      topicVersions[topic.topic] !== undefined
    ) {
      throw new Error("brain digest topic list is malformed");
    }
    topicVersions[topic.topic] = topic.version;
  }
  return { version: 1, principalId, topicVersions };
}

function newestFirst(
  topics: readonly BrainTopicSnapshot[],
): BrainTopicSnapshot[] {
  return [...topics].sort((left, right) =>
    Date.parse(right.updatedAt) - Date.parse(left.updatedAt) ||
    left.topic.localeCompare(right.topic)
  );
}

function changedTopics(
  previous: BrainDigestState | null,
  topics: readonly BrainTopicSnapshot[],
): BrainTopicSnapshot[] {
  return previous === null
    ? newestFirst(topics).slice(0, BRAIN_DIGEST_TOPIC_LIMIT)
    : topics.filter((topic) => previous.topicVersions[topic.topic] !== topic.version);
}

export function renderBrainDigest(
  topicCount: number,
  topics: readonly BrainTopicSnapshot[],
  limit = BRAIN_DIGEST_RENDER_LIMIT,
): string | null {
  if (topics.length === 0) return null;
  const validated = topics
    .map(normalizeTopicSnapshot)
    .filter((topic): topic is BrainDigestChangedTopic => topic !== null);
  if (validated.length === 0) return null;
  const ordered = [...validated].sort((left, right) =>
    Date.parse(right.updated_at) - Date.parse(left.updated_at) ||
    left.topic.localeCompare(right.topic)
  );
  const maxTopics = boundedDisplayLimit(limit);
  const shown = ordered.slice(0, maxTopics);
  const truncatedCount = ordered.length - shown.length;
  const safeCount = nonNegativeSafeInt(topicCount);
  const names = shown
    .map((topic) => `${topic.topic} v${topic.version}`)
    .join(", ");
  const more = truncatedCount > 0 ? `, +${truncatedCount} more` : "";
  return `[CommonSwarm brain] ${safeCount} ${safeCount === 1 ? "topic" : "topics"}; ` +
    `NEW/UPDATED since your last check: ${names}${more}. Read: cswarm brain get <topic>`;
}

function buildBrainDigestPreview(
  previous: BrainDigestState | null,
  topics: readonly BrainTopicSnapshot[],
  limit = BRAIN_DIGEST_RENDER_LIMIT,
): BrainDigestPreview {
  if (topics.length > MAX_BRAIN_DIGEST_TOPICS) {
    throw new Error("brain digest has too many topics");
  }
  const seen = new Set<string>();
  const validated: BrainDigestChangedTopic[] = [];
  for (const snapshot of topics) {
    const normalized = normalizeTopicSnapshot(snapshot);
    if (normalized === null || seen.has(normalized.topic)) {
      throw new Error("brain digest topic list is malformed");
    }
    seen.add(normalized.topic);
    validated.push(normalized);
  }
  const changed = previous === null
    ? validated
    : validated.filter((topic) => previous.topicVersions[topic.topic] !== topic.version);
  const ordered = [...changed].sort((left, right) =>
    Date.parse(right.updated_at) - Date.parse(left.updated_at) ||
    left.topic.localeCompare(right.topic)
  );
  const maxTopics = boundedDisplayLimit(limit);
  const shown = ordered.slice(0, maxTopics);
  return {
    topic_count: validated.length,
    changed_topics: shown,
    truncated_count: ordered.length - shown.length,
  };
}

export function previewBrainDigestSnapshots(
  topics: readonly BrainTopicSnapshot[],
  limit = BRAIN_DIGEST_RENDER_LIMIT,
): BrainDigestPreview {
  return buildBrainDigestPreview(null, topics, limit);
}

export function renderBrainDigestSummary(
  preview: BrainDigestPreview,
  memoryCounts?: BrainDigestMemoryCounts,
): string {
  const topicCount = nonNegativeSafeInt(preview.topic_count);
  const topicNoun = topicCount === 1 ? "topic" : "topics";
  let memorySegment = "";
  let memoryCount = 0;
  if (memoryCounts !== undefined) {
    memoryCount = nonNegativeSafeInt(memoryCounts.memoryCount);
    const staleCount = nonNegativeSafeInt(memoryCounts.staleMemoryCount);
    const memNoun = memoryCount === 1 ? "memory" : "memories";
    const stalePart = staleCount > 0 ? `, ${staleCount} stale` : "";
    memorySegment = ` (${memoryCount} ${memNoun}${stalePart})`;
  }
  if (topicCount === 0 && (memoryCounts === undefined || memoryCount === 0)) {
    return `[CommonSwarm brain] 0 topics${memorySegment}. ` +
      "Save durable findings with cswarm memory save or cswarm brain put <topic>.";
  }
  const changed = preview.changed_topics
    .filter((topic) =>
      isValidBrainTopicSlug(topic.topic) &&
      typeof topic.version === "number" &&
      Number.isSafeInteger(topic.version) &&
      topic.version >= 1
    )
    .slice(0, BRAIN_DIGEST_RENDER_LIMIT);
  const truncatedCount = nonNegativeSafeInt(preview.truncated_count);
  if (changed.length === 0) {
    return `[CommonSwarm brain] ${topicCount} ${topicNoun}${memorySegment}; ` +
      "no topic changes since your last check. Read: cswarm memory search / cswarm brain ls";
  }
  const names = changed.map((topic) => `${topic.topic} v${topic.version}`).join(", ");
  const more = truncatedCount > 0 ? ` (+${truncatedCount} more)` : "";
  return `[CommonSwarm brain] ${topicCount} ${topicNoun}${memorySegment}; ` +
    `changed: ${names}${more}. Read: cswarm memory search / cswarm brain get <topic>`;
}

export function renderStoredBrainDigestReminder(
  stored: StoredBrainDigestTopics | null,
): string {
  if (stored === null) {
    return "[CommonSwarm brain] Before workspace work, check cswarm memory search and cswarm brain digest.";
  }
  const count = nonNegativeSafeInt(stored.topicCount);
  const valid = stored.topics
    .filter((entry) =>
      isValidBrainTopicSlug(entry.topic) &&
      typeof entry.version === "number" &&
      Number.isSafeInteger(entry.version) &&
      entry.version >= 1
    )
    .slice(0, BRAIN_DIGEST_RENDER_LIMIT);
  if (count === 0 || valid.length === 0) {
    return "[CommonSwarm brain] Before workspace work, check cswarm memory search and cswarm brain digest.";
  }
  const noun = count === 1 ? "topic" : "topics";
  const names = valid.map((entry) => `${entry.topic} v${entry.version}`).join(", ");
  const truncated = nonNegativeSafeInt(stored.truncatedCount);
  const more = truncated > 0 ? ` (+${truncated} more)` : "";
  return `[CommonSwarm brain] ${count} ${noun} cached (${names}${more}). ` +
    "Before workspace work, check cswarm memory search or cswarm brain get <topic>.";
}

export class FileBrainDigestStore {
  readonly location: string;
  private readonly principalId: string;

  constructor(private readonly instanceDirectory: string, principalId: string) {
    if (!isAbsolute(instanceDirectory) || !UUID_RE.test(principalId)) {
      throw new Error("brain digest state needs an absolute listener directory and principal UUID");
    }
    this.principalId = principalId.toLowerCase();
    this.location = join(instanceDirectory, BRAIN_DIGEST_FILE);
  }

  async preview(topics: readonly BrainTopicSnapshot[]): Promise<string | null> {
    const raw = await readSecureJsonFileIfPresent(
      this.location,
      MAX_BRAIN_DIGEST_STATE_BYTES,
    );
    const previous = raw === null ? null : parseState(raw);
    if (previous !== null && previous.principalId !== this.principalId) {
      throw new Error("stored brain digest state belongs to another principal");
    }
    currentState(this.principalId, topics);
    return renderBrainDigest(topics.length, changedTopics(previous, topics));
  }

  async previewBrainDigest(
    topics: readonly BrainTopicSnapshot[],
    limit = BRAIN_DIGEST_RENDER_LIMIT,
  ): Promise<BrainDigestPreview> {
    const raw = await readSecureJsonFileIfPresent(
      this.location,
      MAX_BRAIN_DIGEST_STATE_BYTES,
    );
    const previous = raw === null ? null : parseState(raw);
    if (previous !== null && previous.principalId !== this.principalId) {
      throw new Error("stored brain digest state belongs to another principal");
    }
    currentState(this.principalId, topics);
    return buildBrainDigestPreview(previous, topics, limit);
  }

  async readStoredTopics(
    limit = BRAIN_DIGEST_RENDER_LIMIT,
  ): Promise<StoredBrainDigestTopics | null> {
    const raw = await readSecureJsonFileIfPresent(
      this.location,
      MAX_BRAIN_DIGEST_STATE_BYTES,
    );
    if (raw === null) return null;
    const state = parseState(raw);
    if (state.principalId !== this.principalId) {
      throw new Error("stored brain digest state belongs to another principal");
    }
    const entries = Object.entries(state.topicVersions)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([topic, version]) => ({ topic, version }));
    const maxTopics = boundedDisplayLimit(limit);
    const shown = entries.slice(0, maxTopics);
    return {
      topicCount: entries.length,
      topics: shown,
      truncatedCount: entries.length - shown.length,
    };
  }

  async consume(topics: readonly BrainTopicSnapshot[]): Promise<string | null> {
    return await withFileLock(this.instanceDirectory, BRAIN_DIGEST_LOCK, async () => {
      const raw = await readSecureJsonFile(
        this.location,
        MAX_BRAIN_DIGEST_STATE_BYTES,
      );
      const previous = raw === null ? null : parseState(raw);
      if (previous !== null && previous.principalId !== this.principalId) {
        throw new Error("stored brain digest state belongs to another principal");
      }
      const next = currentState(this.principalId, topics);
      const changed = changedTopics(previous, topics);
      const serialized = JSON.stringify(next);
      if (Buffer.byteLength(serialized, "utf8") > MAX_BRAIN_DIGEST_STATE_BYTES) {
        throw new Error("brain digest state is larger than this store accepts");
      }
      if (raw !== serialized) {
        await writeSecureJsonFile(this.location, serialized);
      }
      return renderBrainDigest(topics.length, changed);
    }, { timeoutMs: BRAIN_DIGEST_LOCK_TIMEOUT_MS });
  }
}
