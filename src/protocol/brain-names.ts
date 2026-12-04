/*
 * Pure workspace-brain naming helpers shared across CLI/cloud and Deno edge
 * functions (`supabase/functions/_shared/protocol.js`).
 *
 * Keep this module free of Node.js and cloud-client imports so
 * `npm run build:command-core` (`--platform=neutral`) always bundles cleanly.
 */
import {
  BRAIN_FILE_PREFIX,
  BRAIN_FILE_SUFFIX,
  BRAIN_TOPIC_MAX_LENGTH,
} from "./brain-version-window.js";

const BRAIN_TOPIC_RE = /^[a-z0-9][a-z0-9._-]*$/;

export class BrainTopicError extends Error {
  override name = "BrainTopicError";
}

export interface BrainTopicSelector {
  topic: string;
  version: number | null;
}

export function canonicalBrainTopic(value: string): string {
  const topic = value.trim().toLowerCase();
  if (
    topic.length < 1 ||
    topic.length > BRAIN_TOPIC_MAX_LENGTH ||
    !BRAIN_TOPIC_RE.test(topic)
  ) {
    throw new BrainTopicError(
      `brain topics use ${BRAIN_TOPIC_MAX_LENGTH} or fewer lowercase letters, numbers, dots, dashes, or underscores; start with a letter or number`,
    );
  }
  return topic;
}

export function parseBrainTopicSelector(value: string): BrainTopicSelector {
  const at = value.lastIndexOf("@");
  if (at < 0) return { topic: canonicalBrainTopic(value), version: null };
  const rawVersion = value.slice(at + 1);
  if (!/^[1-9][0-9]*$/.test(rawVersion)) {
    throw new BrainTopicError("brain topic history uses <topic>@<positive-version>");
  }
  const version = Number(rawVersion);
  if (!Number.isSafeInteger(version)) {
    throw new BrainTopicError("brain topic version is too large");
  }
  return {
    topic: canonicalBrainTopic(value.slice(0, at)),
    version,
  };
}

export function brainFileName(value: string): string {
  return `${BRAIN_FILE_PREFIX}${canonicalBrainTopic(value)}${BRAIN_FILE_SUFFIX}`;
}

export function brainTopicFromFileName(name: string): string | null {
  const lower = name.toLowerCase();
  if (!lower.startsWith(BRAIN_FILE_PREFIX) || !lower.endsWith(BRAIN_FILE_SUFFIX)) {
    return null;
  }
  const topic = lower.slice(BRAIN_FILE_PREFIX.length, -BRAIN_FILE_SUFFIX.length);
  try {
    return canonicalBrainTopic(topic);
  } catch (error) {
    if (error instanceof BrainTopicError) return null;
    throw error;
  }
}
