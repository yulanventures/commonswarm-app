/*
 * Workspace-brain names live inside the existing file-artifact namespace.
 *
 * The files table permits any 1..255-character name, but the file command's
 * effective name rule rejects `/` (supabase/functions/command/file-artifacts.ts).
 * `brain--<topic>.md` is therefore the closest reversible reserved prefix to
 * the proposed `brain/<topic>.md`, without a schema or storage change.
 */
import {
  compareArtifactScopeProvenance,
  parseScopeProvenance,
  type FileListRow,
} from "./files.js";
import {
  BRAIN_FILE_PREFIX,
  BRAIN_FILE_SUFFIX,
  BRAIN_TOPIC_MAX_LENGTH,
} from "../protocol/brain-version-window.js";
import {
  BrainTopicError,
  type BrainTopicSelector,
  brainFileName,
  brainTopicFromFileName,
  canonicalBrainTopic,
  parseBrainTopicSelector,
} from "../protocol/brain-names.js";

export {
  BRAIN_FILE_PREFIX,
  BRAIN_FILE_SUFFIX,
  BRAIN_TOPIC_MAX_LENGTH,
  BrainTopicError,
  type BrainTopicSelector,
  brainFileName,
  brainTopicFromFileName,
  canonicalBrainTopic,
  parseBrainTopicSelector,
};
export const BRAIN_END_OF_TASK_NUDGE =
  "Durable finding? Save a claim with cswarm memory save or a guide with cswarm brain put <topic> --if-version <n>.";

export interface BrainTopicRow {
  topic: string;
  file: FileListRow;
}

export interface BrainTopicSnapshot {
  topic: string;
  version: number;
  updatedAt: string;
}

export interface BrainVersionCounts {
  live: number;
  retired: number;
}

function nonNegativeCount(value: number | string | undefined): number | null {
  const count = Number(value);
  return Number.isSafeInteger(count) && count >= 0 ? count : null;
}

/** Keeps the 0.1.47 read wire usable during an edge-before-client rollout. */
export function brainVersionCounts(file: FileListRow): BrainVersionCounts {
  return {
    live: nonNegativeCount(file.live_version_count) ?? file.current_version,
    retired: nonNegativeCount(file.retired_version_count) ?? 0,
  };
}

export function brainRowsFromFiles(rows: readonly FileListRow[]): BrainTopicRow[] {
  return rows
    .filter((row) => row.tombstoned_at === null)
    .flatMap((file) => {
      const topic = brainTopicFromFileName(file.name);
      if (topic === null) return [];
      const provenance = parseScopeProvenance(file);
      return provenance === null ? [] : [{ topic, file: { ...file, ...provenance } }];
    })
    .sort((left, right) =>
      left.topic.localeCompare(right.topic) ||
      compareArtifactScopeProvenance(left.file, right.file)
    );
}

export function brainTopicSnapshots(
  rows: readonly BrainTopicRow[],
): BrainTopicSnapshot[] {
  return rows.map(({ topic, file }) => ({
    topic,
    version: file.current_version,
    updatedAt: file.committed_at ?? file.created_at,
  }));
}

export function brainEndOfTaskNudge(
  outcomes: readonly unknown[],
): string | null {
  return outcomes.some((outcome) => outcome === "replied")
    ? BRAIN_END_OF_TASK_NUDGE
    : null;
}
