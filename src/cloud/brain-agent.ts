import {
  brainRowsFromFiles,
  type BrainTopicRow,
} from "./brain.js";
import type { CloudTarget } from "./config.js";
import {
  listFilesAsAgent,
  onceRetried,
  type ArtifactScopeFilter,
  type ExpectedManagementMode,
  type ReadDeadlineOptions,
} from "./files.js";

export async function listBrainRowsAsAgent(
  target: CloudTarget,
  credential: string,
  workspaceId: string,
  options: ReadDeadlineOptions & ArtifactScopeFilter & {
    fetcher?: typeof fetch;
    requireSessionProof?: boolean;
    expectedManagementMode?: ExpectedManagementMode;
  } = {},
): Promise<BrainTopicRow[]> {
  const rows = await onceRetried(
    (attempt) =>
      listFilesAsAgent(
        target,
        credential,
        workspaceId,
        options.fetcher,
        {
          ...attempt,
          ...(options.signal ? { signal: options.signal } : {}),
          ...(options.schedule ? { schedule: options.schedule } : {}),
          ...(options.cancel ? { cancel: options.cancel } : {}),
          ...(options.requireSessionProof === true ? { requireSessionProof: true } : {}),
          ...(options.expectedManagementMode !== undefined
            ? { expectedManagementMode: options.expectedManagementMode }
            : {}),
          ...(options.scope !== undefined ? { scope: options.scope } : {}),
          ...(options.channel !== undefined ? { channel: options.channel } : {}),
          ...(options.channelId !== undefined ? { channelId: options.channelId } : {}),
        },
      ),
    {
      ...(options.deadlineMs === undefined
        ? {}
        : { deadlineMs: options.deadlineMs }),
      ...(options.now ? { now: options.now } : {}),
    },
  );
  return brainRowsFromFiles(rows);
}
