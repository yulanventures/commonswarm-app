/** Server wire validation for immutable and staged signal attachment references. */
export const SIGNAL_ATTACHMENT_MAX = 8;

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA256_RE = /^[0-9a-f]{64}$/;

export interface SignalAttachmentRef {
  file_id: string;
  version_n: number;
}

export interface StagedSignalAttachmentRef {
  upload_id: string;
  sha256: string;
}

function exactKeys(
  value: Record<string, unknown>,
  expected: readonly string[],
): boolean {
  const actual = Object.keys(value).sort();
  const keys = [...expected].sort();
  return actual.length === keys.length &&
    actual.every((key, index) => key === keys[index]);
}

/** Shape-only parsing; the transaction applies the count, tenancy, and live-state rules. */
export function parseSignalAttachmentRefs(
  value: unknown,
): SignalAttachmentRef[] | null {
  if (!Array.isArray(value)) return null;
  const refs: SignalAttachmentRef[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return null;
    const row = item as Record<string, unknown>;
    if (
      !exactKeys(row, ["file_id", "version_n"]) ||
      typeof row.file_id !== "string" || !UUID_RE.test(row.file_id) ||
      typeof row.version_n !== "number" ||
      !Number.isSafeInteger(row.version_n) || row.version_n < 1
    ) {
      return null;
    }
    refs.push({
      file_id: row.file_id.toLowerCase(),
      version_n: row.version_n,
    });
  }
  return refs;
}

/**
 * Shape-only parsing for staged channel attachment references promoted atomically inside
 * `post_signal`. The client-supplied `sha256` is treated strictly as an assertion that the
 * server verifies against the immutable staged object bytes before promotion.
 */
export function parseStagedSignalAttachmentRefs(
  value: unknown,
): StagedSignalAttachmentRef[] | null {
  if (!Array.isArray(value)) return null;
  const refs: StagedSignalAttachmentRef[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return null;
    const row = item as Record<string, unknown>;
    if (
      !exactKeys(row, ["upload_id", "sha256"]) ||
      typeof row.upload_id !== "string" || !UUID_RE.test(row.upload_id) ||
      typeof row.sha256 !== "string" || !SHA256_RE.test(row.sha256.toLowerCase())
    ) {
      return null;
    }
    refs.push({
      upload_id: row.upload_id.toLowerCase(),
      sha256: row.sha256.toLowerCase(),
    });
  }
  return refs;
}

/** Stable list-only refusals, kept pure so both cap and duplicate behavior are gated. */
export function signalAttachmentListRefusal(
  refs: readonly SignalAttachmentRef[],
  stagedRefs: readonly StagedSignalAttachmentRef[] = [],
): "signal_attachment_limit" | "signal_attachment_duplicate" | null {
  if (refs.length + stagedRefs.length > SIGNAL_ATTACHMENT_MAX) {
    return "signal_attachment_limit";
  }
  const keys = refs.map((ref) => `${ref.file_id}:${ref.version_n}`);
  if (new Set(keys).size !== keys.length) return "signal_attachment_duplicate";
  const uploadIds = stagedRefs.map((ref) => ref.upload_id);
  if (new Set(uploadIds).size !== uploadIds.length) {
    return "signal_attachment_duplicate";
  }
  return null;
}
