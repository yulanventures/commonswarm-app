/**
 * CommonSwarm no-op shim for upstream `apps/mobile/src/features/diffs/nativeReviewDiffTrace.ts`.
 *
 * Avoids pulling optional filesystem packages or writing unencrypted diagnostic trace files on mobile devices.
 */
export function diffHighlightTraceHash(value: string): number {
  let hash = 2166136261;
  for (let index = 0; index < value.length; index++) {
    hash = Math.imul(hash ^ value.charCodeAt(index), 16777619);
  }
  return hash >>> 0;
}

export function diffHighlightTraceId(_value: unknown): number {
  return 0;
}

export function traceDiffHighlight(
  _event: string,
  _fields: Readonly<Record<string, number | boolean | string | undefined>> = {},
): void {
  // Intentionally disabled in CommonSwarm Mobile builds.
}
