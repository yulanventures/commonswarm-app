// GENERATED from byte-identical upstream mirror (packages/shared/src/Array.ts); do not hand-edit.
export function copySorted<T>(
  values: ReadonlyArray<T>,
  compareFn?: (left: T, right: T) => number,
): T[] {
  return [...values].sort(compareFn);
}
