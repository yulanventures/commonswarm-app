/**
 * Pure TypeScript CommonMark string decoder matching `micromark-util-decode-string`
 * for verbatim mirrored `packages/shared/src/markdownWindowsPaths.ts` without adding
 * an extra direct npm dependency.
 */
const CHARACTER_ESCAPE_OR_REFERENCE =
  /\\([!-/:-@[-`{-~])|&(#(?:\d{1,7}|x[\da-f]{1,6})|[\da-z]{1,31});/gi;

const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: "\u00a0",
};

function decodeNumericReference(raw: string, radix: 10 | 16): string {
  const code = Number.parseInt(raw, radix);
  if (
    !Number.isFinite(code) ||
    code === 0 ||
    code > 0x10ffff ||
    (code >= 0xd800 && code <= 0xdfff)
  ) {
    return "\ufffd";
  }
  return String.fromCodePoint(code);
}

export function decodeString(value: string): string {
  return value.replace(CHARACTER_ESCAPE_OR_REFERENCE, (full, escaped?: string, ref?: string) => {
    if (escaped) return escaped;
    if (!ref) return full;
    if (ref.charCodeAt(0) === 35) {
      const second = ref.charCodeAt(1);
      const isHex = second === 120 || second === 88;
      return decodeNumericReference(ref.slice(isHex ? 2 : 1), isHex ? 16 : 10);
    }
    return NAMED_ENTITIES[ref.toLowerCase()] ?? full;
  });
}
