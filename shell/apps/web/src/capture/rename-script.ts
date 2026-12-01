/**
 * Capture only: the server's answers to a rename, for the scripted server in `main.tsx`.
 *
 * They are written out here, not imported, because the protocol files that hold them reach
 * Node-typed code the release build's typecheck cannot load. `tests/overview.test.ts` holds each
 * of them to the protocol's own constant and rule, so they cannot drift.
 */

/** `PRINCIPAL_NAME_TAKEN.code` and `AGENT_NAME_TAKEN_MESSAGE` (`src/protocol/workspace-commands.ts`). */
export const SERVER_NAME_TAKEN = {
  code: "principal_name_taken",
  sentence: "Another agent in this workspace already uses that name, ignoring case. Choose another.",
} as const;

/** `AGENT_NAME_RULE` (`src/protocol/workspace-commands.ts`). */
export const SERVER_NAME_RULE = "Agent names are 1 to 80 characters, with no spaces at either end and no control characters.";

const CONTROL = /[\u0000-\u001f\u007f-\u009f]/u;

/** `hostedSeatNameValid` (`src/protocol/hosted-authority.ts`): 1 to 80 characters, no U+0020 at either end, no control characters. */
export function nameWithinServerRule(value: unknown): value is string {
  return (
    typeof value === "string" &&
    Array.from(value).length >= 1 &&
    Array.from(value).length <= 80 &&
    value === value.replace(/^ +| +$/gu, "") &&
    !CONTROL.test(value)
  );
}
