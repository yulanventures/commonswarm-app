// GENERATED from byte-identical upstream mirror (packages/shared/src/terminalLabelsCopy.ts); do not hand-edit.
import type { TerminalSummary } from "../contracts/index.ts";
import { mFallback, msg } from "../../shims/gt-i18n.ts";
import type { M } from "../../shims/gt-i18n.ts";

import { getTerminalLabel as getServerTerminalLabel, terminalNumber } from "./terminalLabels.ts";

/** @public */
export function getTerminalLabel(terminalId: string, resolve: M = mFallback): string {
  const numericSuffix = terminalNumber(terminalId);
  return numericSuffix ? resolve(msg`Terminal ${{ number: numericSuffix }}`) : terminalId;
}

/**
 * The server sends the running process name, or its English idle default, which is shown translated.
 * @public
 */
export function resolveTerminalSessionLabel(
  terminalId: string,
  summary: Pick<TerminalSummary, "label" | "hasRunningSubprocess"> | null | undefined,
  resolve: M = mFallback,
): string {
  const trimmed = summary?.label.trim();
  const isIdleDefault =
    !summary?.hasRunningSubprocess && trimmed === getServerTerminalLabel(terminalId);
  return trimmed && !isIdleDefault ? trimmed : getTerminalLabel(terminalId, resolve);
}
