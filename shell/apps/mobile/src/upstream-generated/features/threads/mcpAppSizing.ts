// GENERATED from byte-identical upstream mirror (apps/mobile/src/features/threads/mcpAppSizing.ts); do not hand-edit.
import { clampMcpAppHeight } from "../../../../../../packages/upstream-orchestration/src/generated/shared/mcpApp.ts";

export const MCP_APP_INLINE_MAX_HEIGHT = 420;

export function mcpAppInlineHeight(height: number | undefined): number | undefined {
  if (height === undefined || !Number.isFinite(height)) return undefined;
  return Math.min(MCP_APP_INLINE_MAX_HEIGHT, clampMcpAppHeight(height));
}
