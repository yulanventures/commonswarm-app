/**
 * Pure zero-WASM upstream OrchestrationV2 contracts and state reducers, mirrored
 * byte-for-byte from the pinned upstream commit (`shell/UPSTREAM_PIN.json`).
 */
import * as Schema from "effect/Schema";
import { OrchestrationV2Command } from "./generated/contracts/index.ts";

export * from "./generated/contracts/index.ts";
export {
  applyOrchestrationV2ProjectionEvent,
  getProjectionArrayReplacementIndex,
  restoreCachedProjectionVisibility,
  type ApplyOrchestrationV2ProjectionEventOptions,
} from "./generated/client-runtime/state/orchestrationV2Projection.ts";
export {
  applyShellStreamEvent,
  applyShellStreamEvents,
  mergeShellSnapshotProjects,
  reuseUnchangedThreadShells,
  sameThreadPullRequests,
} from "./generated/client-runtime/state/shellReducer.ts";
export {
  restoreSubagentBodies,
  restoreTurnItemBodies,
  type DedupedBodySource,
} from "./generated/shared/orchestrationV2DedupedBodies.ts";
export {
  createOrchestrationV2TurnItemVisibility,
  isOrchestrationV2TurnItemVisible,
} from "./generated/shared/orchestrationV2Timeline.ts";

/** Decode and validate an unknown value against the mirrored upstream `OrchestrationV2Command` Effect Schema. */
export const decodeOrchestrationV2Command = Schema.decodeUnknownSync(OrchestrationV2Command);

export {
  IDLE_THREAD_HANDOFF_STATE,
  defaultHandoffTarget,
  reduceThreadHandoffClientState,
  threadCanStartHandoff,
  threadHandoffClosesComposer,
  threadHandoffSendBlockReason,
  type ThreadHandoffAction,
  type ThreadHandoffClientState,
  type ThreadHandoffStage,
  type ThreadHandoffTargetOptionLike,
} from "./thread-handoff.ts";

export {
  ALLOWED_MCP_APP_FRAME_METHODS,
  MCP_APP_DEFAULT_HEIGHT_PX,
  MCP_APP_MAX_HEIGHT_PX,
  MCP_APP_MAX_HTML_BYTES,
  MCP_APP_MAX_MESSAGE_BYTES,
  MCP_APP_MAX_PENDING_REQUESTS,
  MCP_APP_MIN_HEIGHT_PX,
  MCP_APP_OPAQUE_SANDBOX,
  MCP_CONNECTOR_PRESETS,
  McpAppFrameBridge,
  buildMcpAppCsp,
  buildSandboxedMcpAppDocument,
  clampMcpAppFrameHeight,
  formatMcpToolDisplay,
  validateMcpAppPolicyOrigin,
  validateMcpConnectorDraft,
  validateStrictRemoteHttpsOrigin,
  type McpAppChannelResponse,
  type McpAppFrameBridgeOptions,
  type McpAppFramePolicy,
  type McpConnectorDraftInput,
  type McpConnectorDraftValidation,
  type McpConnectorPresetItem,
  type McpConnectorToolView,
  type McpConnectorView,
  type McpSignInNoticeView,
  type McpToolGrantMode,
} from "./mcp-connectors.ts";
