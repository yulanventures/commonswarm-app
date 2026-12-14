import { realpathSync } from "node:fs";
import { isAbsolute, relative } from "node:path";
import {
  sanitizeStockModelSelection, stockCommand, stockProjectProviderOverrides, stockProviderOverride,
  stockScheduleTarget, stockScheduleWrite, STOCK_SIDE_CHAT_LIMIT, STOCK_SIDE_CHAT_WRITE_TYPES,
  type StockThreadContextAdmission,
} from "./stock-commands.js";
import { isRuntimeMode, minRuntimeMode } from "../engine-adapter/types.js";
import { isBuiltinLocalProviderId, sanitizeProviderAuthUrl } from "../engine-adapter/local-provider-auth.js";
import { detectImageMimeFromMagicBytes } from "../bridge/framing.js";
import { previewRpcInput, PreviewTabs } from "./stock-preview-rpc.js";
import { stockPreviewEngineEvent, isStockPreviewFrame } from "./stock-preview-events.js";
import {
  previewCommand, stockPreviewEngineStreamPath, STOCK_PREVIEW_MAX_STREAMS, STOCK_PREVIEW_REGISTRATION_QUEUE_BYTES,
  STOCK_PREVIEW_SOCKET_MAX_PAYLOAD, STOCK_PREVIEW_STREAM_QUEUE_BYTES, type StockPreviewStreamTarget,
} from "./stock-preview-wire.js";
import { PreviewHandles, previewTicket, previewTransfer, STOCK_PREVIEW_ORIGIN, STOCK_PREVIEW_PREFIX } from "./stock-preview.js";
import { connectAuthenticatedEngine, connectStockEngine, requestStockEngine } from "./stock-engine-transport.js";
import {
  invalidateStockEngineLease, isStockEngineEnvironmentId, stockEngineLeaseSignal, type StockEngineLease,
} from "./stock-engine-lease.js";
import { createHash, randomUUID } from "node:crypto";
import {
  cleanStockValue, isAdmittedHostScopedStockBinding, isHostScopedStockBinding, isLocalOwnerStockScope,
  sameStockBinding, sanitizeStorageCleanupSettings, scopedCommandOutputFrame, scopedGitActionEvent,
  scopedHistoryItems, scopedIssueResult, scopedIssueTrackerConnection, scopedLocalOwnerSettingsPatch, scopedProjection, scopedPromptSuggestion,
  scopedPullRequestLinkedThreadRefreshEvent, scopedPullRequestRefreshEvent, scopedPullRequestResult,
  scopedRpcInput, scopedShell, scopedSourceControlResult, scopedStreamItem, scopedTerminalAttachEvent, scopedTerminalMetadataEvent,
  scopedTerminalSnapshot, scopedNativeChildWork, scopedThreadFamily, scopedThreadSearchResult, scopedThreadShellPage,
  scopedTurnItem, scopedVcsListRefs, scopedWorkflowValue, scopedVcsStatusStreamEvent, scopedVcsStatusValue,
  scopedAcpResult, scopedMcpAppResult, scopedMcpGatewayResult, scopedToolsResult, stockMcpServersSetting, stockMcpSignInProviderThread,
  scopedWorktreeSetupEvent, stockDisposition, stockHttpRequest, stockRecord, stockThreadPath, validRendererHeaders,
  STOCK_HOST_EMPTY_SHELL, STOCK_ID, STOCK_MAX_FRAME, STOCK_RESOURCE_PREFIX, STOCK_SIDE_CHAT_READ_METHODS, STOCK_THREAD_ID,
  STOCK_UPLOAD_PREFIX,
  type StockBinding, type StockRecord, type StockScopeContext,
} from "./stock-scope.js";
import {
  scopedDeviceDetail, scopedDeviceServiceState, scopedDeviceSession, scopedPeerLink, scopedPeerLinkList,
  scopedPeerLinkNames, scopedPeerLinkRemoveResult, scopedThreadHandoffOptions, scopedThreadHandoffResult,
} from "./stock-device-peer.js";
import {
  STOCK_DEVICE_HUB_MAX_BODY, STOCK_DEVICE_HUB_ORIGIN, STOCK_DEVICE_HUB_PREFIX, stockDeviceHubRequest,
  stockDeviceHubResponseHeaders,
} from "./stock-device-hub.js";
import {
  isStockProviderSetupStream, isStockProviderSetupWrite, sanitizeStockProviderAuthState,
  sanitizeStockProviderInstallState, sanitizeStockProviderSetup, sanitizeStockUpdateState,
  sanitizeStockVersionAdvisory, stockAllowedProviderDrivers, stockHostProviderSettingsUpdate,
  stockManagedPolicySummary, stockProviderSetupInput, isStockOwnerRpcWrite, stockOwnerRpcAdmits, stockOwnerRpcBindingAdmits, stockOwnerRpcInput, stockOwnerRpcResult,
  STOCK_PROVIDERS_MANAGE_SCOPE,
  type StockHostProviderSettingsUpdate, type StockOwnerRpcInput, type StockProviderSetupInput, type StockProviderSetupStream,
  type StockProviderSetupWrite,
} from "./stock-provider-setup.js";
export interface StockAccountContext {
  readonly userId: string;
  readonly loginId: string;
  readonly workspaceId: string | null;
  readonly viewGeneration: number;
  isCurrent(expectedWorkspaceId?: string): boolean;
}

export interface StockFrame {
  readonly url: string;
}

export interface StockCaller {
  readonly sender?: unknown;
  readonly senderFrame: StockFrame | null | undefined;
}

export interface StockKeybinding {
  readonly key: string;
  readonly command: string;
  readonly when?: string;
}

const MAX_ACTIVE = 128;
const MAX_QUEUED_FRAMES = 512;
const MAX_PENDING_ACKS = 16;
const MAX_PROVIDER_SETUP_REQUESTS = 16;
const PROVIDER_SETUP_DEADLINE = 30 * 60_000;
const MAX_RESOURCES = 64;
const MAX_SECRET_VALUES = 64;
const MAX_PREVIEW_UPLOADS = 2;
const MAX_MCP_SIGN_IN_PROVIDER_THREADS = 64;
// Lease calls that act for the bound thread's own sessions: the Desktop local owner's alone.
const OWNER_SESSION_RPC_METHODS = new Set<string>([
  "mcpApps.callTool", "mcpApps.toolInfo", "mcpApps.readResource", "mcpApps.updateModelContext", "tools.list",
  "server.searchAcpRegistry", "server.listAcpRegistryProviders", "server.listAcpRegistrySessions",
]);
const ACP_READ_METHODS = new Set<string>([
  "server.searchAcpRegistry", "server.listAcpRegistryProviders", "server.listAcpRegistrySessions",
]);
const MCP_APP_DOCUMENT_PROOF = /^[A-Za-z0-9_-]{16,256}$/;
const MAX_PR_CURSORS = 64;
const MAX_UPLOAD_BYTES = 16 * 1024 * 1024;
const UPLOAD_TYPE = /^(?:image\/(?:png|jpeg|gif|webp)|text\/(?:plain|csv|markdown)|application\/(?:pdf|json|octet-stream|zip))$/;
const DEADLINE = 10_000;
const RESOURCE_TTL = 60_000;
const CHECK_INTERVAL = 500;
const MIN_CHECK_INTERVAL = 50;
const MAX_CHECK_INTERVAL = 5_000;
// An idle registration (no renderer request and no engine reply for this long) moves to the
// caller's idle interval. Every request and every engine reply batch still re-authorizes on
// its own, and the next one moves the monitor straight back to the active interval.
export const STOCK_MONITOR_ACTIVE_WINDOW_MS = 15_000;
const MAX_IDLE_CHECK_INTERVAL = 120_000;
const SCHEDULE_READ_TTL = 2_000;
const ATTACHMENT_ID = /^([a-z0-9_]+(?:-[a-z0-9_]+)*)-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?:-[a-z0-9]{1,10})?$/;
const RESOURCE_PATH = /^\/api\/assets\/[A-Za-z0-9_.-]{1,4096}\/[A-Za-z0-9_.%-]{1,768}$/;
const INLINE_MEDIA =
  /^(?:image\/(?:png|jpeg|gif|webp|avif)|audio\/(?:mpeg|ogg|wav|mp4)|video\/(?:mp4|webm)|application\/pdf)$/;
const UPSTREAM_SETTINGS_BRAND_RE = new RegExp(["\\bin", "T3", "Code", "settings\\b"].join(" "), "g");
const INLINE_PREVIEW_MIME =
  /^(?:application\/epub\+zip|font\/(?:otf|ttf|woff|woff2)|application\/(?:font-woff|font-woff2|vnd\.ms-fontobject|x-font-ttf|x-font-opentype|vnd\.openxmlformats-officedocument\.(?:wordprocessingml\.document|spreadsheetml\.sheet|presentationml\.presentation)|vnd\.oasis\.opendocument\.(?:text|spreadsheet|presentation)|rtf|x-sqlite3|vnd\.sqlite3|zip|gzip|x-tar|x-gzip|x-ipynb\+json))$/;
const SANDBOXED_HTML_RENDER = /^text\/html$/;
const DEFAULT_RESOURCE_CSP = "default-src 'none'; frame-ancestors 'none'; sandbox";
const INLINE_PREVIEW_CSP = "default-src 'none'; frame-ancestors 'self'; sandbox";
const SANDBOXED_HTML_RENDER_CSP =
  "default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action 'none'; frame-ancestors 'self'; sandbox allow-scripts";
const SCOPED_RESOURCE_QUERY =
  /^(?:t3-fullscreen=|workspace-revision=[A-Za-z0-9._:%-]{1,256})(?:&(?:t3-fullscreen=|workspace-revision=[A-Za-z0-9._:%-]{1,256}))*$/;
const HTML_RENDER_TOOL_RE = new RegExp(
  ["^(?:html_render|(?:mcp[-_]{1,2})?", "t3", "[-_ ]?", "code", "(?:__|[-_.:/ ]|-[A-Za-z0-9_-]+_)html_render)$"].join(""),
  "i",
);
const HTML_RENDER_MAX_PARSED_BYTES = 16_384;
const HTML_RENDER_MAX_ENVELOPE_DEPTH = 4;
const HTML_RENDER_MAX_ENVELOPE_NODES = 128;
const HTML_RENDER_MAX_CONTENT_BLOCKS = 32;
const HTML_RENDER_TERMINAL_MARKER = "\nCommand output:\n";

function isOwnedAttachmentId(id: unknown, threadSegment: string): id is string {
  return (
    typeof id === "string" &&
    id.length > 0 &&
    id.length <= 128 &&
    (ATTACHMENT_ID.exec(id)?.[1] === threadSegment || (STOCK_ID.test(id) && id.startsWith("upload-")))
  );
}

function readHtmlRenderToolEnvelope(
  value: unknown,
  budget: { remainingBytes: number; remainingNodes: number; exceeded: boolean },
  depth = 0,
): { readonly data?: StockRecord; readonly failed: boolean } {
  if (depth > HTML_RENDER_MAX_ENVELOPE_DEPTH || budget.remainingNodes-- <= 0) {
    budget.exceeded = true;
    return { failed: false };
  }
  if (typeof value === "string") {
    if (value.length > budget.remainingBytes) {
      budget.exceeded = true;
      return { failed: false };
    }
    const bytes = Buffer.byteLength(value, "utf8");
    if (bytes > budget.remainingBytes) {
      budget.exceeded = true;
      return { failed: false };
    }
    budget.remainingBytes -= bytes;
    try {
      return readHtmlRenderToolEnvelope(JSON.parse(value), budget, depth + 1);
    } catch {
      return { failed: false };
    }
  }
  if (Array.isArray(value)) {
    if (value.length > HTML_RENDER_MAX_CONTENT_BLOCKS) {
      budget.exceeded = true;
      return { failed: false };
    }
    let data: StockRecord | undefined;
    let failed = false;
    for (const block of value) {
      const rec = stockRecord(block);
      const text = rec?.text;
      const nestedText = stockRecord(text);
      const res = readHtmlRenderToolEnvelope(nestedText ? (nestedText.text ?? text) : text, budget, depth + 1);
      data ??= res.data;
      failed ||= res.failed;
      if (budget.exceeded) break;
    }
    return { ...(data ? { data } : {}), failed };
  }
  const obj = stockRecord(value);
  if (!obj) return { failed: false };
  const failed =
    obj.isError === true ||
    obj.is_error === true ||
    obj._tag === "OrchestratorMcpFailure" ||
    obj.error != null;
  const terminal = typeof obj.output === "string" ? obj.output : "";
  const marker = terminal.indexOf(HTML_RENDER_TERMINAL_MARKER);
  const content =
    obj.structuredContent ??
    obj.content ??
    (marker === -1 ? undefined : terminal.slice(marker + HTML_RENDER_TERMINAL_MARKER.length));
  if (content !== undefined) {
    const nested = readHtmlRenderToolEnvelope(content, budget, depth + 1);
    return { ...nested, failed: failed || nested.failed };
  }
  return { data: obj, failed };
}

function extractHtmlRenderAttachmentId(item: StockRecord, threadSegment: string): string | null {
  if (
    item.type !== "dynamic_tool" ||
    item.status !== "completed" ||
    typeof item.toolName !== "string" ||
    !HTML_RENDER_TOOL_RE.test(item.toolName.trim())
  ) {
    return null;
  }
  const budget = {
    remainingBytes: HTML_RENDER_MAX_PARSED_BYTES,
    remainingNodes: HTML_RENDER_MAX_ENVELOPE_NODES,
    exceeded: false,
  };
  const envelope = readHtmlRenderToolEnvelope(item.output, budget);
  if (envelope.failed || budget.exceeded || !envelope.data) return null;
  const htmlRender = stockRecord(envelope.data.htmlRender);
  if (
    !htmlRender ||
    typeof htmlRender.title !== "string" ||
    typeof htmlRender.height !== "number" ||
    !Number.isFinite(htmlRender.height) ||
    !isOwnedAttachmentId(htmlRender.attachmentId, threadSegment)
  ) {
    return null;
  }
  return htmlRender.attachmentId;
}
/**
 * The attachment of an MCP App a completed MCP tool call on the bound thread produced. The engine
 * records an app call as `output = { t3McpApp, result }`; any other tool's output is the
 * provider's own result, so the reference is read only from that top-level engine position and
 * never from `result`, `structuredContent`, content blocks or text. The reference must name the
 * tool that produced it (`server.tool`, or the `mcp__server__tool` form) and a `ui://` resource,
 * and the attachment must belong to the thread.
 */
function extractMcpAppAttachmentId(item: StockRecord, threadSegment: string): string | null {
  if (item.type !== "dynamic_tool" || item.status !== "completed" || typeof item.toolName !== "string") return null;
  const toolName = item.toolName.trim();
  if (!toolName.includes(".") && !toolName.startsWith("mcp__")) return null;
  const output = stockRecord(item.output);
  if (!output || Object.getPrototypeOf(output) !== Object.prototype) return null;
  const keys = Object.keys(output);
  if (keys.length !== 2 || !keys.includes("t3McpApp") || !keys.includes("result")) return null;
  if (stockRecord(output.result)?.isError === true) return null;
  const app = stockRecord(output.t3McpApp);
  if (!app || typeof app.server !== "string" || typeof app.tool !== "string" ||
      typeof app.resourceUri !== "string" || !app.resourceUri.startsWith("ui://") || app.resourceUri.length > 2_048 ||
      !isOwnedAttachmentId(app.attachmentId, threadSegment)) return null;
  const claudeName = (part: string) => part.replace(/[^a-zA-Z0-9_-]/g, "_");
  const serverPart = app.server.startsWith("claude.ai ")
    ? claudeName(app.server).replace(/_+/g, "_").replace(/^_|_$/g, "") : claudeName(app.server);
  if (toolName !== `${app.server}.${app.tool}` && toolName !== `mcp__${serverPart}__${claudeName(app.tool)}`) return null;
  return app.attachmentId;
}

const HOST_SCOPED_ENGINE_RPC_METHODS = new Set<string>([
  "subscribeServerConfig",
  "server.probe",
  "server.getConfig",
  "server.getSettings",
  "server.updateSettings",
  "server.refreshProviders",
  "workflows.subscribe",
  "workflows.counts",
  "workflows.get",
  "workflows.about",
  "workflows.getDefinition",
  "workflows.answer",
  "workflows.resume",
  "workflows.cancel",
  "server.getUsageSummary",
  "server.refreshUsageRates",
  "server.getHostResources",
  "server.getProcessDiagnostics",
  "server.getProcessResourceHistory",
  "server.getResourceTelemetryHistory",
  "subscribeResourceTelemetry",
  "server.retryResourceTelemetry",
  "server.signalProcess",
  "server.getTraceDiagnostics",
  "server.getDatabaseStorage",
  "server.getStorageCleanupReport",
  "server.runStorageCleanup",
  "server.reclaimDatabaseSpace",
  "mcpGateway.servers",
  "mcpGateway.serverIcons",
  "device.list",
  "device.detail",
  "device.configure",
  "device.shutdown",
  "subscribeDeviceState",
  "peerLinks.list",
  "peerLinks.names",
  "peerLinks.link",
  "peerLinks.unlink",
]);
/**
 * Owner-only reads of devices, link names and move targets. They ride the lease socket, but only
 * after the provider setup admission and a live settings authorization, like the owner writes.
 */
const LOCAL_OWNER_SCOPED_READS = new Set<string>([
  "device.list", "device.detail", "peerLinks.names", "threadHandoff.options",
]);
/**
 * Link management needs the engine's access scopes, which the lease never holds, so these run on
 * the owner's own engine session through the peer link port.
 */
export const STOCK_PEER_LINK_PORT_METHODS = [
  "peerLinks.list", "peerLinks.link", "peerLinks.unlink", "peerLinks.answerRequest",
] as const;
export type StockPeerLinkPortMethod = (typeof STOCK_PEER_LINK_PORT_METHODS)[number];
const PEER_LINK_PORT_METHODS = new Set<string>(STOCK_PEER_LINK_PORT_METHODS);
const MAX_OBSERVED_PEER_ENVIRONMENTS = 128;
const MAX_OBSERVED_DEVICES = 512;
/** How often a flowing device hub stream re-reads live settings authority. */
export const DEVICE_HUB_SETTINGS_RECHECK_MS = 5_000;
const WORKFLOW_STREAM_METHODS = new Set<string>(["workflows.subscribe", "workflows.counts"]);
const CHILD_FAMILY_REQUEST_METHODS = new Set<string>([
  "orchestration.stopWorkflow",
  "orchestration.getNativeChildWork",
  "orchestration.getWorkflowScript",
]);
const LOCAL_OWNER_DIAGNOSTICS_CAPABILITIES = [
  "usageLimitSources",
  "usagePriceOverrides",
  "usageModelAliases",
  "hostPressure",
  "storageCleanup",
  "storageCleanupRun",
  "databaseStorage",
  "projectWorktreeCleanup",
  "settledWorktreeCleanup",
  "worktreesDirectory",
] as const;
const SIGNALABLE_TELEMETRY_CATEGORIES = new Set(["server-child", "provider-root", "terminal-root"]);
const HOST_PRESSURE_LEVELS = new Set(["none", "elevated", "severe"]);
const USAGE_WINDOW_KINDS = new Set(["session", "weekly", "monthly", "other"]);
const MAX_OBSERVED_DESCENDANTS = 2048;
const FAMILY_ORDERED_RECEIVE_METHODS = new Set<string>([
  "orchestration.subscribeShell",
  "orchestration.getThreadFamily",
  "orchestration.getThreadProjection",
  "orchestration.getTurnItem",
  "orchestration.subscribeThread",
  "orchestration.searchThreads",
  "orchestration.getOlderSettledThreads",
  "orchestration.getArchivedShellSnapshot",
  "orchestration.getNativeChildWork",
  "orchestration.getWorkflowScript",
  "orchestration.stopWorkflow",
]);

export type { StockEngineLease } from "./stock-engine-lease.js";

export interface StockWindow {
  readonly mainFrame: StockFrame;
  send(channel: string, data: unknown): void;
}

export interface StockSocket {
  addEventListener(type: "open" | "message" | "close" | "error", listener: (event: { data?: unknown }) => void): void;
  send(frame: string): void;
  close(): void;
}
interface PreviewStream extends StockPreviewStreamTarget {
  readonly stop: AbortController;
  readonly pending: Map<string, number>;
  queued: number;
  socket?: Awaited<ReturnType<typeof connectAuthenticatedEngine>>;
  timer?: ReturnType<typeof setInterval>;
}

export type StockSocketEvent = {
  id: string; kind: "stream"; stream: string; type: "open" | "message" | "close"; reconnect?: undefined;
  frame?: string; binary?: Uint8Array; receipt?: string; code?: number;
} | { id: string; kind: "open" | "close" | "message" | "reset"; frame?: string; reconnect?: boolean };
/** Closed set of reasons reported to `onDenied`. Each is written at the refusal site, never read from an error. */
export const STOCK_DENIAL_REASONS = [
  "unauthorized", "unavailable", "invalid_input", "write_failed", "engine_error", "filtered_output",
] as const;
export type StockDenialReason = typeof STOCK_DENIAL_REASONS[number];
interface SettingsAccess {
  readonly workspaceRoot?: string;
  readonly allowedProviders: readonly string[];
  readonly projectSettingsAllowed?: boolean;
}
export interface StockBridgeOptions {
  readonly getWindow: () => StockWindow | null;
  readonly origins: ReadonlySet<string>;
  readonly assertSender: (event: StockCaller, frame: StockFrame) => void;
  readonly label?: string;
  readonly environmentId?: (scope: StockBinding) => string;
  readonly keybindings?: {
    edit(current: readonly StockKeybinding[], method: string, raw: unknown): readonly StockKeybinding[] | null;
    result(current: readonly StockKeybinding[]): StockRecord;
  };
  readonly getContext: () => StockAccountContext | null;
  readonly resolveBinding: (
    context: StockAccountContext,
    thread: string,
    signal: AbortSignal,
    options?: { readonly bypassCache?: boolean },
  ) => Promise<StockBinding | null>;
  /**
   * Local-owner host-scoped binding resolver used when no agent thread is selected yet (e.g.,
   * first-run provider setup). Never set for relayed sessions: its absence alone refuses host
   * registration fail-closed.
   */
  readonly resolveHostBinding?: (
    context: StockAccountContext,
    signal: AbortSignal,
    options?: { readonly bypassCache?: boolean },
  ) => Promise<StockBinding | null>;
  readonly previewDynamicFloor?: () => number | null;
  readonly openPreviewExternal?: (url: string) => Promise<void>;
  readonly previewFence?: (context: StockAccountContext, scope: StockBinding, signal: AbortSignal) => Promise<() => void>;
  readonly getLease: () => StockEngineLease | null;
  readonly send: (target: StockWindow, event: StockSocketEvent) => void;
  readonly dispatchCommand?: (scope: StockBinding, command: StockRecord, signal: AbortSignal) => Promise<{ sequence: number }>;
  /**
   * The side chats the broker recorded for this seat binding. Only the Desktop local owner has it;
   * without it no side chat is admitted.
   */
  readonly listSideChats?: (scope: StockBinding, signal: AbortSignal) => Promise<readonly string[]>;
  readonly authorizeSettings?: (
    context: StockAccountContext, scope: StockBinding, write: boolean, signal: AbortSignal,
  ) => Promise<{
    workspaceRoot?: string; allowedProviders: readonly string[]; projectSettingsAllowed?: boolean;
    /** The host policy's ACP registry agents; absent or empty refuses every ACP install and write. */
    allowedAcpAgents?: readonly string[];
  }>;
  /**
   * Read-only authority for `scheduledTasks.subscribe` on a session that has no `authorizeSettings`.
   * It admits no settings, config or provider read and no schedule write.
   */
  readonly authorizeScheduleRead?: (
    context: StockAccountContext,
    scope: StockBinding,
    signal: AbortSignal,
  ) => Promise<{ readonly allowedProviders: readonly string[] }>;
  /**
   * Read-only host CLI version and signed `host.update` eligibility metadata for remote owner
   * sessions. Never grants `environment:maintain` and never opens `server.updateServer`.
   */
  readonly fleetHostUpdate?: () => { readonly cliVersion: string; readonly eligible: boolean } | null;
  readonly writeSchedule?: (
    context: StockAccountContext, scope: StockBinding, method: string, input: StockRecord, signal: AbortSignal,
  ) => Promise<StockRecord>;
  /**
   * Narrow pause/delete-only schedule writer for a remote writable owner/admin session that has no
   * `authorizeSettings`. Never admits `scheduledTasks.upsert`, `scheduledTasks.setEnabled({ enabled: true })`,
   * or `scheduledTasks.runNow`, and never grants settings authority.
   */
  readonly writeRemoteSchedule?: (
    context: StockAccountContext,
    scope: StockBinding,
    method: "scheduledTasks.setEnabled" | "scheduledTasks.delete",
    input: StockRecord,
    signal: AbortSignal,
  ) => Promise<StockRecord>;
  readonly writeProviderOverride?: (
    context: StockAccountContext, scope: StockBinding, provider: string, enabled: boolean | null, signal: AbortSignal,
  ) => Promise<void>;
  /**
   * Local-owner provider install, sign-in and update, run by Desktop main on the owner's own engine
   * session. Never set for a relayed session: its absence alone refuses every one of these calls.
   */
  readonly providerSetup?: StockProviderSetupPort;
  /**
   * Local-owner issue tracker connections, source control sign-in, MCP sign-in, agent MCP configs
   * and ACP registry writes, run by Desktop main on the
   * owner's own engine session. Never set for a relayed session: its absence refuses every call.
   */
  readonly ownerRpc?: StockOwnerRpcPort;
  /**
   * Local-owner peer link listing, linking, unlinking and link request answers, run by Desktop main
   * on the owner's own engine session with the access scopes. Never set for a relayed session.
   */
  readonly peerLinks?: StockPeerLinkPort;
  readonly acquireLease?: () => Promise<StockEngineLease | null>;
  readonly watchBinding?: (scope: StockBinding, signal: AbortSignal, revoked: () => void) => Promise<void>;
  /** Host-side diagnostics for a refused RPC: an inventoried method name and a closed reason code, never a payload. */
  readonly onDenied?: (method: string, reasonCode: StockDenialReason) => void;
  readonly monitorIntervalMs?: number | (() => number);
  /** Monitor interval once the registration has been idle for `activeWindowMs`. Unset keeps the active interval. */
  readonly idleMonitorIntervalMs?: number | (() => number);
  readonly activeWindowMs?: number;
  readonly now?: () => number;
}

export interface StockOwnerRpcPort {
  /**
   * `isLive` reports whether the bridge registration, socket and owner admission still hold. The
   * port checks it synchronously at the moment of send, so a downgrade while the session opens
   * reaches no engine call.
   */
  call(
    context: StockAccountContext, scope: StockBinding, input: StockOwnerRpcInput, signal: AbortSignal,
    isLive?: () => boolean,
  ): Promise<unknown>;
}

export interface StockProviderSetupPort {
  call(
    context: StockAccountContext, scope: StockBinding, input: StockProviderSetupInput<StockProviderSetupWrite>,
    signal: AbortSignal,
  ): Promise<unknown>;
  subscribe(
    context: StockAccountContext, scope: StockBinding, input: StockProviderSetupInput<StockProviderSetupStream>,
    handlers: { readonly onItem: (value: unknown) => void; readonly onEnd: () => void }, signal: AbortSignal,
  ): Promise<() => void>;
  configureProvider?(
    context: StockAccountContext, scope: StockBinding, input: StockHostProviderSettingsUpdate,
    signal: AbortSignal,
  ): Promise<void>;
}

export interface StockPeerLinkInput {
  readonly method: StockPeerLinkPortMethod;
  readonly payload: StockRecord;
}

export interface StockPeerLinkPort {
  /**
   * Same contract as the owner settings port: `isLive` is checked synchronously at the moment of
   * send, and the port re-authorizes after its session opens and after the call.
   */
  call(
    context: StockAccountContext, scope: StockBinding, input: StockPeerLinkInput, signal: AbortSignal,
    isLive?: () => boolean,
  ): Promise<unknown>;
}

export interface StockOwnerRpcPort {
  /**
   * `isLive` reports whether the bridge registration, socket and owner admission still hold. The
   * port checks it synchronously at the moment of send, so a downgrade while the session opens
   * reaches no engine call.
   */
  call(
    context: StockAccountContext, scope: StockBinding, input: StockOwnerRpcInput, signal: AbortSignal,
    isLive?: () => boolean,
  ): Promise<unknown>;
}

interface Registration {
  readonly id: string;
  lastActivityAt: number;
  readonly window: StockWindow;
  readonly frame: StockFrame;
  readonly origin: string;
  readonly context: StockAccountContext;
  readonly scope: StockBinding;
  readonly lease: StockEngineLease;
  readonly environmentId: string;
  readonly generation: number;
  readonly stop: AbortController;
  readonly attachments: Set<string>;
  readonly htmlRenderAttachments: Set<string>;
  /** MCP App documents the bound thread's own tool calls produced; only these may be minted. */
  readonly mcpAppAttachments: Set<string>;
  /** Provider sessions of the bound thread whose connector asked the local owner to sign in. */
  readonly mcpSignInProviderThreads: Set<string>;
  readonly familyThreadIds: Set<string>;
  /** Side chats of this seat binding as the broker last listed them; never added to here. */
  readonly sideChatIds: Set<string>;
  /** The side chat a fork in flight names, admitted only until the broker's list is read again. */
  pendingSideChat: string | null;
  familyRevision: number;
  familyTail: Promise<void>;
  /** History cursors, each bound to the thread whose read issued it. */
  readonly cursors: Map<string, { readonly raw: string; readonly threadId: string }>;
  readonly prCursors: Map<string, { readonly rawKey: string; readonly rawValue: string }>;
  readonly secretValues: Set<string>;
  observedServerPid: number | null;
  readonly observedDescendantProcesses: Map<number, number>;
  admitted: boolean;
  providerOverrides?: Record<string, { enabled: boolean }> | undefined;
  storageCleanup?: StockRecord | undefined;
  usageLimitSources?: Record<string, StockRecord> | undefined;
  providerUsageAccess?: Record<string, "allowed" | "denied"> | undefined;
  settingsFingerprint?: string;
  scheduleRead?: { readonly at: number; readonly allowedProviders: readonly string[] } | undefined;
  providerUpdateChecks: boolean;
  threadGroupsEnabled: boolean;
  workflowsEnabled: boolean;
  /** The engine's Labs MCP gateway switch and its servers, recorded for the admitted host binding only. */
  mcpGatewayEnabled: boolean;
  mcpServers: StockRecord | null;
  /** Device and linked environment switches, as the engine last reported them. */
  deviceSupportEnabled: boolean;
  agentDeviceAccessEnabled: boolean;
  deviceOnboardingCompleted: boolean;
  linkedEnvironmentsEnabled: boolean;
  /** Local device ids and the bound thread's open device ids the engine last listed. */
  observedDevices: Set<string>;
  observedDeviceSessions: Set<string>;
  /** Peer environments the owner's links, names or move options last listed. */
  readonly observedPeerEnvironments: Set<string>;
  /** The random key in this registration's device hub proxy URLs. */
  readonly deviceHubKey: string;
  readonly previewHandles: PreviewHandles;
  readonly previewTickets: Map<string, { uses: number; permanent: boolean }>;
  previewUploads: number;
  sideChatTimer?: ReturnType<typeof setTimeout> | undefined;
  readonly previewTabs: PreviewTabs;
  agentBrowserAccessEnabled: boolean;
  readonly previewStreams: Map<string, PreviewStream>;
  sideChatReads: number;
  keybindings: readonly StockKeybinding[];
  readonly pending: Map<string, AbortController>;
  readonly sockets: Map<string, ActiveSocket>;
}

function verifyEngineEnvironment(r: Registration, environment: StockRecord | null): void {
  const expected = r.scope.engineId === "local" ? r.lease.engineEnvironmentId : r.scope.engineId;
  if (typeof expected !== "string" || !expected || environment?.environmentId !== expected) {
    invalidateStockEngineLease(r.lease);
    return reject();
  }
}

function attachmentThreadSegment(threadId: string): string {
  if (!threadId.includes(":")) return threadId;
  // The engine normalizes and truncates the namespace of persisted chat attachments.
  return threadId.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/-+/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "").slice(0, 80).replace(/[-_]+$/g, "");
}

interface Upload {
  readonly registration: Registration;
  readonly path: string;
  readonly expiresAt: number;
  readonly attachmentId: string;
  readonly sizeBytes: number;
  readonly mimeType: string;
  uploading: boolean;
  uploaded: boolean;
}

type RpcWireId = string | number;

interface RpcRequest {
  readonly wireId: RpcWireId;
  readonly method: string;
  readonly payload?: StockRecord;
  readonly familyRevision: number;
  /** The admitted side chat this read names; absent, the read is the bound thread's. */
  readonly viewThreadId?: string;
  pendingAcks: number;
  sequence: number;
}

function parseRpcWireId(raw: unknown): {
  readonly key: string;
  readonly numeric: bigint;
  readonly wire: RpcWireId;
} | null {
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0 || Object.is(raw, -0)) return null;
    return { key: `n:${raw}`, numeric: BigInt(raw), wire: raw };
  }
  if (typeof raw === "string" && /^\d{1,20}$/.test(raw)) {
    return { key: `s:${raw}`, numeric: BigInt(raw), wire: raw };
  }
  return null;
}

interface ProviderSetupRequest {
  readonly stop: AbortController;
  pendingAcks: number;
  flush?: () => void;
}

interface ActiveSocket {
  readonly network: StockSocket;
  readonly requests: Map<string, RpcRequest>;
  readonly setup: Map<string, ProviderSetupRequest>;
  readonly syntheticShells: Map<string, { pendingAcks: number }>;
  readonly tails: Map<string, Promise<void>>;
  queued: number;
  inFlightRequests: number;
  pendingFamilyInvalidations: number;
  open: boolean;
  lastId: bigint;
}

interface Resource {
  readonly registration: Registration;
  readonly path: string;
  readonly expiresAt: number;
  readonly disposition?: "inline" | "attachment";
  readonly allowHtmlRender: boolean;
}

function reject(): never {
  throw new Error("The scoped engine request is unavailable.");
}

function origin(raw: string): string {
  try {
    const url = new URL(raw);
    return url.protocol === "app:" ? `app://${url.host}` : url.origin;
  } catch {
    return "";
  }
}

function safeId(raw: unknown): string {
  if (typeof raw !== "string" || !STOCK_ID.test(raw)) return reject();
  return raw;
}

async function parseJson(response: Response): Promise<StockRecord> {
  if (response.status !== 200 || !response.body) return reject();
  const reader = response.body.getReader();
  try {
    const chunks: Uint8Array[] = [];
    let bytes = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > STOCK_MAX_FRAME * 8) return reject();
      chunks.push(value);
    }
    const data = stockRecord(JSON.parse(Buffer.concat(chunks).toString("utf8")));
    return data ?? reject();
  } finally {
    await reader.cancel().catch(() => {});
  }
}

export class StockEngineBridge {
  private registration: Registration | null = null;
  private readonly resources = new Map<string, Resource>();
  private readonly uploads = new Map<string, Upload>();
  // Renderer request ids are nonnegative. Engine-only close replies cannot match one.
  private previewCloseId = 0n;
  private admission = 0;
  private generation = 0;
  private admitting: { readonly stop: AbortController; readonly context: StockAccountContext } | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private scheduledMonitorMs = 0;
  private readonly now: () => number;

  constructor(private readonly options: StockBridgeOptions) {
    this.now = options.now ?? Date.now;
  }

  async invoke(method: "register" | "release" | "http" | "cancel" | "open" | "send" | "closeFromRenderer" | "stockStream",
    event: StockCaller, payload: unknown) {
    try {
      return { ok: true as const, data: await this[method](event, payload) };
    } catch {
      return { ok: false as const, error: {
        code: "stock_unavailable", message: "The scoped engine request is unavailable.",
      } };
    }
  }

  private sender(event: StockCaller): { window: StockWindow; frame: StockFrame } {
    const window = this.options.getWindow();
    if (!window || event.sender !== window) return reject();
    this.options.assertSender(event, window.mainFrame);
    return { window, frame: window.mainFrame };
  }

  async register(event: StockCaller, raw: unknown) {
    const { window, frame } = this.sender(event);
    const context = this.options.getContext();
    const input = stockRecord(raw);
    if (!context || !input) return reject();
    const keys = Object.keys(input);
    const isHostRequest = keys.length === 1 && input.scope === "host";
    let seat = "";
    let thread = "";
    if (isHostRequest) {
      if (!context.workspaceId || !this.options.resolveHostBinding) return reject();
    } else {
      if (!context.workspaceId || keys.length !== 2) return reject();
      seat = safeId(input.seatId);
      const rawThread = input.threadId;
      if (typeof rawThread !== "string" || !STOCK_THREAD_ID.test(rawThread)) return reject();
      thread = rawThread;
    }
    const frameOrigin = origin(frame.url);
    const previous = this.registration;
    this.admitting?.stop.abort();
    const admission = { stop: new AbortController(), context };
    this.admitting = admission;
    const attempt = ++this.admission;
    const signal = AbortSignal.any([admission.stop.signal, AbortSignal.timeout(DEADLINE)]);
    try {
      const admissionCurrent = () => !signal.aborted && attempt === this.admission &&
        context.isCurrent() && this.options.getWindow() === window && window.mainFrame === frame &&
        origin(frame.url) === frameOrigin && this.options.origins.has(frameOrigin);
      const resolveScope = () => isHostRequest
        ? this.options.resolveHostBinding!(context, signal, { bypassCache: true })
        : this.options.resolveBinding(context, thread, signal, { bypassCache: true });
      const validScope = (candidate: StockBinding | null): candidate is StockBinding => {
        if (!candidate || candidate.ownerId !== context.userId) return false;
        if (isHostRequest) {
          return isAdmittedHostScopedStockBinding(candidate) && candidate.workspaceId === context.workspaceId;
        }
        return (candidate.kind === undefined || candidate.kind === "thread") &&
          candidate.seatId === seat && candidate.threadId === thread && candidate.workspaceId === context.workspaceId;
      };
      const scope = await resolveScope();
      if (!validScope(scope) || !admissionCurrent()) return reject();
      const existingLease = this.options.getLease();
      const lease = existingLease ?? await this.options.acquireLease?.();
      if (!lease || !admissionCurrent() || this.options.getLease() !== lease || lease.expiresAt <= this.now() ||
          (scope.engineId === "local" && !isStockEngineEnvironmentId(lease.engineEnvironmentId))) return reject();
      const leaseSignal = stockEngineLeaseSignal(lease);
      if (leaseSignal.aborted) return reject();
      if (!existingLease) {
        const confirmed = await resolveScope();
        if (!validScope(confirmed) || !sameStockBinding(scope, confirmed) || !admissionCurrent() ||
            this.options.getLease() !== lease || lease.expiresAt <= this.now() || leaseSignal.aborted) return reject();
      }
      if (previous?.admitted && this.current(previous) && previous.frame === frame &&
          sameStockBinding(previous.scope, scope)) {
        this.markActive(previous);
        if (this.resolveMonitorIntervalMs(previous) < this.scheduledMonitorMs) {
          this.monitor(previous);
        }
        return this.publicRegistration(previous);
      }
      this.admitting = undefined;
      this.clear();
      const generation = ++this.generation;
      const hostScoped = isHostScopedStockBinding(scope);
      const registration: Registration = {
        id: randomUUID(), window, frame, origin: frameOrigin, context, lease, scope, generation,
        lastActivityAt: this.now(),
        environmentId: this.options.environmentId?.(scope) ?? "scoped-" + createHash("sha256").update(JSON.stringify(
          hostScoped
            ? [
                "host", context.loginId, scope.workspaceId, scope.deviceId, scope.deviceGeneration,
                scope.engineId, scope.role, Boolean(scope.localOwner),
              ]
            : [
                context.loginId, scope.workspaceId, scope.deviceId, scope.deviceGeneration,
                scope.seatId, scope.bindingId, scope.epoch, scope.engineId, scope.threadId, scope.role, scope.runtimeCeiling,
                Boolean(scope.localOwner),
              ],
        )).digest("hex").slice(0, 36),
        stop: new AbortController(), attachments: new Set(), htmlRenderAttachments: new Set(), mcpAppAttachments: new Set(),
        mcpSignInProviderThreads: new Set(),
        familyThreadIds: hostScoped ? new Set() : new Set([scope.threadId]),
        sideChatIds: new Set(), pendingSideChat: null,
        familyRevision: 0, familyTail: Promise.resolve(), cursors: new Map(),
        prCursors: new Map(),
        secretValues: new Set([lease.token, lease.readinessSecret]),
        observedServerPid: null,
        observedDescendantProcesses: new Map(),
        admitted: false, providerUpdateChecks: false,
        threadGroupsEnabled: false, workflowsEnabled: false, mcpGatewayEnabled: false, mcpServers: null,
        deviceSupportEnabled: false, agentDeviceAccessEnabled: false, deviceOnboardingCompleted: false,
        linkedEnvironmentsEnabled: false,
        observedDevices: new Set(), observedDeviceSessions: new Set(), observedPeerEnvironments: new Set(),
        previewTabs: new PreviewTabs(lease.port, this.options.previewDynamicFloor), agentBrowserAccessEnabled: false,
        previewTickets: new Map(), previewUploads: 0,
        deviceHubKey: randomUUID(), previewHandles: new PreviewHandles(), previewStreams: new Map(), sideChatReads: 0,
        keybindings: [], pending: new Map(), sockets: new Map(),
      };
      this.registration = registration;
      leaseSignal.addEventListener("abort", () => this.clear(true), { once: true, signal: registration.stop.signal });
      if (hostScoped) {
        try {
          await this.authorize(registration, AbortSignal.any([signal, registration.stop.signal]), true);
        } catch {
          if (this.registration === registration) this.clear();
          return reject();
        }
      } else if (this.options.watchBinding) {
        const revoked = () => { if (this.registration === registration) this.clear(); };
        try {
          await this.options.watchBinding(scope, registration.stop.signal, revoked);
          await this.authorize(registration, AbortSignal.any([signal, registration.stop.signal]), true);
        } catch {
          revoked();
          return reject();
        }
      }
      if (!hostScoped) {
        await this.refreshSideChats(registration, AbortSignal.any([signal, registration.stop.signal]));
        if (this.registration !== registration) return reject();
      }
      registration.admitted = true;
      this.monitor(registration);
      return this.publicRegistration(registration);
    } finally {
      if (this.admitting === admission) this.admitting = undefined;
    }
  }

  release(event: StockCaller, raw: unknown): void {
    this.ref(event, raw);
    this.clear();
  }

  private publicRegistration(r: Registration) {
    return { reference: r.id, environmentId: r.environmentId,
      ...(this.previewAdmitted(r) ? { previewKey: r.deviceHubKey } : {}) };
  }

  private current(r: Registration): boolean {
    const context = this.options.getContext();
    return this.registration === r && r.generation === this.generation && !r.stop.signal.aborted && r.context.isCurrent() &&
      context?.loginId === r.context.loginId && context.workspaceId === r.context.workspaceId &&
      context.viewGeneration === r.context.viewGeneration && this.options.getLease() === r.lease &&
      !stockEngineLeaseSignal(r.lease).aborted && r.lease.expiresAt > this.now() && this.options.getWindow() === r.window &&
      r.window.mainFrame === r.frame && origin(r.frame.url) === r.origin;
  }

  private async authorize(r: Registration, signal: AbortSignal = r.stop.signal, bypassCache = false): Promise<void> {
    if (this.current(r) && !signal.aborted) {
      const hostScoped = isHostScopedStockBinding(r.scope);
      const scope = hostScoped
        ? (this.options.resolveHostBinding
            ? await this.options.resolveHostBinding(r.context, signal, { bypassCache }).catch(() => null)
            : null)
        : await this.options.resolveBinding(
            r.context,
            r.scope.threadId,
            signal,
            bypassCache ? { bypassCache: true } : undefined,
          ).catch(() => null);
      if (
        scope &&
        sameStockBinding(scope, r.scope) &&
        (hostScoped ? isAdmittedHostScopedStockBinding(scope) : !isHostScopedStockBinding(scope)) &&
        this.current(r) &&
        !signal.aborted
      ) return;
    }
    if (this.registration === r && (!signal.aborted || !this.current(r))) this.clear();
    return reject();
  }

  private async authorizeSettings(r: Registration, write: boolean, signal: AbortSignal) {
    if (isHostScopedStockBinding(r.scope) && !isAdmittedHostScopedStockBinding(r.scope)) return reject();
    if (!r.scope.keyId || (write && (!r.scope.canWrite || r.scope.role === "viewer"))) return reject();
    const access = await this.options.authorizeSettings?.(r.context, r.scope, write, signal);
    if (!access || !this.current(r) || signal.aborted) return reject();
    const fingerprint = JSON.stringify(access);
    if (r.settingsFingerprint && fingerprint !== r.settingsFingerprint) {
      this.clear();
      return reject();
    }
    r.settingsFingerprint = fingerprint;
    return access;
  }

  // Read authority for scheduledTasks.subscribe and fresh authority checks for narrow remote
  // pause/delete writes. A session with settings authority uses it unchanged and its refusal is
  // final. Any other session needs the narrow schedule authorizer, which returns provider ids and
  // nothing else: it never sets settingsFingerprint, so it cannot move the monitor onto the
  // settings path or admit a config, settings or provider read.
  private async authorizeSchedules(
    r: Registration,
    signal: AbortSignal,
    options?: { readonly bypassCache?: boolean },
  ): Promise<SettingsAccess> {
    if (isHostScopedStockBinding(r.scope) || !r.scope.keyId || !this.current(r) || signal.aborted) return reject();
    if (this.options.authorizeSettings) return this.authorizeSettings(r, false, signal);
    const read = this.options.authorizeScheduleRead;
    if (!read) return reject();
    const bypassCache = options?.bypassCache === true;
    const cached = bypassCache ? undefined : r.scheduleRead;
    const age = cached ? this.now() - cached.at : -1;
    if (cached && age >= 0 && age < SCHEDULE_READ_TTL) return { allowedProviders: cached.allowedProviders };
    r.scheduleRead = undefined;
    const access = await read(r.context, r.scope, signal).catch(() => null);
    const granted = access?.allowedProviders;
    if (!Array.isArray(granted) || !this.current(r) || signal.aborted) {
      r.scheduleRead = undefined;
      return reject();
    }
    const admitted = r.scope.allowedProviders;
    const allowedProviders = granted.filter((provider): provider is string =>
      typeof provider === "string" && (!admitted || admitted.includes(provider)));
    if (!bypassCache) {
      r.scheduleRead = { at: this.now(), allowedProviders };
    }
    return { allowedProviders };
  }

  registrationSignal(): AbortSignal {
    return this.registration?.stop.signal ?? AbortSignal.abort();
  }

  connectorAuthorization() {
    const r = this.registration;
    if (!r || isHostScopedStockBinding(r.scope)) {
      return {
        signal: AbortSignal.abort(),
        verify: async (): Promise<void> => reject(),
      };
    }
    return {
      signal: r.stop.signal,
      verify: async (context: StockAccountContext, write: boolean, cwd?: string): Promise<void> => {
        if (!r?.admitted || r.context.loginId !== context.loginId ||
            r.context.workspaceId !== context.workspaceId || r.context.viewGeneration !== context.viewGeneration ||
            (write && r.scope.role !== "owner" && r.scope.role !== "admin")) return reject();
        const signal = AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)]);
        const access = await this.authorizeSettings(r, write, signal);
        if (cwd !== undefined) {
          if (!isAbsolute(cwd) || !access.workspaceRoot) return reject();
          const path = relative(access.workspaceRoot, realpathSync(cwd));
          if (path === ".." || path.startsWith("../") || isAbsolute(path)) return reject();
        }
      },
    };
  }

  private resolveMonitorIntervalMs(r?: Registration): number {
    const raw = typeof this.options.monitorIntervalMs === "function"
      ? this.options.monitorIntervalMs()
      : this.options.monitorIntervalMs;
    const active = typeof raw === "number" && Number.isFinite(raw)
      ? Math.min(MAX_CHECK_INTERVAL, Math.max(MIN_CHECK_INTERVAL, Math.floor(raw)))
      : CHECK_INTERVAL;
    const idleRaw = typeof this.options.idleMonitorIntervalMs === "function"
      ? this.options.idleMonitorIntervalMs()
      : this.options.idleMonitorIntervalMs;
    if (!r || typeof idleRaw !== "number" || !Number.isFinite(idleRaw)) return active;
    const window = this.options.activeWindowMs ?? STOCK_MONITOR_ACTIVE_WINDOW_MS;
    const idleFor = this.now() - r.lastActivityAt;
    // A clock that stepped back reads as active, never idle.
    if (idleFor < window) return active;
    return Math.max(active, Math.min(MAX_IDLE_CHECK_INTERVAL, Math.floor(idleRaw)));
  }

  // A renderer request or an engine reply. Pings and pongs are not activity.
  private markActive(r: Registration) {
    if (this.registration !== r) return;
    r.lastActivityAt = this.now();
    if (r.admitted && this.scheduledMonitorMs > this.resolveMonitorIntervalMs(r)) this.monitor(r);
  }

  private monitor(r: Registration) {
    const tick = async () => {
      this.handleChange();
      if (this.registration !== r) return;
      try {
        const signal = AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)]);
        if (r.settingsFingerprint) await this.authorizeSettings(r, false, signal);
        else await this.authorize(r, signal);
        this.monitor(r);
      } catch {
        if (this.registration === r) this.clear();
      }
    };
    const interval = this.resolveMonitorIntervalMs(r);
    this.scheduledMonitorMs = interval;
    clearTimeout(this.timer);
    this.timer = setTimeout(() => void tick(), interval);
    this.timer.unref();
  }

  clear(reconnect = false): void {
    ++this.admission;
    this.admitting?.stop.abort();
    this.admitting = undefined;
    const r = this.registration;
    this.registration = null;
    clearTimeout(this.timer);
    this.scheduledMonitorMs = 0;
    this.resources.clear();
    this.uploads.clear();
    if (!r) return;
    r.stop.abort();
    clearTimeout(r.sideChatTimer);
    for (const stream of r.previewStreams.keys()) this.closePreview(r, stream, 4404);
    r.attachments.clear();
    r.htmlRenderAttachments.clear();
    r.mcpAppAttachments.clear();
    r.mcpSignInProviderThreads.clear();
    r.mcpServers = null;
    r.familyRevision++;
    r.familyThreadIds.clear();
    r.cursors.clear();
    r.prCursors.clear();
    r.keybindings = [];
    r.providerOverrides = undefined;
    r.storageCleanup = undefined;
    r.usageLimitSources = undefined;
    r.providerUsageAccess = undefined;
    r.observedServerPid = null;
    r.observedDescendantProcesses.clear();
    r.scheduleRead = undefined;
    for (const id of r.sockets.keys()) this.close(r, id);
    r.previewTickets.clear();
    r.secretValues.clear();
    this.emit(r, { id: r.id, kind: "reset", reconnect });
  }

  handleChange(): void {
    if (this.admitting && !this.admitting.context.isCurrent()) this.clear();
    const r = this.registration;
    if (r && !this.current(r)) {
      const sameView = r.context.isCurrent() && this.options.getWindow() === r.window &&
        r.window.mainFrame === r.frame && origin(r.frame.url) === r.origin;
      this.clear(sameView && this.options.getLease() !== r.lease);
    }
  }

  private ref(event: StockCaller, raw: unknown): { r: Registration; input: StockRecord } {
    const own = this.sender(event);
    const r = this.registration;
    const input = stockRecord(raw);
    if (!r?.admitted || !input || input.reference !== r.id || own.window !== r.window || own.frame !== r.frame) return reject();
    if (!this.current(r)) {
      this.clear();
      return reject();
    }
    return { r, input };
  }

  private begin(r: Registration, id: string, external?: AbortSignal) {
    if (r.pending.size >= MAX_ACTIVE || r.pending.has(id)) return reject();
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, r.stop.signal, external ?? AbortSignal.timeout(DEADLINE)]);
    r.pending.set(id, controller);
    return { signal, end: () => { r.pending.delete(id); } };
  }

  /** Thread references must name the read's own thread: an admitted side chat's read names the side chat. */
  private clean(r: Registration, value: unknown, viewThreadId?: string): unknown {
    return cleanStockValue(value, viewThreadId ? { ...r.scope, threadId: viewThreadId } : r.scope,
      (text) => [...r.secretValues].some((secret) => text.includes(secret)));
  }

  /** The scope context of one read: a side chat read keys its items on the side chat. */
  private viewContext(r: Registration, request: RpcRequest): StockScopeContext {
    const ctx = this.scopeContext(r);
    return request.viewThreadId ? { ...ctx, viewThreadId: request.viewThreadId } : ctx;
  }

  private scopeContext(r: Registration): StockScopeContext {
    const engineEnvironmentId = r.scope.engineId === "local" ? r.lease.engineEnvironmentId : r.scope.engineId;
    return {
      environmentId: r.environmentId,
      ...(typeof engineEnvironmentId === "string" && engineEnvironmentId ? { engineEnvironmentId } : {}),
      admittedFamilyIds: r.familyThreadIds,
      sideChatIds: this.sideChatSet(r),
      // The local owner signs a connector in on the provider session that asked; a provider
      // setup holder without the owner port is never offered the card.
      ...(this.ownerConnectorSignIn(r)
        ? { ownerConnectorSignIn: true }
        : this.providerSetupAdmitted(r) ? { withholdConnectorSignIn: true } : {}),
      canonicalizePath: (path) => {
        try {
          return realpathSync(path);
        } catch {
          return null;
        }
      },
    };
  }

  private mintPrCursor(
    r: Registration,
    rawKey: string,
    rawValue: string,
  ): { readonly key: string; readonly value: string } | null {
    if (!rawKey || !rawValue || rawKey.length > 256 || rawValue.length > 4096) return null;
    for (const [opaqueValue, entry] of r.prCursors) {
      if (entry.rawKey === rawKey && entry.rawValue === rawValue) {
        return { key: rawKey, value: opaqueValue };
      }
    }
    if (r.prCursors.size >= MAX_PR_CURSORS) {
      r.prCursors.delete(r.prCursors.keys().next().value!);
    }
    const opaqueValue = randomUUID();
    r.prCursors.set(opaqueValue, { rawKey, rawValue });
    return { key: rawKey, value: opaqueValue };
  }

  private resolvePrCursor(
    r: Registration,
    key: string,
    opaqueValue: string,
  ): { readonly key: string; readonly value: string } | null {
    const entry = r.prCursors.get(opaqueValue);
    if (!entry || entry.rawKey !== key) return null;
    return { key: entry.rawKey, value: entry.rawValue };
  }

  private hasPendingFamilyInvalidation(r: Registration): boolean {
    for (const active of r.sockets.values()) {
      if (active.pendingFamilyInvalidations > 0) return true;
    }
    return false;
  }

  /**
   * Reads this seat binding's side chats from the broker. Any failure leaves none, and a side chat
   * the family held that the broker no longer lists drops the family to its root.
   */
  private async refreshSideChats(r: Registration, signal: AbortSignal): Promise<void> {
    const list = this.options.listSideChats;
    const read = ++r.sideChatReads;
    const atStart = new Set(r.sideChatIds);
    let ids: string[] = [];
    if (list && isLocalOwnerStockScope(r.scope) && !isHostScopedStockBinding(r.scope)) {
      const raw = await list(r.scope, signal).catch(() => null);
      if (Array.isArray(raw)) {
        ids = raw.filter((value): value is string =>
          typeof value === "string" && STOCK_THREAD_ID.test(value) && value !== r.scope.threadId)
          .slice(0, STOCK_SIDE_CHAT_LIMIT);
      }
    }
    if (this.registration !== r) return;
    // An older read cannot restore an admission lost to a newer read. A concurrent
    // refresh must still notice a deletion before its caller returns.
    if (read !== r.sideChatReads) {
      ids = [...r.sideChatIds].filter((id) => !atStart.has(id) || ids.includes(id));
    }
    const lost = [...r.sideChatIds].some((value) => !ids.includes(value) && r.familyThreadIds.has(value));
    r.sideChatIds.clear();
    for (const value of ids) r.sideChatIds.add(value);
    // Only a listed family member could have open side streams. Invalidation sweeps them.
    if (lost) this.invalidateFamilyToRoot(r);
  }

  private sideChatSet(r: Registration): ReadonlySet<string> {
    return r.pendingSideChat && !r.sideChatIds.has(r.pendingSideChat)
      ? new Set([...r.sideChatIds, r.pendingSideChat])
      : r.sideChatIds;
  }

  /**
   * A composer `thread` chip may name an admitted side chat of this seat, stamped with the engine's
   * own environment id in place of the renderer's.
   */
  private threadContextAdmission(r: Registration): StockThreadContextAdmission {
    const engineEnvironmentId = r.scope.engineId === "local" ? r.lease.engineEnvironmentId : r.scope.engineId;
    return {
      admitted: (threadId) => this.sideChatTarget(r, threadId) === threadId,
      // An unknown engine id stamps an id no thread record can carry, so the record is refused.
      environmentId: typeof engineEnvironmentId === "string" && engineEnvironmentId ? engineEnvironmentId : "",
    };
  }

  /** An admitted side chat of this seat named by a write, or null. */
  private sideChatTarget(r: Registration, raw: unknown): string | null {
    return typeof raw === "string" && raw !== r.scope.threadId && isLocalOwnerStockScope(r.scope) &&
      !isHostScopedStockBinding(r.scope) && r.sideChatIds.has(raw) && r.familyThreadIds.has(raw) ? raw : null;
  }

  private invalidateFamilyToRoot(r: Registration): void {
    if (isHostScopedStockBinding(r.scope)) return;
    r.familyRevision++;
    r.familyThreadIds.clear();
    r.familyThreadIds.add(r.scope.threadId);
    this.sweepPreviews(r);
  }

  private syncFamilyThreadIds(r: Registration, ids: Iterable<string>, replace = false): void {
    if (isHostScopedStockBinding(r.scope) || !isLocalOwnerStockScope(r.scope)) return;
    if (replace) {
      r.familyRevision++;
      r.familyThreadIds.clear();
    }
    r.familyThreadIds.add(r.scope.threadId);
    for (const id of ids) {
      if (r.familyThreadIds.size >= 128) break;
      if (typeof id === "string" && STOCK_THREAD_ID.test(id)) {
        r.familyThreadIds.add(id);
      }
    }
    if (replace) this.sweepPreviews(r);
  }

  private syncFamilyFromShell(r: Registration, shell: StockRecord | null, replace = false): void {
    if (!shell || isHostScopedStockBinding(r.scope) || !isLocalOwnerStockScope(r.scope)) return;
    const ids: string[] = [];
    for (const list of [shell.threads, shell.archivedThreads]) {
      if (!Array.isArray(list)) continue;
      for (const entry of list) {
        const tid = stockRecord(entry)?.id;
        if (typeof tid === "string") ids.push(tid);
      }
    }
    this.syncFamilyThreadIds(r, ids, replace);
  }

  private containsRegisteredSecret(r: Registration, value: unknown): boolean {
    if (r.secretValues.size === 0) return false;
    const needles: string[] = [];
    for (const secret of r.secretValues) {
      if (!secret) continue;
      needles.push(secret);
      const encoded = encodeURIComponent(secret);
      if (encoded !== secret) needles.push(encoded);
    }
    if (needles.length === 0) return false;
    const hasSecret = (text: string): boolean => needles.some((needle) => text.includes(needle));
    const walk = (node: unknown, depth: number): boolean => {
      if (depth > 32 || node === null || node === undefined) return false;
      if (typeof node === "string") return hasSecret(node);
      if (Array.isArray(node)) return node.some((item) => walk(item, depth + 1));
      if (typeof node === "object") {
        for (const [key, entry] of Object.entries(node as Record<string, unknown>)) {
          if (hasSecret(key) || walk(entry, depth + 1)) return true;
        }
      }
      return false;
    };
    return walk(value, 0);
  }

  private rememberSecretValues(r: Registration, candidates: readonly string[]): boolean {
    const toAdd = [...new Set(candidates)].filter((value) => value.length > 0 && !r.secretValues.has(value));
    if (r.secretValues.size + toAdd.length > MAX_SECRET_VALUES) {
      return false;
    }
    // A value also submitted as a permanent secret outlives any temporary ticket.
    for (const value of candidates) {
      const ticket = r.previewTickets.get(value);
      if (ticket) ticket.permanent = true;
    }
    for (const value of toAdd) {
      r.secretValues.add(value);
    }
    return true;
  }

  private registerPreviewTicket(r: Registration, ticket: string): () => void {
    let entry = r.previewTickets.get(ticket);
    if (!entry) {
      const permanent = r.secretValues.has(ticket);
      if (!this.rememberSecretValues(r, [ticket])) return reject();
      entry = { uses: 0, permanent };
      r.previewTickets.set(ticket, entry);
    }
    entry.uses++;
    return () => {
      if (--entry.uses === 0) {
        r.previewTickets.delete(ticket);
        if (!entry.permanent) r.secretValues.delete(ticket);
      }
    };
  }

  // Check the final serialized reply too, including fields assembled after projection.
  private containsPreviewTicket(r: Registration, text: string): boolean {
    for (const ticket of r.previewTickets.keys()) if (text.includes(ticket)) return true;
    return false;
  }

  private rememberSubmittedSecrets(r: Registration, payload: StockRecord): boolean {
    const answer = stockRecord(payload.answer);
    if (!answer) return false;
    if (answer.type === "decline") return true;
    if (answer.type !== "save") return false;
    const candidates: string[] = [];
    if (typeof answer.secret === "string") {
      if (answer.secret.length === 0) return false;
      candidates.push(answer.secret);
    } else {
      const values = stockRecord(answer.values);
      if (!values) return false;
      const entries = Object.values(values);
      if (entries.length === 0) return false;
      for (const value of entries) {
        if (typeof value !== "string" || value.length === 0) return false;
        candidates.push(value);
      }
    }
    return this.rememberSecretValues(r, candidates);
  }

  private rememberSubmittedProviderCredentials(r: Registration, input: StockProviderSetupInput): boolean {
    if (input.method !== "provider.auth.respond") return true;
    const response = stockRecord(input.payload.response);
    if (response?.type !== "credentials") return true;
    const values = stockRecord(response.values);
    if (!values) return false;
    const candidates = Object.values(values).filter((value): value is string => typeof value === "string" && value.length > 0);
    return this.rememberSecretValues(r, candidates);
  }

  private rememberCookies(r: Registration, headers: Headers) {
    for (const cookie of headers.getSetCookie()) {
      const value = cookie.split(";", 1)[0]?.split("=").slice(1).join("=");
      if (value && value.length >= 8 && r.secretValues.size < 32) this.rememberSecretValues(r, [value]);
    }
  }

  private network(r: Registration, path: string, method: string, signal: AbortSignal, range?: string,
    upload?: { bytes: Uint8Array; mimeType: string }): Promise<Response> {
    if (!this.current(r) || signal.aborted || !Number.isSafeInteger(r.lease.port) ||
        r.lease.port < 1 || r.lease.port > 65535 || !path.startsWith("/") || path.startsWith("//")) return reject();
    return requestStockEngine(r.lease, path, method, signal, () => this.authorize(r, signal), range, upload);
  }

  async http(event: StockCaller, raw: unknown) {
    const { r, input } = this.ref(event, raw);
    this.markActive(r);
    const request = stockHttpRequest(input, r.scope, (threadId) => this.sideChatTarget(r, threadId) === threadId);
    if (!request) return reject();
    const viewThreadId = request.threadId !== r.scope.threadId ? request.threadId : undefined;
    const capturedFamilyRevision = r.familyRevision;
    const task = this.begin(r, safeId(input.id));
    try {
      await this.authorize(r, task.signal);
      const hostScoped = isHostScopedStockBinding(r.scope);
      if (hostScoped && request.route === "GET /api/orchestration/shell") {
        task.signal.throwIfAborted();
        return { status: 200, headers: [["content-type", "application/json"]], body: JSON.stringify(STOCK_HOST_EMPTY_SHELL) };
      }
      const query = new URLSearchParams();
      if (request.route.endsWith("/history")) {
        if (hostScoped) return reject();
        const cursor = r.cursors.get(request.query.get("cursor") ?? "");
        if (!cursor || cursor.threadId !== request.threadId) return reject();
        query.set("cursor", cursor.raw);
      }
      // The source control and issues settings page needs `settings:write` for its owner calls.
      const sessionWantsSettingsWrite =
        !hostScoped &&
        r.scope.canWrite &&
        r.scope.role !== "viewer" &&
        Boolean(r.scope.keyId) &&
        Boolean(this.options.authorizeSettings) &&
        (Boolean(this.options.writeProviderOverride) || this.ownerRpcAdmitted(r, "issueTrackers.connect"));
      const sessionWantsProviderSetup =
        hostScoped
          ? this.providerSetupAdmitted(r)
          : r.scope.canWrite && r.scope.role !== "viewer" && this.providerSetupAdmitted(r);
      let settingsStop: AbortController | null = null;
      let settingsAccessConsumed = false;
      const settingsAccessPromise =
        request.route === "GET /api/auth/session" && (sessionWantsSettingsWrite || sessionWantsProviderSetup)
          ? (() => {
              settingsStop = new AbortController();
              return this.authorizeSettings(r, true, AbortSignal.any([task.signal, settingsStop.signal])).catch(() => null);
            })()
          : null;
      let response: Response;
      try {
        response = await this.network(r, request.path + (query.size ? "?" + query : ""), "GET", task.signal);
      } catch (err) {
        settingsStop?.abort();
        throw err;
      }
      this.rememberCookies(r, response.headers);
      const body = await parseJson(response);
      const clean = (value: unknown) => this.clean(r, value, viewThreadId);
      const threadCtx: StockScopeContext = viewThreadId
        ? { ...this.scopeContext(r), viewThreadId }
        : this.scopeContext(r);
      let data: unknown;
      if (request.route === "GET /api/auth/session") {
        const scopes = Array.isArray(body.permissions) ? body.permissions : body.scopes;
        if (body.authenticated !== true || !Array.isArray(scopes) || !scopes.includes("orchestration:read")) {
          settingsStop?.abort();
          return reject();
        }
        const allowed = ["orchestration:read"];
        const localOwner = isLocalOwnerStockScope(r.scope);
        if (localOwner && scopes.includes("diagnostics:read")) {
          allowed.push("diagnostics:read");
        }
        if (hostScoped) {
          if (this.providerSetupAdmitted(r)) {
            settingsAccessConsumed = true;
            const access = settingsAccessPromise ? await settingsAccessPromise : null;
            if (access && this.providerSetupAdmitted(r)) {
              // The upstream policy schema cannot say "no driver", so an empty allowlist withholds the provider scopes.
              if (stockAllowedProviderDrivers(access.allowedProviders).length > 0) {
                allowed.push("settings:write");
                allowed.push(STOCK_PROVIDERS_MANAGE_SCOPE);
              }
              if (scopes.includes("environment:maintain")) {
                allowed.push("environment:maintain");
              }
              // The access scopes are the owner's peer link port, never the lease: no port, no scope.
              if (this.peerLinksAdmitted(r)) allowed.push("access:read", "access:write");
            }
          }
        } else {
          if (r.scope.workspaceRoot && scopes.includes("filesystem:read")) {
            allowed.push("filesystem:read");
          }
          if (r.scope.allowTerminal === true && r.scope.workspaceRoot && scopes.includes("terminal:read")) {
            allowed.push("terminal:read");
          }
          if (r.scope.canWrite && r.scope.role !== "viewer" && scopes.includes("orchestration:operate")) {
            allowed.push("orchestration:operate");
            if (this.previewAdmitted(r) && scopes.includes("preview:operate")) allowed.push("preview:operate");
            if (r.scope.workspaceRoot && scopes.includes("source-control:write")) {
              allowed.push("source-control:write");
            }
            if (r.scope.allowTerminal === true && r.scope.workspaceRoot && scopes.includes("terminal:operate")) {
              allowed.push("terminal:operate");
            }
            if (sessionWantsSettingsWrite || sessionWantsProviderSetup) {
              settingsAccessConsumed = true;
              const access = settingsAccessPromise ? await settingsAccessPromise : null;
              if (access) {
                if (sessionWantsSettingsWrite) {
                  allowed.push("settings:write");
                }
                if (sessionWantsProviderSetup && this.providerSetupAdmitted(r)) {
                  // The upstream policy schema cannot say "no driver", so an empty allowlist withholds the scope.
                  if (stockAllowedProviderDrivers(access.allowedProviders).length > 0) {
                    allowed.push(STOCK_PROVIDERS_MANAGE_SCOPE);
                  }
                  if (scopes.includes("environment:maintain")) {
                    allowed.push("environment:maintain");
                  }
                  if (this.peerLinksAdmitted(r)) allowed.push("access:read", "access:write");
                }
              }
            }
          }
        }
        if (!settingsAccessConsumed) settingsStop?.abort();
        data = {
          authenticated: true, auth: {
            policy: "desktop-managed-local", bootstrapMethods: [], sessionMethods: ["bearer-access-token"],
            sessionCookieName: "unused",
          }, scopes: allowed, permissions: allowed,
          sessionMethod: "bearer-access-token",
        };
      } else if (request.route === "GET /.well-known/t3/environment") {
        verifyEngineEnvironment(r, body);
        if (body.orchestrationProtocolVersion !== 2) {
          invalidateStockEngineLease(r.lease);
          return reject();
        }
        const platform = stockRecord(body.platform);
        const fleetUpdate = this.fleetHostUpdateMetadata(r);
        data = {
          environmentId: r.environmentId, label: this.options.label ?? "Local",
          serverVersion: fleetUpdate ? fleetUpdate.cliVersion : clean(body.serverVersion),
          platform: { os: clean(platform?.os), arch: clean(platform?.arch) },
          orchestrationProtocolVersion: 2,
          capabilities: {
            ...this.capabilities(r, body.capabilities),
            ...(fleetUpdate?.eligible ? { serverSelfUpdate: "boot-service" } : {}),
          },
        };
      } else if (hostScoped) {
        return reject();
      } else if (request.route === "GET /api/orchestration/shell") {
        if (r.familyRevision !== capturedFamilyRevision) return reject();
        const shell = scopedShell(body, r.scope, clean, this.scopeContext(r));
        if (!shell) return reject();
        data = shell;
      } else if (request.route.endsWith("/history")) {
        data = {
          snapshotSequence: 0, items: scopedHistoryItems(body.items, r.scope, clean, threadCtx),
          nextCursor: this.cursor(r, body.nextCursor, request.threadId), hasMoreHistory: body.hasMoreHistory === true,
        };
      } else {
        const projection = scopedProjection(body.projection, r.scope, clean, threadCtx);
        if (!projection) return reject();
        data = { snapshotSequence: 0, projection, historyCursor: this.cursor(r, body.historyCursor, request.threadId),
          hasMoreHistory: body.hasMoreHistory === true, latestLocalTurnOrdinal: null };
      }
      await this.authorize(r, task.signal);
      task.signal.throwIfAborted();
      if (!data) return reject();
      if (viewThreadId && this.sideChatTarget(r, viewThreadId) !== viewThreadId) return reject();
      if (request.route === "GET /api/orchestration/shell") {
        if (r.familyRevision !== capturedFamilyRevision) return reject();
        this.syncFamilyFromShell(r, stockRecord(data), true);
      } else if (request.route.endsWith("/history")) {
        this.recordHistoryItemAttachments(r, stockRecord(data)?.items, viewThreadId);
      } else if (request.route !== "GET /api/auth/session" && request.route !== "GET /.well-known/t3/environment") {
        this.recordProjectionAttachments(r, stockRecord(data)?.projection, viewThreadId);
      }
      const serialized = JSON.stringify(data);
      if (this.containsPreviewTicket(r, serialized)) return reject();
      return { status: 200, headers: [["content-type", "application/json"]], body: serialized };
    } finally {
      task.end();
    }
  }

  cancel(event: StockCaller, raw: unknown) {
    const { r, input } = this.ref(event, raw);
    r.pending.get(safeId(input.id))?.abort();
  }

  private cursor(r: Registration, raw: unknown, threadId = r.scope.threadId): string | null {
    if (typeof raw !== "string" || raw.length > 1024) return null;
    if (r.cursors.size >= 64) r.cursors.delete(r.cursors.keys().next().value!);
    const id = randomUUID();
    r.cursors.set(id, { raw, threadId });
    return id;
  }

  /**
   * Attachment ids are recorded for the bound thread, or for the admitted side chat a read named
   * (`threadId`); callers pass a side chat only after re-checking its admission.
   */
  private recordMessageAttachments(r: Registration, raw: unknown, threadId = r.scope.threadId) {
    if (isHostScopedStockBinding(r.scope) || r.attachments.size >= 256) return;
    const msg = stockRecord(raw);
    if (!msg || msg.threadId !== threadId || !Array.isArray(msg.attachments)) return;
    const threadSegment = attachmentThreadSegment(threadId);
    for (const entry of msg.attachments) {
      if (r.attachments.size >= 256) break;
      const attachment = stockRecord(entry);
      if ((attachment?.type === "image" || attachment?.type === "file") &&
          isOwnedAttachmentId(attachment.id, threadSegment)) {
        r.attachments.add(attachment.id);
      }
    }
  }

  private recordTurnItemAttachments(r: Registration, raw: unknown, threadId = r.scope.threadId) {
    if (isHostScopedStockBinding(r.scope)) return;
    if (r.attachments.size >= 256 && r.htmlRenderAttachments.size >= 256 && r.mcpAppAttachments.size >= 256 &&
        r.mcpSignInProviderThreads.size >= MAX_MCP_SIGN_IN_PROVIDER_THREADS) return;
    const item = stockRecord(raw);
    if (!item || item.threadId !== threadId) return;
    // Connector sign-in and MCP Apps stay the bound thread's own.
    const bound = threadId === r.scope.threadId;
    const providerThreadId = bound && this.ownerConnectorSignIn(r) ? stockMcpSignInProviderThread(item) : null;
    if (providerThreadId && r.mcpSignInProviderThreads.size < MAX_MCP_SIGN_IN_PROVIDER_THREADS) {
      r.mcpSignInProviderThreads.add(providerThreadId);
    }
    const threadSegment = attachmentThreadSegment(threadId);
    if (item.type === "user_message" || item.type === "assistant_message") {
      this.recordMessageAttachments(r, item, threadId);
      return;
    }
    // Validate the authoritative outer dynamic_tool item BEFORE parsing its output;
    // never inspect nested lookalike objects inside unrelated tool inputs or outputs.
    // HTML renders, like MCP Apps, are recorded only from the bound thread.
    const htmlRenderId = bound ? extractHtmlRenderAttachmentId(item, threadSegment) : null;
    if (htmlRenderId) {
      if (r.attachments.size < 256) r.attachments.add(htmlRenderId);
      if (r.htmlRenderAttachments.size < 256) r.htmlRenderAttachments.add(htmlRenderId);
    }
    // An MCP App runs only for the local owner, who alone may call its tools.
    const mcpAppId = bound && this.ownerSessionAdmitted(r) ? extractMcpAppAttachmentId(item, threadSegment) : null;
    if (mcpAppId && r.mcpAppAttachments.size < 256) r.mcpAppAttachments.add(mcpAppId);
  }

  private recordHistoryItemAttachments(r: Registration, rawItems: unknown, threadId = r.scope.threadId) {
    if (isHostScopedStockBinding(r.scope) || !Array.isArray(rawItems)) return;
    for (const entry of rawItems) {
      this.recordTurnItemAttachments(r, stockRecord(entry)?.item, threadId);
    }
  }

  private recordProjectionAttachments(r: Registration, rawProjection: unknown, threadId = r.scope.threadId) {
    if (isHostScopedStockBinding(r.scope)) return;
    const proj = stockRecord(rawProjection);
    if (!proj) return;
    if (Array.isArray(proj.messages)) {
      for (const msg of proj.messages) this.recordMessageAttachments(r, msg, threadId);
    }
    if (Array.isArray(proj.turnItems)) {
      for (const item of proj.turnItems) this.recordTurnItemAttachments(r, item, threadId);
    }
    if (Array.isArray(proj.visibleTurnItems)) {
      this.recordHistoryItemAttachments(r, proj.visibleTurnItems, threadId);
    }
  }

  private recordThreadStreamAttachments(r: Registration, values: readonly unknown[], threadId = r.scope.threadId) {
    if (isHostScopedStockBinding(r.scope)) return;
    for (const raw of values) {
      const entry = stockRecord(raw);
      if (!entry) continue;
      if (entry.kind === "snapshot") {
        this.recordProjectionAttachments(r, entry.projection, threadId);
      } else if (entry.kind === "event") {
        const ev = stockRecord(entry.event);
        if (ev?.type === "message.updated") {
          this.recordMessageAttachments(r, ev.payload, threadId);
        } else if (ev?.type === "turn-item.updated") {
          this.recordTurnItemAttachments(r, ev.payload, threadId);
        }
      }
    }
  }

  private emit(r: Registration, event: StockSocketEvent) {
    if (event.kind === "message" && event.frame && this.containsPreviewTicket(r, event.frame)) {
      this.close(r, event.id);
      return;
    }
    const closing = event.kind === "close" || event.kind === "reset" || (event.kind === "stream" && event.type === "close");
    if (this.current(r) || (closing && this.options.getWindow() === r.window &&
        r.window.mainFrame === r.frame && origin(r.frame.url) === r.origin)) this.options.send(r.window, event);
  }

  async open(event: StockCaller, raw: unknown) {
    const { r, input } = this.ref(event, raw);
    this.markActive(r);
    const id = safeId(input.id);
    if (r.sockets.size >= 4 || r.sockets.has(id) || input.path !== "ws" ||
        !validRendererHeaders(input.headers) || stockDisposition("http", "GET /ws") !== "scoped_stream") return reject();
    const task = this.begin(r, id);
    try {
      await this.authorize(r, task.signal);
      if (r.sockets.size >= 4 || r.sockets.has(id)) return reject();
      const network = await connectStockEngine(r.lease, task.signal, () => this.authorize(r, task.signal));
      if (!this.current(r) || task.signal.aborted) {
        network.close();
        return reject();
      }
      const socket: ActiveSocket = {
        network, requests: new Map(), setup: new Map(), syntheticShells: new Map(),
        tails: new Map(), queued: 0, inFlightRequests: 0, pendingFamilyInvalidations: 0, open: false, lastId: -1n,
      };
      r.sockets.set(id, socket);
      const opening = setTimeout(() => { if (!socket.open) this.close(r, id); }, DEADLINE);
      opening.unref();
      network.addEventListener("open", () => {
        clearTimeout(opening);
        if (!this.current(r) || r.sockets.get(id) !== socket) return this.close(r, id);
        socket.open = true;
        this.emit(r, { id, kind: "open" });
      });
      network.addEventListener("close", () => { clearTimeout(opening); this.close(r, id); });
      network.addEventListener("error", () => { clearTimeout(opening); this.close(r, id); });
      network.addEventListener("message", (message) => {
        if (r.sockets.get(id) !== socket) return;
        if (typeof message.data !== "string" || Buffer.byteLength(message.data) > STOCK_MAX_FRAME * 8) {
          return this.close(r, id);
        }
        let decoded: unknown;
        try {
          decoded = JSON.parse(message.data);
        } catch {
          return this.close(r, id);
        }
        const items = Array.isArray(decoded) ? decoded : [decoded];
        if (items.length > 128) return this.close(r, id);
        if (items.length === 0) return;
        if (socket.queued + items.length > MAX_QUEUED_FRAMES) return this.close(r, id);
        for (const item of items) {
          const single = stockRecord(item);
          const parsedId = single ? parseRpcWireId(single.requestId) : null;
          const activeReq = parsedId ? socket.requests.get(parsedId.key) : undefined;
          // Synchronously bump familyRevision on ingress for shell membership invalidations so
          // in-flight HTTP shell / getThreadFamily rebuilds immediately see the revision change,
          // and track pendingFamilyInvalidations so closing the source socket before receive()
          // finishes immediately resets familyThreadIds to root instead of dropping the removal.
          let hasFamilyInvalidation = false;
          if (
            activeReq?.method === "orchestration.subscribeShell" &&
            isLocalOwnerStockScope(r.scope) &&
            single?._tag === "Chunk" &&
            Array.isArray(single.values)
          ) {
            for (const row of single.values) {
              const rawEvent = stockRecord(row);
              if (!rawEvent) continue;
              if (
                (rawEvent.kind === "project.removed" && rawEvent.projectId === r.scope.projectId) ||
                (rawEvent.kind === "thread.removed" &&
                  typeof rawEvent.threadId === "string" &&
                  rawEvent.threadId !== r.scope.threadId) ||
                (rawEvent.kind === "thread.updated" &&
                  typeof stockRecord(rawEvent.thread)?.id === "string" &&
                  stockRecord(rawEvent.thread)!.id !== r.scope.threadId)
              ) {
                r.familyRevision++;
                hasFamilyInvalidation = true;
              }
            }
          }
          // Order all family-membership writers and dependent readers (subscribeShell, getThreadFamily,
          // getThreadProjection, getTurnItem, subscribeThread, pullRequests.*) on one registration-wide
          // FIFO lane (`r.familyTail`) so an earlier removal on ANY socket can never be overtaken by a
          // concurrent socket or lane observing stale `r.familyThreadIds`.
          // A side chat read is ordered with family changes too, so a removal is never overtaken.
          const isFamilyLane =
            activeReq !== undefined &&
            (FAMILY_ORDERED_RECEIVE_METHODS.has(activeReq.method) || activeReq.method.startsWith("pullRequests.") ||
              activeReq.viewThreadId !== undefined);
          socket.queued++;
          if (hasFamilyInvalidation) {
            socket.pendingFamilyInvalidations++;
            // Fence side previews at receipt, before the family lane can await authority.
            this.sweepPreviews(r);
          }
          if (isFamilyLane) {
            const prev = r.familyTail;
            const next = prev
              .then(() => {
                if (r.sockets.get(id) !== socket) {
                  if (hasFamilyInvalidation) this.invalidateFamilyToRoot(r);
                  return;
                }
                return this.receive(r, id, socket, item, hasFamilyInvalidation);
              })
              .catch(() => {
                if (hasFamilyInvalidation) this.invalidateFamilyToRoot(r);
                this.close(r, id);
              })
              .finally(() => {
                if (hasFamilyInvalidation) {
                  socket.pendingFamilyInvalidations = Math.max(0, socket.pendingFamilyInvalidations - 1);
                }
                socket.queued--;
              });
            r.familyTail = next.catch(() => {});
          } else {
            const lane = parsedId ? parsedId.key : "ctrl";
            const prev = socket.tails.get(lane) ?? Promise.resolve();
            const next = prev
              .then(() => this.receive(r, id, socket, item))
              .catch(() => this.close(r, id))
              .finally(() => {
                socket.queued--;
                if (socket.tails.get(lane) === next) {
                  socket.tails.delete(lane);
                }
              });
            socket.tails.set(lane, next);
          }
        }
      });
      return { id };
    } finally {
      task.end();
    }
  }

  async send(event: StockCaller, raw: unknown) {
    const { r, input } = this.ref(event, raw);
    const capturedFamilyRevision = r.familyRevision;
    const id = safeId(input.id);
    const socket = r.sockets.get(id);
    if (!socket?.open || typeof input.frame !== "string" || Buffer.byteLength(input.frame) > STOCK_MAX_FRAME) return reject();
    const frame = stockRecord(JSON.parse(input.frame));
    if (!frame) return reject();
    if (frame._tag !== "Ping") this.markActive(r);
    const task = this.begin(r, randomUUID());
    const writeRpc =
      frame._tag === "Request" &&
      typeof frame.tag === "string" &&
      (() => {
        const disposition = stockDisposition("rpc", frame.tag);
        return (
          disposition === "scoped_write" ||
          disposition === "local_owner_write" ||
          disposition === "local_owner_stream"
        );
      })();
    let parsedRequest: { readonly key: string; readonly wire: RpcWireId; readonly numeric: bigint } | null = null;
    try {
      if (frame._tag === "Request") {
        const parsedId = parseRpcWireId(frame.id);
        if (!parsedId || parsedId.numeric <= socket.lastId ||
            socket.requests.size + socket.inFlightRequests >= MAX_ACTIVE || typeof frame.tag !== "string" ||
            !validRendererHeaders(frame.headers)) return reject();
        parsedRequest = parsedId;
        socket.lastId = parsedId.numeric;
        socket.inFlightRequests++;
      }
      await this.authorize(r, task.signal, writeRpc);
      if (r.sockets.get(id) !== socket) return reject();
      if (frame._tag === "Ping") {
        socket.network.send('{"_tag":"Ping"}');
      } else if (frame._tag === "Request" && parsedRequest && typeof frame.tag === "string") {
        const requestKey = parsedRequest.key;
        const requestId = parsedRequest.wire;
        if (frame.tag === "orchestration.dispatchCommand") {
          if (isHostScopedStockBinding(r.scope)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          const write = this.options.dispatchCommand;
          const input = stockRecord(frame.payload);
          const ceiling = r.scope.runtimeCeiling;
          const allowedProviders = r.scope.allowedProviders ?? (r.scope.provider ? [r.scope.provider] : undefined);
          // A write names a side chat of this seat only for the local owner and only for the fixed
          // side chat commands; every other write stays pinned to the bound thread.
          const sideChat = this.sideChatTarget(r, input?.threadId);
          const built = write && ceiling && r.scope.canWrite && r.scope.role !== "viewer" &&
            typeof input?.type === "string" && stockDisposition("event", `orchestrationV2.ts:${input.type}`) === "scoped_write"
            ? stockCommand(input, sideChat ?? r.scope.threadId, ceiling, (attachment) => r.attachments.has(attachment), {
                ...(allowedProviders ? { allowedProviders } : {}),
                allowAcceptAlways: r.scope.allowAcceptAlways === true,
                // Tool switches are the Desktop local owner's alone; a relayed session has no owner port.
                localOwner: isLocalOwnerStockScope(r.scope) && !isHostScopedStockBinding(r.scope) &&
                  (input.type !== "thread.tool-overrides.set" || this.ownerSessionAdmitted(r)),
                sideChat: sideChat !== null,
                // A side chat chip rides only a write to the bound thread, never one into a side chat.
                ...(sideChat === null && isLocalOwnerStockScope(r.scope) && !isHostScopedStockBinding(r.scope)
                  ? { threadContext: this.threadContextAdmission(r) } : {}),
              })
            : null;
          const command = built && sideChat && !STOCK_SIDE_CHAT_WRITE_TYPES.has(String(built.type)) ? null : built;
          const forkTarget = command?.type === "thread.fork" && typeof command.targetThreadId === "string"
            ? command.targetThreadId : null;
          try {
            if (!write || !command) {
              return this.failedRpc(r, id, requestId, frame.tag,
                write && r.scope.canWrite && r.scope.role !== "viewer" ? "invalid_input" : "unavailable");
            }
            // An issue link names its project; only the bound one may be written from this seat.
            if (command.type === "thread.issue.link" && command.projectId !== r.scope.projectId) {
              return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
            }
            // A merge back names a side chat of this seat as its source.
            if (command.type === "thread.merge_back" && !this.sideChatTarget(r, command.sourceThreadId)) {
              return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
            }
            if (forkTarget) {
              if (r.pendingSideChat) return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
              // The engine may announce the new row before the broker answers; it is admitted
              // until the broker's list is read again, and only if the broker records it.
              r.pendingSideChat = forkTarget;
            }
            let result: { sequence: number };
            try {
              result = await write(r.scope, command, task.signal);
            } finally {
              if (sideChat && command.type === "thread.delete") {
                await this.refreshSideChats(r, task.signal);
              }
              if (forkTarget && r.pendingSideChat === forkTarget) {
                await this.refreshSideChats(r, task.signal).catch(() => undefined);
                r.pendingSideChat = null;
                if (!r.sideChatIds.has(forkTarget) && r.familyThreadIds.has(forkTarget)) this.invalidateFamilyToRoot(r);
              }
            }
            await this.authorize(r, task.signal, true);
            if (r.sockets.get(id) === socket) {
              this.finishRpc(r, id, requestId, { sequence: result.sequence === 0 ? 0 : 1 });
            }
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, frame.tag, "write_failed");
          }
          return;
        }
        if ((frame.tag === "server.upsertKeybinding" || frame.tag === "server.removeKeybinding") &&
            stockDisposition("rpc", frame.tag) === "scoped_write") {
          if (isHostScopedStockBinding(r.scope)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          try {
            await this.authorizeSettings(r, true, task.signal);
            if (r.sockets.get(id) !== socket) return;
            const keybindings = this.options.keybindings?.edit(r.keybindings, frame.tag, frame.payload);
            if (!keybindings) return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
            const { keybindings: resolved, issues } = this.keybindingsResult(keybindings);
            const value = this.clean(r, { keybindings: resolved, issues, overridesOnly: true });
            if (!value || JSON.stringify(resolved) !== JSON.stringify(stockRecord(value)?.keybindings)) {
              return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
            }
            r.keybindings = keybindings;
            this.finishRpc(r, id, requestId, value);
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
          }
          return;
        }
        if (frame.tag === "server.updateSettings" && stockDisposition("rpc", frame.tag) === "scoped_write") {
          try {
            const hostEdit = stockHostProviderSettingsUpdate(frame.payload);
            if (hostEdit) {
              const configure = this.options.providerSetup?.configureProvider;
              if (!configure || !this.providerSetupAdmitted(r)) {
                return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
              }
              const access = await this.authorizeSettings(r, true, task.signal);
              if (
                r.sockets.get(id) !== socket ||
                !this.providerSetupAdmitted(r) ||
                !access.allowedProviders.includes(hostEdit.instanceId) ||
                !stockAllowedProviderDrivers(access.allowedProviders).includes(hostEdit.instanceId)
              ) {
                return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
              }
              await configure(r.context, r.scope, hostEdit, task.signal);
              const live = await this.authorizeSettings(r, true, task.signal);
              if (r.sockets.get(id) !== socket) return;
              if (
                !this.providerSetupAdmitted(r) ||
                !live.allowedProviders.includes(hostEdit.instanceId) ||
                !stockAllowedProviderDrivers(live.allowedProviders).includes(hostEdit.instanceId)
              ) {
                return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
              }
              if (hostEdit.usageAccess !== undefined) {
                r.providerUsageAccess = {
                  ...(r.providerUsageAccess ?? {}),
                  [hostEdit.instanceId]: hostEdit.usageAccess,
                };
              }
              const result = this.settings(
                r,
                isHostScopedStockBinding(r.scope) || live.projectSettingsAllowed === false ? [] : live.allowedProviders,
              );
              if (this.containsRegisteredSecret(r, result)) {
                return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
              }
              this.finishRpc(r, id, requestId, result);
              return;
            }
            const localSettingsEdit = scopedLocalOwnerSettingsPatch(frame.payload);
            if (localSettingsEdit) {
              if (!this.providerSetupAdmitted(r)) {
                return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
              }
              if (!this.rememberSecretValues(r, localSettingsEdit.secrets)) {
                return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
              }
              await this.authorizeSettings(r, true, task.signal);
              if (r.sockets.get(id) !== socket) return;
              if (!this.providerSetupAdmitted(r)) {
                return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
              }
              const forwardedPayload: StockRecord = { patch: localSettingsEdit.patch };
              socket.requests.set(requestKey, {
                wireId: requestId, method: frame.tag, payload: forwardedPayload,
                familyRevision: capturedFamilyRevision, pendingAcks: 0, sequence: 0,
              });
              socket.network.send(JSON.stringify({
                _tag: "Request", id: requestId, tag: frame.tag, payload: forwardedPayload, headers: [],
              }));
              return;
            }
            if (isHostScopedStockBinding(r.scope)) {
              return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
            }
            const write = this.options.writeProviderOverride;
            const edit = r.providerOverrides && stockProviderOverride(frame.payload, r.scope.projectId, r.providerOverrides);
            if (!write || !edit) return this.failedRpc(r, id, requestId, frame.tag, write ? "invalid_input" : "unavailable");
            const access = await this.authorizeSettings(r, true, task.signal);
            if (access.projectSettingsAllowed === false || !access.allowedProviders.includes(edit.provider) || r.sockets.get(id) !== socket) return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
            await write(r.context, r.scope, edit.provider, edit.enabled, task.signal);
            const live = await this.authorizeSettings(r, true, task.signal);
            if (r.sockets.get(id) !== socket) return;
            if (live.projectSettingsAllowed === false || !live.allowedProviders.includes(edit.provider)) return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
            const next = { ...r.providerOverrides };
            if (edit.enabled === null) delete next[edit.provider];
            else next[edit.provider] = { enabled: edit.enabled };
            r.providerOverrides = next;
            this.finishRpc(r, id, requestId, this.settings(r, live.allowedProviders));
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, frame.tag, "write_failed");
          }
          return;
        }
        if (frame.tag.startsWith("preview.") || frame.tag === "subscribePreviewEvents") {
          const tag = frame.tag;
          const thread = tag === "subscribePreviewEvents" ? r.scope.threadId : stockRecord(frame.payload)?.threadId;
          if (!this.previewThread(r, thread)) return this.failedRpc(r, id, requestId, tag, "unavailable");
          const hasTab = (tab: string) => r.previewTabs.has(thread, tab);
          const payload: StockRecord | null = previewRpcInput(tag, frame.payload, r.previewTabs);
          if (!payload) return this.failedRpc(r, id, requestId, tag, "invalid_input");
          const live = () => r.sockets.get(id) === socket && this.previewThread(r, thread) &&
            (typeof payload.tabId !== "string" || hasTab(payload.tabId));
          try {
            const fence = await this.previewAuthority(r, task.signal, live);
            fence();
            socket.requests.set(requestKey, {
              wireId: requestId, method: tag, payload, familyRevision: capturedFamilyRevision, pendingAcks: 0, sequence: 0,
              ...(thread === r.scope.threadId ? {} : { viewThreadId: thread }),
            });
            socket.network.send(JSON.stringify({ _tag: "Request", id: requestId, tag, payload, headers: [] }));
          } catch {
            socket.requests.delete(requestKey);
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, tag, "unauthorized");
          }
          return;
        }
        if (PEER_LINK_PORT_METHODS.has(frame.tag)) {
          void this.peerLinkRequest(r, id, socket, requestKey, requestId, frame.tag, frame.payload);
          return;
        }
        if (LOCAL_OWNER_SCOPED_READS.has(frame.tag) && stockDisposition("rpc", frame.tag) === "scoped_read") {
          if (!this.providerSetupAdmitted(r)) return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          const readPayload = scopedRpcInput(frame.tag, frame.payload, r.scope, (attachment) => r.attachments.has(attachment));
          if (!readPayload || !this.localOwnerMembership(r, frame.tag, readPayload)) {
            return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
          }
          if (isHostScopedStockBinding(r.scope) && !HOST_SCOPED_ENGINE_RPC_METHODS.has(frame.tag)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          const readAccess = await this.authorizeSettings(r, false, task.signal).catch(() => null);
          if (r.sockets.get(id) !== socket) return;
          if (!readAccess || !this.providerSetupAdmitted(r) || !this.localOwnerMembership(r, frame.tag, readPayload)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
          }
          socket.requests.set(requestKey, {
            wireId: requestId, method: frame.tag, payload: readPayload,
            familyRevision: capturedFamilyRevision, pendingAcks: 0, sequence: 0,
          });
          socket.network.send(JSON.stringify({ _tag: "Request", id: requestId, tag: frame.tag, payload: readPayload, headers: [] }));
          return;
        }
        const setupDisposition = stockDisposition("rpc", frame.tag);
        if (setupDisposition === "local_owner_write" && isStockOwnerRpcWrite(frame.tag)) {
          void this.ownerSettingsRequest(r, id, socket, requestKey, requestId, frame.tag, frame.payload);
          return;
        }
        if (setupDisposition === "local_owner_write" || setupDisposition === "local_owner_stream") {
          if (isStockProviderSetupWrite(frame.tag) || isStockProviderSetupStream(frame.tag)) {
            // Installs and updates outlive this turn's deadline, so the request runs on its own signal.
            void this.providerSetupRequest(r, id, socket, requestKey, requestId, frame.tag, frame.payload, setupDisposition);
            return;
          }
          if (!this.providerSetupAdmitted(r)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          const localPayload = scopedRpcInput(
            frame.tag,
            frame.payload,
            r.scope,
            (attachment) => r.attachments.has(attachment),
          );
          if (!localPayload || !this.localOwnerMembership(r, frame.tag, localPayload)) {
            return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
          }
          if (isHostScopedStockBinding(r.scope) && !HOST_SCOPED_ENGINE_RPC_METHODS.has(frame.tag)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          try {
            await this.authorizeSettings(r, setupDisposition === "local_owner_write", task.signal);
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
            return;
          }
          if (r.sockets.get(id) !== socket) return;
          if (!this.providerSetupAdmitted(r) || !this.localOwnerMembership(r, frame.tag, localPayload)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
          }
          if (frame.tag === "server.signalProcess") {
            const pid = localPayload.pid as number;
            const startTimeMs = localPayload.startTimeMs as number;
            if (
              (r.observedServerPid !== null && pid === r.observedServerPid) ||
              r.observedDescendantProcesses.get(pid) !== startTimeMs
            ) {
              return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
            }
          }
          socket.requests.set(requestKey, {
            wireId: requestId, method: frame.tag, payload: localPayload,
            familyRevision: capturedFamilyRevision, pendingAcks: 0, sequence: 0,
          });
          socket.network.send(JSON.stringify({
            _tag: "Request", id: requestId, tag: frame.tag, payload: localPayload, headers: [],
          }));
          return;
        }
        if (frame.tag.startsWith("scheduledTasks.") && stockDisposition("rpc", frame.tag) === "scoped_write") {
          if (isHostScopedStockBinding(r.scope)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          try {
            if (!r.scope.canWrite || (r.scope.role !== "owner" && r.scope.role !== "admin") || !r.scope.keyId) {
              return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
            }
            const localOwner = isLocalOwnerStockScope(r.scope);
            if (this.options.authorizeSettings) {
              const input = stockScheduleWrite(frame.tag, frame.payload, { localOwner });
              const write = this.options.writeSchedule;
              if (!input || !write) return this.failedRpc(r, id, requestId, frame.tag, write ? "invalid_input" : "unavailable");
              const beforeLive = await this.authorizeSettings(r, true, task.signal);
              if (r.sockets.get(id) !== socket) return;
              if (frame.tag === "scheduledTasks.upsert") {
                const ceiling = r.scope.runtimeCeiling ?? "approval-required";
                if (!stockScheduleTarget(input, r.scope.projectId, r.scope.threadId, beforeLive.allowedProviders) ||
                    !isRuntimeMode(input.runtimeMode) ||
                    minRuntimeMode(input.runtimeMode, ceiling) !== input.runtimeMode) {
                  return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
                }
              }
              const result = await write(r.context, r.scope, frame.tag, input, task.signal);
              const live = await this.authorizeSettings(r, true, task.signal);
              if (r.sockets.get(id) !== socket) return;
              if (frame.tag === "scheduledTasks.delete") {
                const value = result.id === input.id && this.clean(r, { id: result.id });
                if (!value) return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
                this.finishRpc(r, id, requestId, value);
                return;
              }
              const tasks = this.schedules(r, { tasks: [result.task] }, live.allowedProviders)?.tasks;
              const taskRow = Array.isArray(tasks) ? stockRecord(tasks[0]) : undefined;
              if (!taskRow || (typeof input.id === "string" && taskRow.id !== input.id) ||
                  (frame.tag !== "scheduledTasks.runNow" && input.enabled === false && taskRow.enabled !== false) ||
                  (frame.tag !== "scheduledTasks.runNow" && input.enabled === true && taskRow.enabled !== true)) {
                return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
              }
              this.finishRpc(r, id, requestId, { task: taskRow });
              return;
            }
            const writeRemote = this.options.writeRemoteSchedule;
            const rawPayload = stockRecord(frame.payload);
            const remoteMethod =
              frame.tag === "scheduledTasks.delete"
                ? "scheduledTasks.delete" as const
                : frame.tag === "scheduledTasks.setEnabled" && rawPayload?.enabled !== true
                  ? "scheduledTasks.setEnabled" as const
                  : null;
            if (localOwner || !writeRemote || !remoteMethod) {
              return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
            }
            const input = stockScheduleWrite(remoteMethod, frame.payload, { localOwner: false });
            if (!input || (remoteMethod === "scheduledTasks.setEnabled" && input.enabled !== false)) {
              return this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
            }
            await this.authorizeSchedules(r, task.signal, { bypassCache: true });
            if (r.sockets.get(id) !== socket) return;
            const result = await writeRemote(r.context, r.scope, remoteMethod, input, task.signal);
            const live = await this.authorizeSchedules(r, task.signal, { bypassCache: true });
            if (r.sockets.get(id) !== socket) return;
            if (remoteMethod === "scheduledTasks.delete") {
              const value = result.id === input.id && this.clean(r, { id: result.id });
              if (!value) return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
              this.finishRpc(r, id, requestId, value);
              return;
            }
            const tasks = this.schedules(r, { tasks: [result.task] }, live.allowedProviders)?.tasks;
            const taskRow = Array.isArray(tasks) ? stockRecord(tasks[0]) : undefined;
            if (!taskRow || taskRow.id !== input.id || taskRow.enabled !== false) {
              return this.failedRpc(r, id, requestId, frame.tag, "filtered_output");
            }
            this.finishRpc(r, id, requestId, { task: taskRow });
          } catch {
            if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, frame.tag, "write_failed");
          }
          return;
        }
        if (frame.tag === "scheduledTasks.subscribe") {
          if (isHostScopedStockBinding(r.scope)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          try {
            await this.authorizeSchedules(r, task.signal);
            if (r.sockets.get(id) !== socket) return;
          } catch {
            return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
          }
        }
        if (frame.tag.startsWith("workflows.")) {
          if (!isAdmittedHostScopedStockBinding(r.scope) || !HOST_SCOPED_ENGINE_RPC_METHODS.has(frame.tag)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          // Host-wide reads and writes need the live owner settings authority, not only the binding.
          const workflowAccess = await this.authorizeSettings(
            r, stockDisposition("rpc", frame.tag) === "scoped_write", task.signal,
          ).catch(() => null);
          if (r.sockets.get(id) !== socket) return;
          if (!workflowAccess) return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
        }
        if (OWNER_SESSION_RPC_METHODS.has(frame.tag)) {
          // A relayed session has no owner port, so it fails here before any engine call. ACP reads
          // also need an agent on the host policy's ACP allowlist.
          if (!this.ownerSessionAdmitted(r) || isHostScopedStockBinding(r.scope)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          const ownerAccess = await this.authorizeSettings(
            r, stockDisposition("rpc", frame.tag) === "scoped_write", task.signal,
          ).catch(() => null);
          if (r.sockets.get(id) !== socket) return;
          if (!ownerAccess || !this.ownerSessionAdmitted(r) ||
              (ACP_READ_METHODS.has(frame.tag) && !(ownerAccess.allowedAcpAgents?.length))) {
            return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
          }
        }
        if (frame.tag.startsWith("mcpGateway.")) {
          // The environment's own servers: the admitted local owner host binding, under live authority.
          if (!isAdmittedHostScopedStockBinding(r.scope) || !this.mcpSettingsAdmitted(r) ||
              !HOST_SCOPED_ENGINE_RPC_METHODS.has(frame.tag)) {
            return this.failedRpc(r, id, requestId, frame.tag, "unavailable");
          }
          const gatewayAccess = await this.authorizeSettings(r, false, task.signal).catch(() => null);
          if (r.sockets.get(id) !== socket) return;
          if (!gatewayAccess) return this.failedRpc(r, id, requestId, frame.tag, "unauthorized");
        }
        if (
          CHILD_FAMILY_REQUEST_METHODS.has(frame.tag) &&
          stockRecord(frame.payload)?.threadId !== r.scope.threadId
        ) {
          const tag = frame.tag;
          const rawPayload = frame.payload;
          if (this.hasPendingFamilyInvalidation(r)) {
            this.failedRpc(r, id, requestId, tag, "invalid_input");
            return;
          }
          const prev = r.familyTail;
          let runError: unknown;
          const next = prev.then(async () => {
            try {
              if (task.signal.aborted || r.sockets.get(id) !== socket) return;
              if (this.hasPendingFamilyInvalidation(r)) {
                this.failedRpc(r, id, requestId, tag, "invalid_input");
                return;
              }
              await this.authorize(r, task.signal, writeRpc);
              if (task.signal.aborted || r.sockets.get(id) !== socket) return;
              if (this.hasPendingFamilyInvalidation(r)) {
                this.failedRpc(r, id, requestId, tag, "invalid_input");
                return;
              }
              const childPayload = scopedRpcInput(
                tag,
                rawPayload,
                r.scope,
                (attachment) => r.attachments.has(attachment),
                (path) => {
                  try {
                    return realpathSync(path);
                  } catch {
                    return null;
                  }
                },
                (key, value) => this.resolvePrCursor(r, key, value),
                (threadId) => r.familyThreadIds.has(threadId),
                (attachment) => r.mcpAppAttachments.has(attachment),
              );
              if (!childPayload) {
                this.failedRpc(
                  r,
                  id,
                  requestId,
                  tag,
                  isHostScopedStockBinding(r.scope) ? "unavailable" : "invalid_input",
                );
                return;
              }
              socket.requests.set(requestKey, {
                wireId: requestId, method: tag, payload: childPayload, familyRevision: r.familyRevision, pendingAcks: 0, sequence: 0,
              });
              socket.network.send(JSON.stringify({ _tag: "Request", id: requestId, tag, payload: childPayload, headers: [] }));
            } catch (error) {
              runError = error;
            }
          });
          r.familyTail = next.catch(() => {});
          await next;
          if (runError !== undefined) throw runError;
          return;
        }
        // A side chat read keys on the side chat as a read of the bound thread keys on the bound thread.
        const viewThreadId = STOCK_SIDE_CHAT_READ_METHODS.has(frame.tag)
          ? this.sideChatTarget(r, stockRecord(frame.payload)?.threadId) ?? undefined
          : undefined;
        const payload = frame.tag === "attachments.createUploadUrl" || frame.tag === "attachments.delete"
          ? this.attachmentInput(r, frame.tag, frame.payload)
          : scopedRpcInput(
            frame.tag,
            frame.payload,
            viewThreadId ? { ...r.scope, threadId: viewThreadId } : r.scope,
            (attachment) => r.attachments.has(attachment),
            (path) => {
              try {
                return realpathSync(path);
              } catch {
                return null;
              }
            },
            (key, value) => this.resolvePrCursor(r, key, value),
            (threadId) => r.familyThreadIds.has(threadId),
            (attachment) => r.mcpAppAttachments.has(attachment),
          );
        if (!payload) {
          this.failedRpc(r, id, requestId, frame.tag, isHostScopedStockBinding(r.scope) ? "unavailable" : "invalid_input");
          return;
        }
        if (isHostScopedStockBinding(r.scope)) {
          if (frame.tag === "orchestration.subscribeShell") {
            if (socket.syntheticShells.size >= MAX_ACTIVE || socket.syntheticShells.has(requestKey)) {
              this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
              return;
            }
            socket.syntheticShells.set(requestKey, { pendingAcks: 1 });
            this.emit(r, {
              id,
              kind: "message",
              frame: JSON.stringify({
                _tag: "Chunk",
                requestId,
                values: [
                  { kind: "snapshot", snapshot: STOCK_HOST_EMPTY_SHELL },
                  { kind: "synchronized", throughSequence: 0 },
                ],
              }),
            });
            return;
          }
          if (!HOST_SCOPED_ENGINE_RPC_METHODS.has(frame.tag)) {
            this.failedRpc(r, id, requestId, frame.tag, "unavailable");
            return;
          }
        }
        if (frame.tag === "secrets.answerRequest" && !this.rememberSubmittedSecrets(r, payload)) {
          this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
          return;
        }
        if (frame.tag === "orchestration.searchThread") {
          const value = await this.search(r, payload, task.signal);
          if (r.sockets.get(id) === socket) this.finishRpc(r, id, requestId, value);
          return;
        }
        if (viewThreadId && (payload.threadId !== viewThreadId || this.hasPendingFamilyInvalidation(r))) {
          this.failedRpc(r, id, requestId, frame.tag, "invalid_input");
          return;
        }
        socket.requests.set(requestKey, {
          wireId: requestId, method: frame.tag, payload, familyRevision: capturedFamilyRevision, pendingAcks: 0, sequence: 0,
          ...(viewThreadId ? { viewThreadId } : {}),
        });
        if (viewThreadId && stockDisposition("subscription", frame.tag) === "scoped_stream") this.watchSideChats(r);
        socket.network.send(JSON.stringify({ _tag: "Request", id: requestId, tag: frame.tag, payload, headers: [] }));
      } else if (frame._tag === "Ack" || frame._tag === "Interrupt") {
        const parsedId = parseRpcWireId(frame.requestId);
        if (!parsedId) return reject();
        const syntheticShell = socket.syntheticShells.get(parsedId.key);
        if (syntheticShell) {
          if (frame._tag === "Interrupt") {
            socket.syntheticShells.delete(parsedId.key);
          } else if (syntheticShell.pendingAcks > 0) {
            syntheticShell.pendingAcks--;
          }
          return;
        }
        const setup = socket.setup.get(parsedId.key);
        if (setup) {
          // Provider setup never reaches the lease socket, so its flow control ends here.
          if (frame._tag === "Interrupt") {
            socket.setup.delete(parsedId.key);
            setup.stop.abort();
          } else if (setup.pendingAcks > 0) {
            setup.pendingAcks--;
            setup.flush?.();
          }
          return;
        }
        const pending = socket.requests.get(parsedId.key);
        if (!pending) return;
        if (frame._tag === "Interrupt") socket.requests.delete(parsedId.key);
        else if (pending.pendingAcks <= 0) return;
        else pending.pendingAcks--;
        socket.network.send(JSON.stringify({ _tag: frame._tag, requestId: pending.wireId }));
      } else {
        return reject();
      }
    } finally {
      if (parsedRequest) socket.inFlightRequests = Math.max(0, socket.inFlightRequests - 1);
      task.end();
    }
  }

  private async search(r: Registration, input: StockRecord, signal: AbortSignal) {
    const response = await this.network(r, stockThreadPath(r.scope.threadId) + "/bounded", "GET", signal);
    this.rememberCookies(r, response.headers);
    const body = await parseJson(response);
    const projection = scopedProjection(body.projection, r.scope, (value) => this.clean(r, value), this.scopeContext(r));
    if (!projection || !Array.isArray(projection.visibleTurnItems) || typeof input.query !== "string") return reject();
    const query = input.query.toLowerCase();
    const matches: Array<{ entryId: string; runId: string | null; occurrence: number }> = [];
    for (const row of projection.visibleTurnItems) {
      const entry = stockRecord(row);
      const item = stockRecord(entry?.item);
      if (typeof item?.text !== "string" || typeof entry?.sourceItemId !== "string") continue;
      const text = item.text.toLowerCase();
      let occurrence = 0;
      let offset = text.indexOf(query);
      while (offset >= 0 && matches.length < 10_000) {
        matches.push({ entryId: entry.sourceItemId, runId: typeof item.runId === "string" ? item.runId : null, occurrence: occurrence++ });
        offset = text.indexOf(query, offset + query.length);
      }
    }
    const activeIndex = Math.min(typeof input.index === "number" ? input.index : 0, Math.max(0, matches.length - 1));
    await this.authorize(r, signal);
    return { complete: body.hasMoreHistory !== true && matches.length < 10_000, snapshotSequence: 0,
      totalMatches: matches.length, activeIndex, match: matches[activeIndex] ?? null };
  }

  private finishRpc(r: Registration, id: string, requestId: RpcWireId, value: unknown) {
    this.emit(r, {
      id,
      kind: "message",
      frame: JSON.stringify({ _tag: "Exit", requestId, exit: { _tag: "Success", value: value === undefined ? null : value } }),
    });
  }

  // The renderer always gets the same generic failure. The method and reason go to host diagnostics only.
  private failedRpc(r: Registration, id: string, requestId: RpcWireId, method: string, reason: StockDenialReason) {
    this.denied(method, reason);
    this.emit(r, { id, kind: "message", frame: JSON.stringify({
      _tag: "Exit", requestId, exit: { _tag: "Failure", cause: [{
        _tag: "Die", defect: "Scoped operation unavailable.",
      }] },
    }) });
  }

  private denied(method: string, reason: StockDenialReason): void {
    const report = this.options.onDenied;
    if (!report) return;
    // The renderer chooses the tag, so only a name the pinned inventory lists is passed on.
    const known = stockDisposition("rpc", method) !== "denied" || stockDisposition("subscription", method) !== "denied";
    try {
      report(known ? method : "unknown", reason);
    } catch {
      // Diagnostics never change the reply.
    }
  }

  /**
   * Whether this registration may run provider setup at all: the Desktop owner port and settings
   * authority are configured, and the binding is the local owner's own writable, paired seat. A
   * relayed session fails every clause. Live authority is checked separately around each await.
   */
  private providerSetupAdmitted(r: Registration): boolean {
    return Boolean(
      this.options.providerSetup &&
      this.options.authorizeSettings &&
      isLocalOwnerStockScope(r.scope) &&
      r.scope.canWrite === true &&
      r.scope.keyId &&
      (!isHostScopedStockBinding(r.scope) || isAdmittedHostScopedStockBinding(r.scope)),
    );
  }

  /** The admitted local owner host binding with the owner port configured: the environment's MCP settings. */
  private mcpSettingsAdmitted(r: Registration): boolean {
    return isAdmittedHostScopedStockBinding(r.scope) && this.ownerSessionAdmitted(r);
  }

  private recordProviderUpdateChecks(r: Registration, settings: StockRecord | null): void {
    if (typeof settings?.enableProviderUpdateChecks === "boolean") {
      r.providerUpdateChecks = settings.enableProviderUpdateChecks;
    }
    // Labs switches. A partial settings patch leaves out what did not change.
    if (typeof settings?.threadGroupsEnabled === "boolean") r.threadGroupsEnabled = settings.threadGroupsEnabled;
    if (typeof settings?.workflowsEnabled === "boolean") r.workflowsEnabled = settings.workflowsEnabled;
    // The environment's MCP servers are host-wide: only the admitted host binding records them,
    // and only as projected rows, never the raw configs with their headers and environment.
    if (isAdmittedHostScopedStockBinding(r.scope) && settings) {
      if (typeof settings.mcpGatewayEnabled === "boolean") r.mcpGatewayEnabled = settings.mcpGatewayEnabled;
      if (Object.hasOwn(settings, "mcpServers")) r.mcpServers = stockMcpServersSetting(settings.mcpServers, (value) => this.clean(r, value));
    }
    if (typeof settings?.enableAgentBrowserAccess === "boolean") r.agentBrowserAccessEnabled = settings.enableAgentBrowserAccess;
    if (typeof settings?.enableDeviceSupport === "boolean") r.deviceSupportEnabled = settings.enableDeviceSupport;
    if (typeof settings?.enableAgentDeviceAccess === "boolean") r.agentDeviceAccessEnabled = settings.enableAgentDeviceAccess;
    if (typeof settings?.deviceOnboardingCompleted === "boolean") {
      r.deviceOnboardingCompleted = settings.deviceOnboardingCompleted;
    }
    if (typeof settings?.linkedEnvironmentsEnabled === "boolean") {
      r.linkedEnvironmentsEnabled = settings.linkedEnvironmentsEnabled;
    }
  }

  /**
   * Whether this registration may manage peer links: the owner's peer link port is configured and
   * provider setup is admitted. A relayed, viewer or read-only session fails every clause.
   *
   * Linking and unlinking change the whole environment, yet unlike the owner port's environment
   * writes they are admitted on the owner's own seat bindings too: the link request and move cards
   * that make these calls render inside a thread, so a host-binding-only rule would leave them
   * dead. No authority boundary is crossed, since the seat and the host binding are the same owner
   * on the same Desktop, and the port re-reads that owner's live settings authority at send time.
   */
  private peerLinksAdmitted(r: Registration): boolean {
    return Boolean(this.options.peerLinks && this.providerSetupAdmitted(r));
  }

  private recordLocalOwnerSettings(
    r: Registration,
    settings: StockRecord | null,
    allowedProviders?: readonly string[],
    resetKeys?: readonly string[],
  ): void {
    if (resetKeys) {
      for (const key of resetKeys) {
        if (key === "enableProviderUpdateChecks") r.providerUpdateChecks = false;
        if (key === "storageCleanup") r.storageCleanup = undefined;
        if (key === "usageLimitSources") r.usageLimitSources = undefined;
        if (key === "providerInstances") r.providerUsageAccess = undefined;
        // Each of these defaults to off, so a reset closes the device hub and the link capability.
        if (key === "enableAgentBrowserAccess") r.agentBrowserAccessEnabled = false;
        if (key === "enableDeviceSupport") r.deviceSupportEnabled = false;
        if (key === "enableAgentDeviceAccess") r.agentDeviceAccessEnabled = false;
        if (key === "deviceOnboardingCompleted") r.deviceOnboardingCompleted = false;
        if (key === "linkedEnvironmentsEnabled") r.linkedEnvironmentsEnabled = false;
      }
    }
    this.recordProviderUpdateChecks(r, settings);
    if (!isLocalOwnerStockScope(r.scope) || !settings) return;
    if (settings.storageCleanup !== undefined) {
      const cleanedCleanup = sanitizeStorageCleanupSettings(settings.storageCleanup);
      if (cleanedCleanup) {
        r.storageCleanup = { ...(r.storageCleanup ?? {}), ...cleanedCleanup };
      }
    }
    const rawSources = stockRecord(settings.usageLimitSources);
    if (rawSources) {
      const nextSources: Record<string, StockRecord> = {};
      for (const [id, rawEntry] of Object.entries(rawSources)) {
        if (id === "__proto__" || id === "constructor" || id === "prototype" || !id.trim() || id.length > 128) continue;
        const entry = stockRecord(rawEntry);
        if (!entry || (entry.kind !== "cliproxy" && entry.kind !== "http")) continue;
        const cleanedUrl = typeof entry.url === "string" ? this.clean(r, entry.url.trim()) : undefined;
        if (typeof cleanedUrl !== "string" || !cleanedUrl) continue;
        const cleanedLabel = typeof entry.label === "string" && entry.label.trim()
          ? this.clean(r, entry.label.trim())
          : undefined;
        nextSources[id] = {
          kind: entry.kind,
          ...(typeof cleanedLabel === "string" && cleanedLabel ? { label: cleanedLabel } : {}),
          url: cleanedUrl,
          managementKey: "",
          enabled: typeof entry.enabled === "boolean" ? entry.enabled : true,
        };
      }
      r.usageLimitSources = nextSources;
    }
    const rawInstances = stockRecord(settings.providerInstances);
    if (rawInstances) {
      const allowed = allowedProviders ?? r.scope.allowedProviders;
      const nextUsageAccess: Record<string, "allowed" | "denied"> = { ...(r.providerUsageAccess ?? {}) };
      for (const [instanceId, rawCfg] of Object.entries(rawInstances)) {
        if (!isBuiltinLocalProviderId(instanceId)) continue;
        if (allowed && !allowed.includes(instanceId)) continue;
        const cfg = stockRecord(rawCfg);
        if (cfg?.usageAccess === "allowed" || cfg?.usageAccess === "denied") {
          nextUsageAccess[instanceId] = cfg.usageAccess;
        }
      }
      if (Object.keys(nextUsageAccess).length > 0) {
        r.providerUsageAccess = nextUsageAccess;
      }
    }
  }

  private sanitizeUsageWindow(r: Registration, raw: unknown): StockRecord | null {
    const win = stockRecord(raw);
    if (!win || typeof win.id !== "string" || !win.id.trim()) return null;
    if (typeof win.kind !== "string" || !USAGE_WINDOW_KINDS.has(win.kind)) return null;
    if (typeof win.label !== "string" || !win.label.trim()) return null;
    if (typeof win.usedPercent !== "number" || !Number.isFinite(win.usedPercent) ||
        win.usedPercent < 0 || win.usedPercent > 100) return null;
    const id = this.clean(r, win.id.trim());
    const label = this.clean(r, win.label.trim());
    if (typeof id !== "string" || !id || typeof label !== "string" || !label) return null;
    const out: StockRecord = { id, kind: win.kind, label, usedPercent: win.usedPercent };
    if (Array.isArray(win.modelIds)) {
      const modelIds = win.modelIds
        .map((m) => (typeof m === "string" && m.trim() ? this.clean(r, m.trim()) : undefined))
        .filter((m): m is string => typeof m === "string" && m.length > 0);
      out.modelIds = modelIds;
    }
    if (Array.isArray(win.providerIds)) {
      const providerIds = win.providerIds
        .map((p) => (typeof p === "string" && p.trim() ? this.clean(r, p.trim()) : undefined))
        .filter((p): p is string => typeof p === "string" && p.length > 0);
      out.providerIds = providerIds;
    }
    if (typeof win.resetsAt === "string" && win.resetsAt.trim()) {
      const resetsAt = this.clean(r, win.resetsAt.trim());
      if (typeof resetsAt === "string" && resetsAt) out.resetsAt = resetsAt;
    }
    if (typeof win.windowDurationMins === "number" && Number.isSafeInteger(win.windowDurationMins) &&
        win.windowDurationMins >= 0) {
      out.windowDurationMins = win.windowDurationMins;
    }
    return out;
  }

  private sanitizeUsageLimits(r: Registration, raw: unknown): StockRecord | null {
    const limits = stockRecord(raw);
    if (!limits || typeof limits.checkedAt !== "string" || !limits.checkedAt.trim() || !Array.isArray(limits.windows)) {
      return null;
    }
    const checkedAt = this.clean(r, limits.checkedAt.trim());
    if (typeof checkedAt !== "string" || !checkedAt) return null;
    const windows = limits.windows
      .map((entry) => this.sanitizeUsageWindow(r, entry))
      .filter((entry): entry is StockRecord => entry !== null);
    const out: StockRecord = { checkedAt, windows };
    if (typeof limits.zeroSpendCap === "boolean") out.zeroSpendCap = limits.zeroSpendCap;
    if (limits.needsUsageAccess === true) out.needsUsageAccess = true;
    const ext = stockRecord(limits.externalUsage);
    if (ext && typeof ext.label === "string" && ext.label.trim() && typeof ext.url === "string") {
      const safeLabel = this.clean(r, ext.label.trim());
      const safeUrl = sanitizeProviderAuthUrl(ext.url);
      const cleanedUrl = safeUrl ? this.clean(r, safeUrl) : undefined;
      if (typeof safeLabel === "string" && safeLabel && typeof cleanedUrl === "string" && cleanedUrl) {
        out.externalUsage = { label: safeLabel, url: cleanedUrl };
      }
    }
    const unavailable = stockRecord(limits.unavailable);
    if (unavailable && (unavailable.reason === "unsupported" || unavailable.reason === "probeFailed")) {
      const msg = typeof unavailable.message === "string" && unavailable.message.trim()
        ? this.clean(r, unavailable.message.trim())
        : undefined;
      out.unavailable = {
        reason: unavailable.reason,
        ...(typeof msg === "string" && msg ? { message: msg } : {}),
      };
    }
    // Deliberately omit resetCredits (provider.consumeResetCredit stays unavailable) and credentialFingerprint.
    return this.containsRegisteredSecret(r, out) ? null : out;
  }

  private sanitizeUsageLimitSourceSnapshots(r: Registration, rawSources: unknown): StockRecord[] {
    if (!isLocalOwnerStockScope(r.scope) || !Array.isArray(rawSources)) return [];
    const projected: StockRecord[] = [];
    for (const rawSource of rawSources) {
      const src = stockRecord(rawSource);
      if (!src || (src.kind !== "cliproxy" && src.kind !== "http")) continue;
      const id = typeof src.id === "string" && src.id.trim() ? this.clean(r, src.id.trim()) : undefined;
      const label = typeof src.label === "string" && src.label.trim() ? this.clean(r, src.label.trim()) : undefined;
      const checkedAt = typeof src.checkedAt === "string" && src.checkedAt.trim() ? this.clean(r, src.checkedAt.trim()) : undefined;
      if (typeof id !== "string" || !id || typeof label !== "string" || !label || typeof checkedAt !== "string" || !checkedAt) {
        continue;
      }
      const accounts: StockRecord[] = [];
      if (Array.isArray(src.accounts)) {
        for (const rawAcct of src.accounts) {
          const acct = stockRecord(rawAcct);
          if (!acct) continue;
          const acctId = typeof acct.id === "string" && acct.id.trim() ? this.clean(r, acct.id.trim()) : undefined;
          const driver = typeof acct.driver === "string" && acct.driver.trim() ? this.clean(r, acct.driver.trim()) : undefined;
          const usageLimits = this.sanitizeUsageLimits(r, acct.usageLimits);
          if (typeof acctId !== "string" || !acctId || typeof driver !== "string" || !driver || !usageLimits) continue;
          const row: StockRecord = { id: acctId, driver, usageLimits };
          if (typeof acct.email === "string" && acct.email.trim()) {
            const email = this.clean(r, acct.email.trim());
            if (typeof email === "string" && email) row.email = email;
          }
          if (typeof acct.plan === "string" && acct.plan.trim()) {
            const plan = this.clean(r, acct.plan.trim());
            if (typeof plan === "string" && plan) row.plan = plan;
          }
          if (Array.isArray(acct.models)) {
            row.models = acct.models
              .map((m) => (typeof m === "string" && m.trim() ? this.clean(r, m.trim()) : undefined))
              .filter((m): m is string => typeof m === "string" && m.length > 0);
          }
          accounts.push(row);
        }
      }
      const out: StockRecord = { id, kind: src.kind, label, checkedAt, accounts };
      if (typeof src.origin === "string" && src.origin.trim()) {
        const originVal = this.clean(r, src.origin.trim());
        if (typeof originVal === "string" && originVal) out.origin = originVal;
      }
      if (typeof src.endpoint === "string" && src.endpoint.trim()) {
        const endpointVal = this.clean(r, src.endpoint.trim());
        if (typeof endpointVal === "string" && endpointVal) out.endpoint = endpointVal;
      }
      if (typeof src.error === "string" && src.error.trim()) {
        const errVal = this.clean(r, src.error.trim());
        if (typeof errVal === "string" && errVal) out.error = errVal;
      }
      if (Array.isArray(src.unreadProviders)) {
        out.unreadProviders = src.unreadProviders
          .map((p) => (typeof p === "string" && p.trim() ? this.clean(r, p.trim()) : undefined))
          .filter((p): p is string => typeof p === "string" && p.length > 0);
      }
      if (Array.isArray(src.quotaAccounts)) {
        const quotaAccounts: StockRecord[] = [];
        for (const rawQuota of src.quotaAccounts) {
          const qa = stockRecord(rawQuota);
          if (!qa || !Array.isArray(qa.windows)) continue;
          const qaId = typeof qa.id === "string" && qa.id.trim() ? this.clean(r, qa.id.trim()) : undefined;
          const qaLabel = typeof qa.label === "string" && qa.label.trim() ? this.clean(r, qa.label.trim()) : undefined;
          if (typeof qaId !== "string" || !qaId || typeof qaLabel !== "string" || !qaLabel) continue;
          const qaWindows = qa.windows
            .map((w) => this.sanitizeUsageWindow(r, w))
            .filter((w): w is StockRecord => w !== null)
            .map((w) => ({
              id: w.id,
              kind: w.kind,
              label: w.label,
              usedPercent: w.usedPercent,
              ...(w.resetsAt !== undefined ? { resetsAt: w.resetsAt } : {}),
            }));
          const qaRow: StockRecord = { id: qaId, label: qaLabel, windows: qaWindows };
          if (typeof qa.providerInstanceId === "string" && qa.providerInstanceId.trim()) {
            const pid = this.clean(r, qa.providerInstanceId.trim());
            if (typeof pid === "string" && pid) qaRow.providerInstanceId = pid;
          }
          quotaAccounts.push(qaRow);
        }
        out.quotaAccounts = quotaAccounts;
      }
      if (!this.containsRegisteredSecret(r, out)) projected.push(out);
    }
    return projected;
  }

  private sanitizeHostPressure(r: Registration, raw: unknown): StockRecord | null {
    if (!isLocalOwnerStockScope(r.scope)) return null;
    const pressure = stockRecord(raw);
    if (!pressure) return null;
    if (
      typeof pressure.memory !== "string" || !HOST_PRESSURE_LEVELS.has(pressure.memory) ||
      typeof pressure.cpu !== "string" || !HOST_PRESSURE_LEVELS.has(pressure.cpu) ||
      typeof pressure.io !== "string" || !HOST_PRESSURE_LEVELS.has(pressure.io) ||
      typeof pressure.disk !== "string" || !HOST_PRESSURE_LEVELS.has(pressure.disk)
    ) {
      return null;
    }
    const diskFreeBytes =
      pressure.diskFreeBytes === null
        ? null
        : typeof pressure.diskFreeBytes === "number" && Number.isSafeInteger(pressure.diskFreeBytes) && pressure.diskFreeBytes >= 0
          ? pressure.diskFreeBytes
          : undefined;
    if (diskFreeBytes === undefined || !Array.isArray(pressure.heaviestAgents)) return null;
    const heaviestAgents: StockRecord[] = [];
    for (const rawAgent of pressure.heaviestAgents) {
      const agent = stockRecord(rawAgent);
      if (!agent || typeof agent.agent !== "string" || !agent.agent.trim()) continue;
      if (typeof agent.memoryBytes !== "number" || !Number.isSafeInteger(agent.memoryBytes) || agent.memoryBytes < 0) continue;
      if (agent.cpuCores !== null && (typeof agent.cpuCores !== "number" || !Number.isFinite(agent.cpuCores))) continue;
      const agentName = this.clean(r, agent.agent.trim());
      if (typeof agentName !== "string" || !agentName) continue;
      const threadId =
        !isHostScopedStockBinding(r.scope) &&
        typeof agent.threadId === "string" &&
        agent.threadId === r.scope.threadId
          ? agent.threadId
          : null;
      heaviestAgents.push({
        threadId,
        agent: agentName,
        memoryBytes: agent.memoryBytes,
        cpuCores: agent.cpuCores,
      });
    }
    const out: StockRecord = {
      memory: pressure.memory,
      cpu: pressure.cpu,
      io: pressure.io,
      disk: pressure.disk,
      diskFreeBytes,
      heaviestAgents,
    };
    const rawSevereSince = stockRecord(pressure.severeSince);
    if (rawSevereSince) {
      const severeSince: StockRecord = {};
      for (const key of ["memory", "disk", "cpu", "io"] as const) {
        const val = rawSevereSince[key];
        if (typeof val === "number" && Number.isSafeInteger(val) && val >= 0) {
          severeSince[key] = val;
        }
      }
      out.severeSince = severeSince;
    }
    return this.containsRegisteredSecret(r, out) ? null : out;
  }

  private recordObservedDescendant(r: Registration, pid: unknown, startTimeMs: unknown): void {
    if (
      typeof pid !== "number" || !Number.isSafeInteger(pid) || pid < 2 || pid > 2_147_483_647 ||
      typeof startTimeMs !== "number" || !Number.isSafeInteger(startTimeMs) || startTimeMs < 0
    ) {
      return;
    }
    if (r.observedServerPid !== null && pid === r.observedServerPid) return;
    if (r.observedDescendantProcesses.size >= MAX_OBSERVED_DESCENDANTS && !r.observedDescendantProcesses.has(pid)) {
      r.observedDescendantProcesses.delete(r.observedDescendantProcesses.keys().next().value!);
    }
    r.observedDescendantProcesses.set(pid, startTimeMs);
  }

  private recordProcessDiagnosticsDescendants(r: Registration, raw: StockRecord): void {
    const serverPid = raw.serverPid;
    if (typeof serverPid === "number" && Number.isSafeInteger(serverPid) && serverPid >= 1) {
      r.observedServerPid = serverPid;
      r.observedDescendantProcesses.delete(serverPid);
    }
    if (!Array.isArray(raw.processes)) return;
    for (const entry of raw.processes) {
      const proc = stockRecord(entry);
      if (!proc) continue;
      if (proc.pid === r.observedServerPid || proc.pid === serverPid) continue;
      if (typeof proc.depth !== "number" || !Number.isSafeInteger(proc.depth) || proc.depth < 1) continue;
      this.recordObservedDescendant(r, proc.pid, proc.startTimeMs);
    }
  }

  private recordResourceTelemetryDescendants(r: Registration, raw: StockRecord): void {
    if (!Array.isArray(raw.processes)) return;
    for (const entry of raw.processes) {
      const proc = stockRecord(entry);
      const identity = stockRecord(proc?.identity);
      const pid = identity?.pid;
      const startTimeMs = identity?.startTimeMs;
      if (!proc || !identity) continue;
      if (proc.category === "server") {
        if (typeof pid === "number" && Number.isSafeInteger(pid) && pid >= 1) {
          r.observedServerPid = pid;
          r.observedDescendantProcesses.delete(pid);
        }
        continue;
      }
      if (typeof proc.category === "string" && SIGNALABLE_TELEMETRY_CATEGORIES.has(proc.category)) {
        this.recordObservedDescendant(r, pid, startTimeMs);
      }
    }
  }

  private sanitizeProcessCommandEntries(r: Registration, rawList: unknown): StockRecord[] {
    if (!Array.isArray(rawList)) return [];
    const out: StockRecord[] = [];
    for (const entry of rawList) {
      const orig = stockRecord(entry);
      if (!orig) continue;
      const cleaned = stockRecord(this.clean(r, orig));
      if (!cleaned) continue;
      if (typeof orig.command === "string" && typeof cleaned.command !== "string") {
        cleaned.command = "[redacted]";
      }
      if (typeof orig.name === "string" && typeof cleaned.name !== "string") {
        cleaned.name = "";
      }
      if (!this.containsRegisteredSecret(r, cleaned)) out.push(cleaned);
    }
    return out;
  }

  private sanitizeProcessDiagnostics(r: Registration, raw: unknown): StockRecord | null {
    const obj = stockRecord(raw);
    if (!obj || typeof obj.serverPid !== "number" || !Array.isArray(obj.processes)) return null;
    this.recordProcessDiagnosticsDescendants(r, obj);
    const cleaned = stockRecord(this.clean(r, { ...obj, processes: [] }));
    if (!cleaned) return null;
    cleaned.processes = this.sanitizeProcessCommandEntries(r, obj.processes);
    return this.containsRegisteredSecret(r, cleaned) ? null : cleaned;
  }

  private sanitizeResourceTelemetrySnapshot(r: Registration, raw: unknown): StockRecord | null {
    const obj = stockRecord(raw);
    if (!obj || !Array.isArray(obj.processes)) return null;
    this.recordResourceTelemetryDescendants(r, obj);
    const cleaned = stockRecord(this.clean(r, { ...obj, processes: [] }));
    if (!cleaned) return null;
    cleaned.processes = this.sanitizeProcessCommandEntries(r, obj.processes);
    return this.containsRegisteredSecret(r, cleaned) ? null : cleaned;
  }

  private sanitizeProcessOrTelemetryHistory(r: Registration, raw: unknown): StockRecord | null {
    const obj = stockRecord(raw);
    if (!obj || !Array.isArray(obj.topProcesses)) return null;
    const cleaned = stockRecord(this.clean(r, { ...obj, topProcesses: [] }));
    if (!cleaned) return null;
    cleaned.topProcesses = this.sanitizeProcessCommandEntries(r, obj.topProcesses);
    return this.containsRegisteredSecret(r, cleaned) ? null : cleaned;
  }

  private sanitizeUsageSummary(r: Registration, raw: unknown): StockRecord | null {
    const obj = stockRecord(raw);
    if (!obj) return null;
    const cleaned = stockRecord(this.clean(r, obj));
    if (!cleaned) return null;
    if (Array.isArray(cleaned.accessRequests)) {
      const allowed = r.scope.allowedProviders;
      cleaned.accessRequests = cleaned.accessRequests.filter((entry) => {
        const req = stockRecord(entry);
        const id = typeof req?.instanceId === "string" ? req.instanceId : "";
        return isBuiltinLocalProviderId(id) && (!allowed || allowed.includes(id));
      });
    }
    return this.containsRegisteredSecret(r, cleaned) ? null : cleaned;
  }

  private sanitizeStorageCleanupReport(r: Registration, raw: unknown): StockRecord | null {
    const obj = stockRecord(raw);
    if (
      !obj ||
      (obj.trigger !== "automatic" && obj.trigger !== "manual") ||
      typeof obj.startedAt !== "string" ||
      typeof obj.finishedAt !== "string" ||
      !Array.isArray(obj.entries) ||
      !stockRecord(obj.counts)
    ) {
      return null;
    }
    const normalizedEntries = obj.entries.flatMap((rawEntry) => {
      const entry = stockRecord(rawEntry);
      if (!entry) return [];
      const threadId =
        !isHostScopedStockBinding(r.scope) &&
        typeof entry.threadId === "string" &&
        entry.threadId === r.scope.threadId
          ? entry.threadId
          : null;
      return [{ ...entry, threadId }];
    });
    const cleaned = stockRecord(this.clean(r, { ...obj, entries: normalizedEntries }));
    if (!cleaned || !Array.isArray(cleaned.entries)) return null;
    return this.containsRegisteredSecret(r, cleaned) ? null : cleaned;
  }

  private sanitizeDatabaseStorageStatus(r: Registration, raw: unknown): StockRecord | null {
    const obj = stockRecord(raw);
    if (
      !obj ||
      typeof obj.databaseBytes !== "number" || !Number.isFinite(obj.databaseBytes) ||
      typeof obj.reclaimableBytes !== "number" || !Number.isFinite(obj.reclaimableBytes) ||
      typeof obj.incrementalVacuumEnabled !== "boolean" ||
      typeof obj.compactCommand !== "string"
    ) {
      return null;
    }
    const cleanedCommand = this.clean(r, obj.compactCommand);
    const out: StockRecord = {
      databaseBytes: obj.databaseBytes,
      reclaimableBytes: obj.reclaimableBytes,
      incrementalVacuumEnabled: obj.incrementalVacuumEnabled,
      compactCommand: typeof cleanedCommand === "string" ? cleanedCommand : "",
    };
    if (typeof obj.canReclaim === "boolean") out.canReclaim = obj.canReclaim;
    if (typeof obj.reclaimFailure === "string") {
      const failure = this.clean(r, obj.reclaimFailure);
      if (typeof failure === "string") out.reclaimFailure = failure;
    }
    return this.containsRegisteredSecret(r, out) ? null : out;
  }

  private async providerSetupRequest(
    r: Registration, id: string, socket: ActiveSocket, requestKey: string, requestId: RpcWireId,
    method: string, rawPayload: unknown, disposition: "local_owner_write" | "local_owner_stream",
  ): Promise<void> {
    const port = this.options.providerSetup;
    const stream = disposition === "local_owner_stream";
    const input = stockProviderSetupInput(method, rawPayload);
    if (!port || !input || !this.providerSetupAdmitted(r) ||
        (stream ? !isStockProviderSetupStream(input.method) || stockDisposition("subscription", method) !== "local_owner_stream"
          : !isStockProviderSetupWrite(input.method)) ||
        socket.setup.size >= MAX_PROVIDER_SETUP_REQUESTS || socket.setup.has(requestKey) || socket.requests.has(requestKey)) {
      return this.failedRpc(r, id, requestId, method, !port || !this.providerSetupAdmitted(r) ? "unavailable" : "invalid_input");
    }
    const entry: ProviderSetupRequest = { stop: new AbortController(), pendingAcks: 0 };
    socket.setup.set(requestKey, entry);
    const signal = AbortSignal.any([
      r.stop.signal, entry.stop.signal, ...(stream ? [] : [AbortSignal.timeout(PROVIDER_SETUP_DEADLINE)]),
    ]);
    const live = () => !signal.aborted && this.current(r) && r.sockets.get(id) === socket && socket.setup.get(requestKey) === entry;
    // Write authority, the local owner binding and the provider allowlist are re-read around every await.
    const authorized = async () => {
      if (!live() || !this.providerSetupAdmitted(r)) return reject();
      const access = await this.authorizeSettings(r, true, AbortSignal.any([signal, AbortSignal.timeout(DEADLINE)]));
      if (!live() || !this.providerSetupAdmitted(r) || !access.allowedProviders.includes(input.provider) ||
          !stockAllowedProviderDrivers(access.allowedProviders).includes(input.provider)) return reject();
      return access;
    };
    const scrub = (text: string) => {
      const cleaned = this.clean(r, text);
      return typeof cleaned === "string" ? cleaned : null;
    };
    const project = (raw: unknown, allowedProviders: readonly string[]): {
      readonly value: StockRecord | null; readonly leaked: boolean;
    } => {
      let out: StockRecord | null;
      if (input.method === "server.updateProvider") {
        const providers = stockRecord(raw)?.providers;
        out = Array.isArray(providers) ? { providers: this.sanitizeProviders(r, providers, allowedProviders) } : null;
      } else {
        out = input.method.startsWith("provider.install.")
          ? sanitizeStockProviderInstallState(raw, input.provider, scrub)
          : sanitizeStockProviderAuthState(raw, input.provider, scrub);
      }
      if (!out) return { value: null, leaked: false };
      if (this.containsRegisteredSecret(r, out)) return { value: null, leaked: true };
      return { value: out, leaked: false };
    };
    const fail = (reason: StockDenialReason = "write_failed") => {
      if (socket.setup.get(requestKey) !== entry) return;
      socket.setup.delete(requestKey);
      entry.stop.abort();
      if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, method, reason);
    };
    try {
      await authorized();
      if (isStockProviderSetupWrite(input.method)) {
        if (!this.rememberSubmittedProviderCredentials(r, input)) return reject();
        const raw = await port.call(r.context, r.scope, input as StockProviderSetupInput<StockProviderSetupWrite>, signal);
        const access = await authorized();
        const projected = project(raw, access.allowedProviders);
        if (!projected.value || !live()) {
          fail(projected.leaked ? "filtered_output" : "write_failed");
          return;
        }
        socket.setup.delete(requestKey);
        this.finishRpc(r, id, requestId, projected.value);
        return;
      }
      // Each state replaces the last, so an unread one is dropped rather than queued.
      let latest: { readonly raw: unknown } | undefined;
      let pumping = false;
      const pump = async () => {
        if (pumping) return;
        pumping = true;
        try {
          while (latest && live() && entry.pendingAcks < MAX_PENDING_ACKS) {
            const { raw } = latest;
            latest = undefined;
            const access = await authorized();
            const projected = project(raw, access.allowedProviders);
            if (projected.leaked) {
              fail("filtered_output");
              return;
            }
            if (!projected.value) continue;
            entry.pendingAcks++;
            this.emit(r, { id, kind: "message", frame: JSON.stringify({ _tag: "Chunk", requestId, values: [projected.value] }) });
          }
        } catch {
          fail("unauthorized");
        } finally {
          pumping = false;
        }
      };
      entry.flush = () => { void pump(); };
      const unsubscribe = await port.subscribe(
        r.context, r.scope, input as StockProviderSetupInput<StockProviderSetupStream>, {
          onItem: (raw) => {
            if (!live()) return;
            latest = { raw };
            void pump();
          },
          onEnd: () => fail("engine_error"),
        }, signal,
      );
      const stop = () => { try { unsubscribe(); } catch { /* The owner session is already gone. */ } };
      if (signal.aborted) stop();
      else signal.addEventListener("abort", stop, { once: true });
      await authorized();
    } catch {
      fail("write_failed");
    }
  }

  /**
   * Devices and peers a call names must be ones the engine itself last listed to this
   * registration: a device of the local host, or a peer environment from the owner's links, names
   * or move options. A never-listed id is refused before any engine call.
   */
  private localOwnerMembership(r: Registration, method: string, payload: StockRecord): boolean {
    switch (method) {
      case "device.detail":
      case "device.open":
      case "device.shutdown":
      case "device.action":
        return typeof payload.deviceId === "string" && r.observedDevices.has(payload.deviceId);
      case "device.close":
        return payload.deviceId === undefined ||
          (typeof payload.deviceId === "string" &&
            (r.observedDeviceSessions.has(payload.deviceId) || r.observedDevices.has(payload.deviceId)));
      case "threadHandoff.start":
      case "peerLinks.unlink":
        return typeof payload.environmentId === "string" && r.observedPeerEnvironments.has(payload.environmentId);
      case "peerLinks.answerRequest": {
        const answer = stockRecord(payload.answer);
        return answer?.type !== "use-existing" ||
          (typeof answer.environmentId === "string" && r.observedPeerEnvironments.has(answer.environmentId));
      }
      default:
        return true;
    }
  }

  private observePeerEnvironments(r: Registration, value: unknown, key: "links" | "options"): void {
    const rows = stockRecord(value)?.[key];
    if (!Array.isArray(rows)) return;
    for (const row of rows) {
      const environmentId = stockRecord(row)?.environmentId;
      if (typeof environmentId !== "string") continue;
      if (r.observedPeerEnvironments.size >= MAX_OBSERVED_PEER_ENVIRONMENTS && !r.observedPeerEnvironments.has(environmentId)) {
        return;
      }
      r.observedPeerEnvironments.add(environmentId);
    }
  }

  /**
   * Projects a device service state and records the devices and sessions it names. The hub path is
   * this registration's own proxy path, so the renderer never learns the engine's hub address.
   */
  private deviceState(r: Registration, raw: unknown): StockRecord | null {
    const state = scopedDeviceServiceState(raw, r.scope, (value) => this.clean(r, value));
    if (!state) return null;
    r.observedDevices = new Set([...state.observed.devices].slice(0, MAX_OBSERVED_DEVICES));
    r.observedDeviceSessions = new Set([...state.observed.sessions].slice(0, MAX_OBSERVED_DEVICES));
    return { ...state.value, hubBasePath: STOCK_DEVICE_HUB_PREFIX + r.deviceHubKey };
  }

  /**
   * Peer link listing, linking, unlinking and link request answers, run by Desktop main on the
   * owner's own engine session with the access scopes. Settings authority is read before and after
   * the call, the socket must be the one that asked, and a pairing code is registered as a secret
   * before it leaves, so an echo anywhere in the reply fails closed.
   */
  private async peerLinkRequest(
    r: Registration, id: string, socket: ActiveSocket, requestKey: string, requestId: RpcWireId,
    method: string, rawPayload: unknown,
  ): Promise<void> {
    const port = this.options.peerLinks;
    if (!port || !this.peerLinksAdmitted(r) || !PEER_LINK_PORT_METHODS.has(method)) {
      return this.failedRpc(r, id, requestId, method, "unavailable");
    }
    const payload = scopedRpcInput(method, rawPayload, r.scope, (attachment) => r.attachments.has(attachment));
    if (!payload || !this.localOwnerMembership(r, method, payload) ||
        socket.setup.size >= MAX_PROVIDER_SETUP_REQUESTS || socket.setup.has(requestKey) || socket.requests.has(requestKey)) {
      return this.failedRpc(r, id, requestId, method, "invalid_input");
    }
    if (isHostScopedStockBinding(r.scope) && !HOST_SCOPED_ENGINE_RPC_METHODS.has(method)) {
      return this.failedRpc(r, id, requestId, method, "unavailable");
    }
    const answer = stockRecord(payload.answer);
    const secrets = [payload.pairingCode, answer?.pairingCode].filter((value): value is string => typeof value === "string");
    if (!this.rememberSecretValues(r, secrets)) return this.failedRpc(r, id, requestId, method, "invalid_input");
    const entry: ProviderSetupRequest = { stop: new AbortController(), pendingAcks: 0 };
    socket.setup.set(requestKey, entry);
    const signal = AbortSignal.any([r.stop.signal, entry.stop.signal, AbortSignal.timeout(PROVIDER_SETUP_DEADLINE)]);
    const live = () => !signal.aborted && this.current(r) && r.sockets.get(id) === socket && socket.setup.get(requestKey) === entry;
    const write = stockDisposition("rpc", method) === "local_owner_write";
    const authorized = async () => {
      if (!live() || !this.peerLinksAdmitted(r)) return reject();
      await this.authorizeSettings(r, write, AbortSignal.any([signal, AbortSignal.timeout(DEADLINE)]));
      if (!live() || !this.peerLinksAdmitted(r)) return reject();
    };
    const fail = (reason: StockDenialReason) => {
      if (socket.setup.get(requestKey) !== entry) return;
      socket.setup.delete(requestKey);
      entry.stop.abort();
      if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, method, reason);
    };
    try {
      await authorized();
    } catch {
      return fail("unauthorized");
    }
    let raw: unknown;
    try {
      raw = await port.call(
        r.context, r.scope, { method: method as StockPeerLinkPortMethod, payload }, signal,
        () => live() && this.peerLinksAdmitted(r),
      );
    } catch {
      return fail("write_failed");
    }
    try {
      await authorized();
    } catch {
      return fail("unauthorized");
    }
    if (this.containsRegisteredSecret(r, raw)) return fail("filtered_output");
    const clean = (value: unknown) => this.clean(r, value);
    let value: unknown;
    switch (method) {
      case "peerLinks.list":
        value = scopedPeerLinkList(raw, clean);
        if (value) this.observePeerEnvironments(r, value, "links");
        break;
      case "peerLinks.link":
        value = scopedPeerLink(raw, clean);
        if (value) this.observePeerEnvironments(r, { links: [value] }, "links");
        break;
      case "peerLinks.unlink":
        value = scopedPeerLinkRemoveResult(raw);
        if (stockRecord(value)?.removed === true) r.observedPeerEnvironments.delete(payload.environmentId as string);
        break;
      default:
        value = undefined;
    }
    if (value === null || (value !== undefined && this.containsRegisteredSecret(r, value))) return fail("filtered_output");
    if (!live()) return;
    socket.setup.delete(requestKey);
    this.finishRpc(r, id, requestId, value);
  }

  /**
   * Whether this registration is the Desktop local owner's own session: the owner port exists only
   * there, so a relayed session, a viewer or a read-only binding fails every clause.
   */
  private ownerSessionAdmitted(r: Registration): boolean {
    return Boolean(this.options.ownerRpc) && this.providerSetupAdmitted(r);
  }

  /** Whether a connector sign-in notice on the bound thread is offered to this registration. */
  private ownerConnectorSignIn(r: Registration): boolean {
    return this.ownerRpcAdmitted(r, "provider.mcpSignIn.start");
  }

  /**
   * Whether this registration may make an owner write that is not provider setup: the owner port
   * is configured, provider setup is admitted, and the binding is the kind the method needs (the
   * admitted host binding for environment-wide calls, the owner's project binding for project
   * settings, and the project binding with a bound thread otherwise).
   */
  private ownerRpcAdmitted(r: Registration, method: string): boolean {
    return Boolean(this.options.ownerRpc) && this.providerSetupAdmitted(r) &&
      isStockOwnerRpcWrite(method) && stockOwnerRpcBindingAdmits(method, r.scope);
  }

  /**
   * Issue tracker connections, source control sign-in, MCP sign-in, agent MCP configs and ACP
   * registry writes, run by Desktop main on the owner's own engine session. Settings authority and
   * the method's allowlist are re-read before and after the call, the socket must be the one that
   * asked, and a submitted token, code, address or header is registered as a secret before it
   * leaves, so an echo anywhere in the reply fails closed. Diagnostics name the method and a
   * reason code only, never the payload.
   */
  private async ownerSettingsRequest(
    r: Registration, id: string, socket: ActiveSocket, requestKey: string, requestId: RpcWireId,
    method: string, rawPayload: unknown,
  ): Promise<void> {
    const port = this.options.ownerRpc;
    if (!port || !this.ownerRpcAdmitted(r, method)) return this.failedRpc(r, id, requestId, method, "unavailable");
    const input = stockOwnerRpcInput(method, rawPayload, r.scope);
    if (!input || stockDisposition("rpc", input.method) !== "local_owner_write" ||
        socket.setup.size >= MAX_PROVIDER_SETUP_REQUESTS || socket.setup.has(requestKey) || socket.requests.has(requestKey)) {
      return this.failedRpc(r, id, requestId, method, "invalid_input");
    }
    // A connector sign-in names a provider session whose notice this binding already received.
    if ((input.method === "provider.mcpSignIn.start" || input.method === "provider.mcpSignIn.complete") &&
        !r.mcpSignInProviderThreads.has(String(input.payload.providerThreadId))) {
      return this.failedRpc(r, id, requestId, method, "invalid_input");
    }
    if (!this.rememberSecretValues(r, input.secrets)) return this.failedRpc(r, id, requestId, method, "invalid_input");
    const entry: ProviderSetupRequest = { stop: new AbortController(), pendingAcks: 0 };
    socket.setup.set(requestKey, entry);
    // A device sign-in waits on the user and an ACP install downloads an agent, so the call runs
    // on its own signal and deadline.
    const signal = AbortSignal.any([r.stop.signal, entry.stop.signal, AbortSignal.timeout(PROVIDER_SETUP_DEADLINE)]);
    const live = () => !signal.aborted && this.current(r) && r.sockets.get(id) === socket && socket.setup.get(requestKey) === entry;
    const authorized = async () => {
      if (!live() || !this.ownerRpcAdmitted(r, method)) return reject();
      const access = await this.authorizeSettings(r, true, AbortSignal.any([signal, AbortSignal.timeout(DEADLINE)]));
      if (!live() || !this.ownerRpcAdmitted(r, method) || !stockOwnerRpcAdmits(input, access)) return reject();
    };
    const fail = (reason: StockDenialReason) => {
      if (socket.setup.get(requestKey) !== entry) return;
      socket.setup.delete(requestKey);
      entry.stop.abort();
      if (r.sockets.get(id) === socket) this.failedRpc(r, id, requestId, method, reason);
    };
    try {
      await authorized();
    } catch {
      return fail("unauthorized");
    }
    let raw: unknown;
    try {
      raw = await port.call(r.context, r.scope, input, signal, () => live() && this.ownerRpcAdmitted(r, method));
    } catch {
      return fail("write_failed");
    }
    try {
      await authorized();
    } catch {
      return fail("unauthorized");
    }
    if (this.containsRegisteredSecret(r, raw)) return fail("filtered_output");
    const result = stockOwnerRpcResult(input, raw);
    if (!result.ok || (result.value !== undefined && this.containsRegisteredSecret(r, result.value))) {
      return fail("filtered_output");
    }
    let value: unknown = result.value;
    if (input.method === "issueTrackers.connect") {
      value = scopedIssueTrackerConnection(result.value, r.scope, (item) => this.clean(r, item)) ?? undefined;
      if (value === undefined || this.containsRegisteredSecret(r, value)) return fail("filtered_output");
    } else if (value !== undefined && !input.method.startsWith("issueTrackers.") && !input.method.startsWith("sourceControl.") &&
        input.method !== "mcpGateway.signIn.start" && input.method !== "provider.mcpSignIn.start") {
      // A sign-in page carries its own loopback return address, which the cleaner would strip; it is
      // rebuilt as https above. Every other MCP and ACP reply also passes the seat's cleaner
      // unchanged or fails.
      const cleaned = this.clean(r, value);
      if (JSON.stringify(cleaned) !== JSON.stringify(value)) return fail("filtered_output");
      value = cleaned;
    }
    if (!live()) return;
    socket.setup.delete(requestKey);
    this.finishRpc(r, id, requestId, value);
  }

  private keybindingsResult(current: readonly StockKeybinding[]): StockRecord {
    return this.options.keybindings?.result(current) ?? { keybindings: [], keybindingsOverridesOnly: true, issues: [] };
  }

  private capabilities(r: Registration, raw: unknown): StockRecord {
    const capabilities = stockRecord(raw);
    const localOwner = isLocalOwnerStockScope(r.scope);
    const localDiagnosticsCaps = localOwner
      ? Object.fromEntries(
          LOCAL_OWNER_DIAGNOSTICS_CAPABILITIES
            .filter((cap) => capabilities?.[cap] === true)
            .map((cap) => [cap, true] as const),
        )
      : {};
    // Linking is the owner's own. Client pairing, hosted approval and linked thread reads stay closed.
    const peerLinkCaps = this.peerLinksAdmitted(r) && capabilities?.peerLinks === true
      ? Object.fromEntries(
          ["peerLinks", "linkFence", "threadImport", "peerLinkPairingCodes"]
            .filter((cap) => capabilities?.[cap] === true)
            .map((cap) => [cap, true] as const),
        )
      : {};
    if (isHostScopedStockBinding(r.scope)) {
      return {
        ...(capabilities?.modelCatalogRefresh === true ? { modelCatalogRefresh: true } : {}),
        ...localDiagnosticsCaps,
        ...peerLinkCaps,
      };
    }
    const maxUploadBytes = stockRecord(capabilities?.fileAttachments)?.maxUploadBytes;
    const canWrite = r.scope.canWrite === true && r.scope.role !== "viewer";
    return {
      ...(capabilities?.threadStop === true ? { threadStop: true } : {}),
      ...(capabilities?.modelCatalogRefresh === true ? { modelCatalogRefresh: true } : {}),
      ...(canWrite && capabilities?.threadPinning === true ? { threadPinning: true } : {}),
      ...(canWrite && capabilities?.threadAutoSettleOptOut === true ? { threadAutoSettleOptOut: true } : {}),
      ...(r.scope.canWrite ? { attachmentUploads: true } : {}),
      ...(r.scope.canWrite && typeof maxUploadBytes === "number" && Number.isSafeInteger(maxUploadBytes) && maxUploadBytes > 0
        ? { fileAttachments: { maxUploadBytes: Math.min(maxUploadBytes, MAX_UPLOAD_BYTES) } } : {}),
      ...(localOwner && capabilities?.pullRequests === true ? { pullRequests: true } : {}),
      ...(localOwner && capabilities?.pullRequestChecks === true ? { pullRequestChecks: true } : {}),
      ...(localOwner && capabilities?.threadPullRequests === true ? { threadPullRequests: true } : {}),
      ...(localOwner && r.scope.canWrite && capabilities?.threadPullRequestWatch === true
        ? { threadPullRequestWatch: true } : {}),
      ...(localOwner && capabilities?.linkedThreadRefreshes === true ? { linkedThreadRefreshes: true } : {}),
      ...(localOwner && capabilities?.issues === true ? { issues: true } : {}),
      ...(localOwner && canWrite && capabilities?.threadPullRequestLinking === true
        ? { threadPullRequestLinking: true } : {}),
      ...(localOwner && canWrite && capabilities?.pullRequestStackActions === true
        ? { pullRequestStackActions: true } : {}),
      ...(this.previewAdmitted(r) && capabilities?.serverBrowser === true ? { serverBrowser: true } : {}),
      ...(localOwner && capabilities?.shellThreadFamilies === true ? { shellThreadFamilies: true } : {}),
      ...(localOwner && r.scope.canWrite && capabilities?.oneTimeSchedules === true ? { oneTimeSchedules: true } : {}),
      ...(localOwner && r.scope.canWrite && capabilities?.scheduledTaskThreadModes === true
        ? { scheduledTaskThreadModes: true } : {}),
      ...localDiagnosticsCaps,
      ...peerLinkCaps,
    };
  }

  private settings(r: Registration, providerIds: readonly string[] = []): StockRecord {
    const providers = isHostScopedStockBinding(r.scope)
      ? {}
      : Object.fromEntries(Object.entries(r.providerOverrides ?? {}).filter(([id]) => providerIds.includes(id)));
    const localOwner = isLocalOwnerStockScope(r.scope);
    const allowedForUsage = providerIds.length > 0 ? providerIds : (r.scope.allowedProviders ?? []);
    const providerInstances = localOwner && r.providerUsageAccess
      ? Object.fromEntries(
          Object.entries(r.providerUsageAccess)
            .filter(([id]) => isBuiltinLocalProviderId(id) && (allowedForUsage.length === 0 || allowedForUsage.includes(id)))
            .map(([id, usageAccess]) => [id, { driver: id, usageAccess }]),
        )
      : {};
    return {
      defaultRuntimeMode: r.scope.runtimeCeiling ?? "approval-required",
      enableAgentBrowserAccess: this.previewAdmitted(r) && r.agentBrowserAccessEnabled, enablePreviewTunnel: false,
      // Only the local owner sees the engine's real flag. Everyone else is told checks are off.
      enableProviderUpdateChecks: this.providerSetupAdmitted(r) && r.providerUpdateChecks,
      // Thread groups are a seat's own thread metadata. Workflows are host-wide: only the admitted
      // local owner host scope sees the engine's switch, so a seat never offers /workflows.
      threadGroupsEnabled: !isHostScopedStockBinding(r.scope) && r.threadGroupsEnabled,
      workflowsEnabled: isAdmittedHostScopedStockBinding(r.scope) && r.workflowsEnabled,
      // The Labs MCP gateway and the environment's servers exist only for the admitted local owner
      // host binding; every other binding gets neither key, so the stock Tools page stays empty.
      ...(this.mcpSettingsAdmitted(r) ? { mcpGatewayEnabled: r.mcpGatewayEnabled, mcpServers: r.mcpServers ?? {} } : {}),
      // Devices and linked environments are the local owner's own; everyone else sees them off.
      enableDeviceSupport: this.providerSetupAdmitted(r) && r.deviceSupportEnabled,
      enableAgentDeviceAccess: this.providerSetupAdmitted(r) && r.agentDeviceAccessEnabled,
      deviceOnboardingCompleted: this.providerSetupAdmitted(r) && r.deviceOnboardingCompleted,
      linkedEnvironmentsEnabled: this.peerLinksAdmitted(r) && r.linkedEnvironmentsEnabled,
      simlockDeviceHostsEnabled: false,
      projectSettingsOverrides: Object.keys(providers).length ? { [r.scope.projectId]: { providerInstances: providers } } : {},
      ...(localOwner && r.storageCleanup ? { storageCleanup: r.storageCleanup } : {}),
      ...(localOwner && r.usageLimitSources ? { usageLimitSources: r.usageLimitSources } : {}),
      ...(localOwner && Object.keys(providerInstances).length > 0 ? { providerInstances } : {}),
    };
  }

  private sanitizeProviderModel(r: Registration, rawModel: unknown): StockRecord | null {
    const model = stockRecord(rawModel);
    if (!model || typeof model.slug !== "string" || typeof model.name !== "string") return null;
    const rawCaps = stockRecord(model.capabilities);
    const capabilities = rawCaps ? this.clean(r, {
      ...(Array.isArray(rawCaps.optionDescriptors) ? { optionDescriptors: rawCaps.optionDescriptors } : {}),
      ...(typeof rawCaps.optionProfileId === "string" ? { optionProfileId: rawCaps.optionProfileId } : {}),
    }) : null;
    const cleaned = this.clean(r, {
      slug: model.slug,
      name: model.name,
      ...(typeof model.shortName === "string" ? { shortName: model.shortName } : {}),
      ...(typeof model.subProvider === "string" ? { subProvider: model.subProvider } : {}),
      ...(Array.isArray(model.aliases) ? { aliases: model.aliases } : {}),
      ...(model.badge === "new" ? { badge: "new" } : {}),
      isCustom: model.isCustom === true,
      ...(typeof model.isDefault === "boolean" ? { isDefault: model.isDefault } : {}),
      ...(typeof model.isLegacy === "boolean" ? { isLegacy: model.isLegacy } : {}),
      ...(typeof model.supportsTextGeneration === "boolean" ? { supportsTextGeneration: model.supportsTextGeneration } : {}),
    });
    const out = stockRecord(cleaned);
    return out ? { ...out, capabilities: stockRecord(capabilities) ?? null } : null;
  }

  /**
   * Projects provider snapshots field by field. With `delta`, a list the engine left out of a
   * `providerStatusDeltas` row stays left out, so the client keeps the one it already holds.
   */
  private sanitizeProviders(
    r: Registration, rawProviders: unknown, allowed?: readonly string[], delta = false,
  ): StockRecord[] {
    if (!Array.isArray(rawProviders)) return [];
    const effectiveAllowed = allowed ?? r.scope.allowedProviders;
    // Setup switches, version advisories and update state exist only for the local owner who may act on them.
    const manage = allowed !== undefined && this.providerSetupAdmitted(r) && stockAllowedProviderDrivers(allowed).length > 0;
    const scrub = (text: string) => {
      const cleaned = this.clean(r, text);
      return typeof cleaned === "string" ? cleaned : null;
    };
    const modes = ["approval-required", "auto-accept-edits", "auto", "full-access"] as const;
    const ceilingIndex = modes.indexOf(r.scope.runtimeCeiling ?? "approval-required");
    const allowedModes: readonly string[] = modes.slice(0, Math.max(0, ceilingIndex) + 1);
    return rawProviders.flatMap((rawProvider) => {
      const provider = stockRecord(rawProvider);
      if (!provider) return [];
      if (effectiveAllowed) {
        if (typeof provider.driver !== "string" || typeof provider.instanceId !== "string" ||
            !effectiveAllowed.includes(provider.driver) || !effectiveAllowed.includes(provider.instanceId)) {
          return [];
        }
      } else if (provider.driver !== r.scope.provider) {
        return [];
      }
      const rawSupported = Array.isArray(provider.supportedRuntimeModes)
        ? provider.supportedRuntimeModes.filter((mode): mode is string => typeof mode === "string")
        : [];
      const intersected = rawSupported.length > 0
        ? allowedModes.filter((mode) => rawSupported.includes(mode))
        : allowedModes;
      const supportedRuntimeModes = intersected.length > 0 ? intersected : [allowedModes[0]!];
      const auth = stockRecord(provider.auth);
      const models = Array.isArray(provider.models)
        ? provider.models.map((rawModel) => this.sanitizeProviderModel(r, rawModel)).filter((m): m is StockRecord => m !== null)
        : [];
      const setup = manage ? sanitizeStockProviderSetup(provider.setup) : null;
      const versionAdvisory = manage ? sanitizeStockVersionAdvisory(provider.versionAdvisory, scrub) : null;
      const updateState = manage ? sanitizeStockUpdateState(provider.updateState, scrub) : null;
      const slashCommands = Array.isArray(provider.slashCommands)
        ? provider.slashCommands.flatMap((entry) => {
            const cmd = stockRecord(entry);
            const cleaned = cmd ? stockRecord(this.clean(r, {
              name: cmd.name,
              ...(typeof cmd.description === "string" ? { description: cmd.description } : {}),
              ...(stockRecord(cmd.input) ? { input: cmd.input } : {}),
            })) : null;
            return cleaned && typeof cleaned.name === "string" ? [cleaned] : [];
          })
        : [];
      const skills = Array.isArray(provider.skills)
        ? provider.skills.flatMap((entry) => {
            const skill = stockRecord(entry);
            const cleaned = skill ? stockRecord(this.clean(r, {
              name: skill.name,
              ...(typeof skill.description === "string" ? { description: skill.description } : {}),
              path: typeof skill.path === "string" ? skill.path : "",
              ...(typeof skill.scope === "string" ? { scope: skill.scope } : {}),
              enabled: skill.enabled === true,
              ...(typeof skill.displayName === "string" ? { displayName: skill.displayName } : {}),
              ...(typeof skill.shortDescription === "string" ? { shortDescription: skill.shortDescription } : {}),
              ...(typeof skill.userInvocationOnly === "boolean" ? { userInvocationOnly: skill.userInvocationOnly } : {}),
              ...(typeof skill.userInvocable === "boolean" ? { userInvocable: skill.userInvocable } : {}),
            })) : null;
            return cleaned && typeof cleaned.name === "string" ? [cleaned] : [];
          })
        : [];
      const cleaned = stockRecord(this.clean(r, {
        driver: provider.driver, instanceId: provider.instanceId, displayName: provider.displayName,
        ...(typeof provider.accentColor === "string" ? { accentColor: provider.accentColor } : {}),
        ...(typeof provider.badgeLabel === "string" ? { badgeLabel: provider.badgeLabel } : {}),
        ...(stockRecord(provider.continuation) ? { continuation: provider.continuation } : {}),
        ...(typeof provider.showInteractionModeToggle === "boolean" ? { showInteractionModeToggle: provider.showInteractionModeToggle } : {}),
        ...(typeof provider.reportsContextWindow === "boolean" ? { reportsContextWindow: provider.reportsContextWindow } : {}),
        ...(typeof provider.supportsConversationRollback === "boolean" ? { supportsConversationRollback: provider.supportsConversationRollback } : {}),
        ...(typeof provider.supportsTextGeneration === "boolean" ? { supportsTextGeneration: provider.supportsTextGeneration } : {}),
        enabled: provider.enabled, installed: provider.installed, version: provider.version,
        ...(provider.installedVersion !== undefined ? { installedVersion: provider.installedVersion } : {}),
        status: provider.status, checkedAt: provider.checkedAt,
        ...(typeof provider.message === "string"
          ? { message: provider.message.replace(UPSTREAM_SETTINGS_BRAND_RE, "in CommonSwarm settings") }
          : {}),
        ...(typeof provider.availability === "string" ? { availability: provider.availability } : {}),
        ...(typeof provider.unavailableReason === "string"
          ? { unavailableReason: provider.unavailableReason.replace(UPSTREAM_SETTINGS_BRAND_RE, "in CommonSwarm settings") }
          : {}),
        auth: { status: auth?.status, ...(manage && typeof auth?.canLogout === "boolean" ? { canLogout: auth.canLogout } : {}) },
        ...(delta && !Array.isArray(provider.models) ? {} : { models }),
        ...(Array.isArray(provider.subProviders) ? { subProviders: provider.subProviders } : {}),
        ...(typeof provider.modelsRetained === "boolean" ? { modelsRetained: provider.modelsRetained } : {}),
        ...(typeof provider.modelsIncomplete === "boolean" ? { modelsIncomplete: provider.modelsIncomplete } : {}),
        ...(slashCommands.length || (delta && Array.isArray(provider.slashCommands)) ? { slashCommands } : {}),
        ...(skills.length || (delta && Array.isArray(provider.skills)) ? { skills } : {}),
        supportedRuntimeModes,
      }));
      if (!cleaned) return [];
      const safeAdvisory = versionAdvisory && !this.containsRegisteredSecret(r, versionAdvisory) ? versionAdvisory : null;
      const safeUpdate = updateState && !this.containsRegisteredSecret(r, updateState) ? updateState : null;
      const usageLimits = isLocalOwnerStockScope(r.scope) && provider.usageLimits !== undefined
        ? this.sanitizeUsageLimits(r, provider.usageLimits)
        : null;
      // Added after the redactor: it removes strings it distrusts, and these shapes need their null keys.
      const row: StockRecord = {
        ...cleaned,
        ...(setup ? { setup } : {}),
        ...(safeAdvisory ? { versionAdvisory: safeAdvisory } : {}),
        ...(safeUpdate ? { updateState: safeUpdate } : {}),
        ...(usageLimits ? { usageLimits } : {}),
      };
      if (this.containsRegisteredSecret(r, row)) return [];
      return [row];
    });
  }

  private fleetHostUpdateMetadata(r: Registration): { readonly cliVersion: string; readonly eligible: boolean } | null {
    if (isHostScopedStockBinding(r.scope) || isLocalOwnerStockScope(r.scope)) return null;
    if (r.scope.role !== "owner" || r.scope.canWrite !== true || !r.scope.keyId) return null;
    const raw = this.options.fleetHostUpdate?.();
    if (!raw || typeof raw.cliVersion !== "string") return null;
    const version = raw.cliVersion.trim();
    if (!/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/.test(version)) return null;
    return { cliVersion: version, eligible: raw.eligible === true };
  }

  private sanitizeServerConfigObject(
    r: Registration, config: StockRecord, allowed?: readonly string[], projectSettingsAllowed = true,
  ): StockRecord | null {
    const environment = stockRecord(config.environment);
    const platform = stockRecord(environment?.platform);
    if (!environment || !platform) return null;
    const hostScoped = isHostScopedStockBinding(r.scope);
    const localOwner = isLocalOwnerStockScope(r.scope);
    const allowProjectOverrides = !hostScoped && projectSettingsAllowed;
    const settingsProviders = allowProjectOverrides && allowed ? allowed : [];
    this.recordLocalOwnerSettings(r, stockRecord(config.settings) ?? stockRecord(config.sparseSettings), allowed);
    const managedPolicy = allowed && this.providerSetupAdmitted(r) ? stockManagedPolicySummary(allowed, r.scope.runtimeCeiling) : null;
    const providers = this.sanitizeProviders(r, config.providers, allowed);
    const profiles = stockRecord(config.modelCapabilityProfiles)
      ? stockRecord(this.clean(r, config.modelCapabilityProfiles))
      : null;
    const fleetUpdate = this.fleetHostUpdateMetadata(r);
    const usageLimitSources = localOwner && Array.isArray(config.usageLimitSources)
      ? this.sanitizeUsageLimitSourceSnapshots(r, config.usageLimitSources)
      : undefined;
    const hostPressure = localOwner && config.hostPressure !== undefined
      ? this.sanitizeHostPressure(r, config.hostPressure)
      : null;
    return {
      environment: {
        environmentId: r.environmentId, label: this.options.label ?? "Local",
        serverVersion: fleetUpdate ? fleetUpdate.cliVersion : this.clean(r, environment.serverVersion),
        platform: { os: this.clean(r, platform.os), arch: this.clean(r, platform.arch) },
        orchestrationProtocolVersion: 2, capabilities: {
          ...this.capabilities(r, environment.capabilities),
          ...(fleetUpdate?.eligible ? { serverSelfUpdate: "boot-service" } : {}),
          ...(allowProjectOverrides && allowed && stockRecord(environment.capabilities)?.projectProviderInstanceOverrides === true
            ? { projectProviderInstanceOverrides: true } : {}),
        },
      },
      auth: { policy: "desktop-managed-local", bootstrapMethods: [], sessionMethods: ["bearer-access-token"], sessionCookieName: "unused" },
      cwd: hostScoped ? "/" : (r.scope.workspaceRoot ?? "/"), keybindingsConfigPath: "/", ...this.keybindingsResult(r.keybindings),
      providers,
      ...(profiles ? { modelCapabilityProfiles: profiles } : {}),
      availableEditors: [],
      observability: { logsDirectoryPath: "/", localTracingEnabled: false, otlpTracesEnabled: false, otlpMetricsEnabled: false },
      settings: this.settings(r, settingsProviders),
      ...(managedPolicy ? { managedPolicy } : {}),
      ...(!hostScoped && localOwner && config.shellThreadFamilies === true ? { shellThreadFamilies: true } : {}),
      ...(usageLimitSources !== undefined ? { usageLimitSources } : {}),
      ...(hostPressure ? { hostPressure } : {}),
    };
  }

  private serverConfig(
    r: Registration, raw: unknown, allowed?: readonly string[], projectSettingsAllowed = true,
  ): StockRecord | null {
    const event = stockRecord(raw);
    const type = event?.type;
    if (!event || typeof type !== "string" || stockDisposition("event", `server.ts:${type}`) !== "scoped_stream") return null;
    const isSnap = type === "snapshot" || type === "compactSnapshot";
    const config = stockRecord(isSnap ? event.config : event.payload);
    if (!config) return null;
    const hostScoped = isHostScopedStockBinding(r.scope);
    const localOwner = isLocalOwnerStockScope(r.scope);
    const allowProjectOverrides = !hostScoped && projectSettingsAllowed;
    if (allowProjectOverrides && allowed && (isSnap || type === "settingsUpdated")) {
      r.providerOverrides = stockProjectProviderOverrides(stockRecord(config.settings)?.projectSettingsOverrides, r.scope.projectId, allowed);
    }
    if (type === "settingsUpdated" || type === "settingsPatched") {
      if (type === "settingsUpdated") {
        this.recordLocalOwnerSettings(r, stockRecord(config.settings), allowed);
      } else {
        const resetKeys = Array.isArray(config.reset)
          ? config.reset.filter((k): k is string => typeof k === "string")
          : undefined;
        this.recordLocalOwnerSettings(r, stockRecord(config.set) ?? config, allowed, resetKeys);
      }
      if (!(allowProjectOverrides || (hostScoped && this.providerSetupAdmitted(r))) || !allowed) {
        return null;
      }
      const nextSettings = this.settings(r, allowProjectOverrides ? allowed : []);
      if (this.containsRegisteredSecret(r, nextSettings)) return null;
      return { version: 1, type: "settingsUpdated", payload: { settings: nextSettings } };
    }
    if (type === "usageLimitSourcesUpdated") {
      if (!localOwner || !Array.isArray(config.sources)) return null;
      return {
        version: 1,
        type,
        payload: { sources: this.sanitizeUsageLimitSourceSnapshots(r, config.sources) },
      };
    }
    if (type === "hostPressureUpdated") {
      const pressure = this.sanitizeHostPressure(r, config);
      return pressure ? { version: 1, type, payload: pressure } : null;
    }
    if (type === "discoveryUpdated") {
      return { version: 1, type, payload: { availableEditors: [] } };
    }
    if (type === "checkStampsUpdated") {
      const effectiveAllowed = allowed ?? r.scope.allowedProviders;
      const providers = Array.isArray(config.providers) ? config.providers.flatMap((entry) => {
        const stamp = stockRecord(entry);
        const instanceId = typeof stamp?.instanceId === "string" ? stamp.instanceId : "";
        if (!stamp || !instanceId) return [];
        if (effectiveAllowed ? !effectiveAllowed.includes(instanceId) : instanceId !== r.scope.provider) return [];
        const cleaned = stockRecord(this.clean(r, {
          instanceId,
          ...(typeof stamp.checkedAt === "string" ? { checkedAt: stamp.checkedAt } : {}),
          ...(localOwner && typeof stamp.usageLimitsCheckedAt === "string"
            ? { usageLimitsCheckedAt: stamp.usageLimitsCheckedAt }
            : {}),
        }));
        return cleaned ? [cleaned] : [];
      }) : [];
      const usageLimitSources = localOwner && Array.isArray(config.usageLimitSources)
        ? config.usageLimitSources.flatMap((entry) => {
            const stamp = stockRecord(entry);
            if (!stamp || typeof stamp.id !== "string" || !stamp.id.trim()) return [];
            const accounts = Array.isArray(stamp.accounts)
              ? stamp.accounts.flatMap((rawAcct) => {
                  const acct = stockRecord(rawAcct);
                  if (
                    !acct ||
                    typeof acct.index !== "number" || !Number.isSafeInteger(acct.index) || acct.index < 0 ||
                    typeof acct.id !== "string" || !acct.id.trim() ||
                    typeof acct.checkedAt !== "string" || !acct.checkedAt.trim()
                  ) {
                    return [];
                  }
                  const cleanedAcct = stockRecord(this.clean(r, {
                    index: acct.index,
                    id: acct.id.trim(),
                    checkedAt: acct.checkedAt.trim(),
                  }));
                  return cleanedAcct ? [cleanedAcct] : [];
                })
              : undefined;
            const cleaned = stockRecord(this.clean(r, {
              id: stamp.id.trim(),
              ...(typeof stamp.checkedAt === "string" && stamp.checkedAt.trim()
                ? { checkedAt: stamp.checkedAt.trim() }
                : {}),
              ...(accounts && accounts.length > 0 ? { accounts } : {}),
            }));
            return cleaned ? [cleaned] : [];
          })
        : [];
      if (!providers.length && !usageLimitSources.length) return null;
      return {
        version: 1,
        type,
        payload: {
          ...(providers.length ? { providers } : {}),
          ...(usageLimitSources.length ? { usageLimitSources } : {}),
        },
      };
    }
    if (type === "providerStatuses") {
      const providers = this.sanitizeProviders(r, config.providers, allowed);
      const profiles = stockRecord(config.modelCapabilityProfiles)
        ? stockRecord(this.clean(r, config.modelCapabilityProfiles))
        : null;
      return {
        version: 1, type,
        payload: { providers, ...(profiles ? { modelCapabilityProfiles: profiles } : {}) },
      };
    }
    if (type === "providerStatusDeltas") {
      const effectiveAllowed = allowed ?? r.scope.allowedProviders;
      const providers = Array.isArray(config.providers) ? config.providers.flatMap((entry) => {
        const delta = stockRecord(entry);
        const instanceId = typeof delta?.instanceId === "string" ? delta.instanceId : "";
        if (!delta || !instanceId) return [];
        if (effectiveAllowed ? !effectiveAllowed.includes(instanceId) : instanceId !== r.scope.provider) return [];
        // Every delta goes through the provider allowlist. A row without models is still a provider row.
        return this.sanitizeProviders(r, [delta], allowed, true);
      }) : [];
      const profiles = stockRecord(config.modelCapabilityProfiles)
        ? stockRecord(this.clean(r, config.modelCapabilityProfiles))
        : null;
      return providers.length
        ? { version: 1, type, payload: { providers, ...(profiles ? { modelCapabilityProfiles: profiles } : {}) } }
        : null;
    }
    const sanitized = this.sanitizeServerConfigObject(r, config, allowed, projectSettingsAllowed);
    return sanitized ? { version: 1, type: "snapshot", config: sanitized } : null;
  }

  private schedules(r: Registration, value: unknown, allowed: readonly string[]): StockRecord | null {
    const list = stockRecord(value);
    if (!Array.isArray(list?.tasks)) return null;
    const tasks = list.tasks.flatMap(raw => {
      const task = stockScheduleTarget(raw, r.scope.projectId, r.scope.threadId, allowed);
      if (!task) return [];
      const model = sanitizeStockModelSelection(task.modelSelection, allowed);
      if (!model) return [];
      const schedule = stockRecord(task.schedule)!;
      const clean = this.clean(r, {
        id: task.id, projectId: task.projectId, threadId: task.threadId, title: task.title, prompt: task.prompt,
        enabled: task.enabled, threadMode: task.threadMode,
        schedule: {
          type: schedule.type, everyMs: schedule.everyMs, timeOfDay: schedule.timeOfDay, weekdays: schedule.weekdays,
          runAt: schedule.runAt,
        },
        modelSelection: model,
        workspaceStrategy: { type: "root" },
        createdBy: task.createdBy, creationSource: task.creationSource, createdAt: task.createdAt, updatedAt: task.updatedAt,
        runtimeMode: task.runtimeMode, interactionMode: task.interactionMode, nextRunAt: task.nextRunAt,
        lastRunAt: task.lastRunAt, lastRunStatus: task.lastRunStatus, lastRunError: null, runCount: task.runCount,
        ...(typeof task.blockedByPolicy === "string" ? { blockedByPolicy: task.blockedByPolicy } : {}),
      });
      return clean ? [clean] : [];
    });
    return { tasks, ...(typeof list.timeZone === "string" ? { timeZone: this.clean(r, list.timeZone) } : {}) };
  }

  private async receive(
    r: Registration,
    id: string,
    socket: ActiveSocket,
    decoded: unknown,
    hasFamilyInvalidation = false,
  ) {
    if ((Array.isArray(decoded) ? decoded : [decoded]).some((item) => stockRecord(item)?._tag !== "Pong")) {
      this.markActive(r);
    }
    await this.authorize(r, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)]));
    if (r.sockets.get(id) !== socket) {
      if (hasFamilyInvalidation) this.invalidateFamilyToRoot(r);
      return;
    }
    const messages = Array.isArray(decoded) ? decoded : [decoded];
    if (messages.length > 128) return reject();
    for (const raw of messages) {
      const frame = stockRecord(raw);
      if (frame?._tag === "Pong") {
        this.emit(r, { id, kind: "message", frame: '{"_tag":"Pong"}' });
        continue;
      }
      const parsedId = parseRpcWireId(frame?.requestId);
      if (!frame || !parsedId) continue;
      const requestKey = parsedId.key;
      const request = socket.requests.get(requestKey);
      if (!request) continue;
      const hostScoped = isHostScopedStockBinding(r.scope);
      if (hostScoped && !HOST_SCOPED_ENGINE_RPC_METHODS.has(request.method)) return reject();
      const requestId = request.wireId;
      if (request.method === "subscribeServerConfig" && frame._tag === "Chunk" && Array.isArray(frame.values)) {
        // Check identity before awaiting settings authority or suppressing an unacknowledged chunk.
        for (const value of frame.values) {
          const event = stockRecord(value);
          if (event?.type === "snapshot" || event?.type === "compactSnapshot") {
            verifyEngineEnvironment(r, stockRecord(stockRecord(event.config)?.environment));
          }
        }
      }
      const clean = (value: unknown) => this.clean(r, value, request.viewThreadId);
      const subDisposition = stockDisposition("subscription", request.method);
      const isLocalOwnerStream =
        subDisposition === "local_owner_stream" && !isStockProviderSetupStream(request.method);
      if (frame._tag === "Chunk" && Array.isArray(frame.values) && request.pendingAcks < MAX_PENDING_ACKS &&
          (subDisposition === "scoped_stream" || isLocalOwnerStream)) {
        const schedule = request.method === "scheduledTasks.subscribe";
        const settings = request.method === "subscribeServerConfig" && r.scope.keyId && this.options.authorizeSettings;
        const workflow = WORKFLOW_STREAM_METHODS.has(request.method);
        const access = settings || isLocalOwnerStream || (workflow && hostScoped)
          ? await this.authorizeSettings(r, false, AbortSignal.any([
          r.stop.signal, AbortSignal.timeout(DEADLINE),
        ])).catch(() => null) : undefined;
        const scheduleAccess = schedule ? await this.authorizeSchedules(r, AbortSignal.any([
          r.stop.signal, AbortSignal.timeout(DEADLINE),
        ])).catch(() => null) : undefined;
        if (r.sockets.get(id) !== socket || socket.requests.get(requestKey) !== request) continue;
        if (isLocalOwnerStream && (!access || !this.providerSetupAdmitted(r))) {
          socket.requests.delete(requestKey);
          socket.network.send(JSON.stringify({ _tag: "Interrupt", requestId }));
          this.failedRpc(r, id, requestId, request.method, "unauthorized");
          continue;
        }
        if (schedule && !scheduleAccess) {
          r.providerOverrides = undefined;
          socket.requests.delete(requestKey);
          socket.network.send(JSON.stringify({ _tag: "Interrupt", requestId }));
          this.failedRpc(r, id, requestId, request.method, "unauthorized");
          continue;
        }
        if (settings && !access) {
          r.providerOverrides = undefined;
          if (hostScoped || request.sequence > 0) return this.close(r, id);
        }
        if (hostScoped && !access) {
          socket.requests.delete(requestKey);
          socket.network.send(JSON.stringify({ _tag: "Interrupt", requestId }));
          this.failedRpc(r, id, requestId, request.method, "unauthorized");
          continue;
        }
        if (request.viewThreadId && !this.sideChatTarget(r, request.viewThreadId)) {
          // The side chat left this seat's record or family: its read ends here.
          socket.requests.delete(requestKey);
          socket.network.send(JSON.stringify({ _tag: "Interrupt", requestId }));
          this.failedRpc(r, id, requestId, request.method, "unauthorized");
          continue;
        }
        const values: unknown[] = [];
        const ctx = this.viewContext(r, request);
        for (const row of frame.values) {
          let item: unknown;
          if (request.method === "subscribeServerConfig") {
            item = this.serverConfig(
              r, row, access?.allowedProviders, access?.projectSettingsAllowed !== false,
            );
          } else if (request.method === "subscribePreviewEvents") {
            const event = stockRecord(row);
            if (!event || !this.previewThread(r, event.threadId)) continue;
            const threadId = event.threadId;
            item = r.previewTabs.event(event, threadId, (tabId, refused) => {
              this.closeTabStreams(r, threadId, tabId);
              if (refused) socket.network.send(JSON.stringify({
                _tag: "Request", id: String(--this.previewCloseId), tag: "preview.close",
                payload: { threadId, tabId }, headers: [],
              }));
            }, this.containsRegisteredSecret(r, event));
          } else if (request.method === "subscribeResourceTelemetry") {
            item = this.sanitizeResourceTelemetrySnapshot(r, row);
          } else if (request.method === "subscribeDeviceState") {
            item = this.containsRegisteredSecret(r, row) ? null : this.deviceState(r, row);
          } else if (request.method === "server.getDatabaseStorage") {
            if (row === null) {
              request.sequence++;
              values.push(null);
              continue;
            }
            item = this.sanitizeDatabaseStorageStatus(r, row);
          } else if (request.method === "server.getStorageCleanupReport") {
            if (row === null) {
              request.sequence++;
              values.push(null);
              continue;
            }
            item = this.sanitizeStorageCleanupReport(r, row);
          } else if (request.method === "scheduledTasks.subscribe") {
            item = scheduleAccess ? this.schedules(r, row, scheduleAccess.allowedProviders) : null;
          } else if (workflow) {
            // A frame that carries a registered secret is dropped whole, never redacted in place.
            item = access && !this.containsRegisteredSecret(r, row)
              ? stockRecord(scopedWorkflowValue(row, r.scope, clean)) : null;
          } else if (request.method === "orchestration.subscribeCommandOutput") {
            item = scopedCommandOutputFrame(row, clean);
          } else if (request.method === "orchestration.subscribePromptSuggestion") {
            item = row === null ? null : scopedPromptSuggestion(row, clean);
            if (row === null) {
              request.sequence++;
              values.push(null);
              continue;
            }
          } else if (request.method === "subscribeVcsBranch") {
            item = stockRecord(clean(row));
          } else if (request.method === "subscribeVcsStatus") {
            item = scopedVcsStatusStreamEvent(row, r.scope, clean);
          } else if (request.method === "git.runStackedAction") {
            item = scopedGitActionEvent(row, r.scope, clean);
          } else if (request.method === "subscribeWorktreeSetup") {
            if (row === null) {
              request.sequence++;
              values.push(null);
              continue;
            }
            item = scopedWorktreeSetupEvent(row, r.scope, clean, ctx.canonicalizePath);
          } else if (request.method === "subscribeTerminalMetadata") {
            item = scopedTerminalMetadataEvent(row, r.scope, clean);
          } else if (request.method === "terminal.attach" || request.method === "terminal.observe") {
            item = scopedTerminalAttachEvent(row, r.scope, clean);
          } else if (request.method === "pullRequests.subscribeRefreshes") {
            item = scopedPullRequestRefreshEvent(row, r.scope, clean);
          } else if (request.method === "pullRequests.subscribeLinkedThreadRefreshes") {
            item = scopedPullRequestLinkedThreadRefreshEvent(row, r.scope);
          } else {
            item = scopedStreamItem(
              request.method, row, r.scope, clean, request.sequence + 1,
              (rawCursor) => this.cursor(r, rawCursor, request.viewThreadId),
              ctx,
            );
            if (request.method === "orchestration.subscribeShell" && isLocalOwnerStockScope(r.scope)) {
              const rawEvent = stockRecord(row);
              if (rawEvent?.kind === "thread.updated") {
                const incomingId = typeof stockRecord(rawEvent.thread)?.id === "string"
                  ? (stockRecord(rawEvent.thread)!.id as string)
                  : null;
                if (!item && incomingId && incomingId !== r.scope.threadId) {
                  if (r.familyThreadIds.has(incomingId)) this.invalidateFamilyToRoot(r);
                  else r.familyRevision++;
                } else if (item) {
                  const tid = stockRecord(stockRecord(item)?.thread)?.id;
                  if (typeof tid === "string") this.syncFamilyThreadIds(r, [tid], false);
                }
              } else if (rawEvent?.kind === "thread.removed") {
                const removedId = typeof rawEvent.threadId === "string" ? rawEvent.threadId : null;
                if (removedId && removedId !== r.scope.threadId) {
                  if (r.familyThreadIds.has(removedId)) this.invalidateFamilyToRoot(r);
                  else r.familyRevision++;
                }
              } else if (rawEvent?.kind === "project.removed" && rawEvent.projectId === r.scope.projectId) {
                this.invalidateFamilyToRoot(r);
              } else if (item) {
                const shellEvent = stockRecord(item);
                if (shellEvent?.kind === "snapshot") {
                  this.syncFamilyFromShell(r, stockRecord(shellEvent.snapshot), true);
                }
              }
            }
          }
          if (item === null || item === undefined) continue;
          request.sequence++;
          values.push(item);
        }
        if (values.length) {
          request.pendingAcks++;
          if (request.method === "orchestration.subscribeThread") {
            this.recordThreadStreamAttachments(r, values, request.viewThreadId);
          }
          this.emit(r, { id, kind: "message", frame: JSON.stringify({ _tag: "Chunk", requestId, values }) });
        } else {
          socket.network.send(JSON.stringify({ _tag: "Ack", requestId }));
        }
      } else if (frame._tag === "Exit") {
        socket.requests.delete(requestKey);
        const exit = stockRecord(frame.exit);
        if (exit?._tag !== "Success") {
          this.failedRpc(r, id, requestId, request.method, "engine_error");
          continue;
        }
        if (request.viewThreadId && !this.sideChatTarget(r, request.viewThreadId)) {
          this.failedRpc(r, id, requestId, request.method, "unauthorized");
          continue;
        }
        let value: unknown;
        switch (request.method) {
          case "preview.list":
          case "preview.open":
          case "preview.resize":
          case "preview.adjust":
          case "preview.close": {
            const thread = request.payload?.threadId;
            const tabId = request.payload?.tabId;
            if (!this.previewThread(r, thread) || this.containsRegisteredSecret(r, exit.value)) {
              value = null;
            } else if (request.method === "preview.close") {
              if (typeof tabId === "string") {
                r.previewTabs.forget(thread, tabId);
                this.closeTabStreams(r, thread, tabId);
              }
            } else if (request.method === "preview.list") {
              value = r.previewTabs.list(thread, exit.value);
            } else {
              value = r.previewTabs.snapshot(thread, exit.value, typeof tabId === "string" ? tabId : undefined);
            }
            break;
          }
          case "subscribePreviewEvents":
          case "subscribeServerConfig":
          case "subscribeResourceTelemetry":
          case "subscribeDeviceState":
          case "server.getDatabaseStorage":
          case "server.getStorageCleanupReport":
          case "scheduledTasks.subscribe":
          case "orchestration.subscribeShell":
          case "orchestration.subscribeThread":
          case "orchestration.subscribeCommandOutput":
          case "orchestration.subscribePromptSuggestion":
          case "subscribeVcsBranch":
          case "subscribeVcsStatus":
          case "git.runStackedAction":
          case "subscribeWorktreeSetup":
          case "subscribeTerminalMetadata":
          case "terminal.attach":
          case "terminal.observe":
          case "pullRequests.subscribeRefreshes":
          case "pullRequests.subscribeLinkedThreadRefreshes":
          case "agentFeedback.answerRequest":
          case "secrets.answerRequest":
          case "vcs.refreshBranch":
          case "vcs.init":
          case "terminal.write":
          case "terminal.resize":
          case "terminal.clear":
          case "terminal.close":
          case "orchestration.stopWorkflow":
          case "workflows.subscribe":
          case "workflows.counts":
            break;
          case "orchestration.getThreadProjection":
            value = scopedProjection(exit.value, r.scope, clean, this.viewContext(r, request));
            break;
          case "orchestration.getThreadFamily": {
            if (request.familyRevision !== r.familyRevision) {
              value = null;
              break;
            }
            const family = scopedThreadFamily(exit.value, r.scope, clean, this.scopeContext(r));
            this.syncFamilyThreadIds(r, family.admittedFamilyIds, true);
            value = { snapshotSequence: 0, threads: family.threads };
            break;
          }
          case "orchestration.getTurnDiff":
          case "orchestration.getFullThreadDiff": {
            const diffObj = stockRecord(exit.value);
            if (!diffObj || diffObj.threadId !== r.scope.threadId || typeof diffObj.diff !== "string") {
              value = null;
              break;
            }
            const cleanDiff = clean(diffObj.diff);
            const repos = Array.isArray(diffObj.repositories)
              ? diffObj.repositories.flatMap((entry) => {
                  const repo = stockRecord(entry);
                  if (!repo || typeof repo.diff !== "string") return [];
                  const safe = stockRecord(clean(repo));
                  if (!safe) return [];
                  if (typeof r.scope.workspaceRoot === "string" && repo.repositoryPath === r.scope.workspaceRoot) {
                    safe.repositoryPath = r.scope.workspaceRoot;
                  }
                  return [safe];
                })
              : undefined;
            value = typeof cleanDiff === "string" ? {
              threadId: r.scope.threadId,
              fromTurnCount: diffObj.fromTurnCount,
              toTurnCount: diffObj.toTurnCount,
              diff: cleanDiff,
              ...(repos !== undefined ? { repositories: repos } : {}),
            } : null;
            break;
          }
          case "orchestration.getTurnItem": {
            const out = stockRecord(exit.value);
            if (!out) { value = null; break; }
            value = { item: out.item === null ? null : scopedTurnItem(out.item, r.scope, clean, this.viewContext(r, request)) };
            break;
          }
          case "orchestration.forceStopThread": {
            const out = stockRecord(exit.value);
            const outcome = typeof out?.outcome === "string" ? clean(out.outcome) : null;
            value = typeof outcome === "string" ? { outcome, sharedWithThreadIds: [] } : null;
            break;
          }
          case "server.probe": {
            const out = stockRecord(exit.value);
            const serverTime = typeof out?.serverTime === "string" ? clean(out.serverTime) : undefined;
            value = typeof serverTime === "string" ? { serverTime } : {};
            break;
          }
          case "server.getConfig": {
            const cfg = stockRecord(exit.value);
            if (!cfg) { value = null; break; }
            verifyEngineEnvironment(r, stockRecord(cfg.environment));
            const access = r.scope.keyId && this.options.authorizeSettings
              ? await this.authorizeSettings(r, false, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)])).catch(() => null)
              : undefined;
            if (r.sockets.get(id) !== socket) continue;
            if (hostScoped && !access) { value = null; break; }
            value = this.sanitizeServerConfigObject(
              r, cfg, access?.allowedProviders, access?.projectSettingsAllowed !== false,
            );
            break;
          }
          case "server.getSettings": {
            const access = r.scope.keyId && this.options.authorizeSettings
              ? await this.authorizeSettings(r, false, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)])).catch(() => null)
              : undefined;
            if (r.sockets.get(id) !== socket) continue;
            if (hostScoped && !access) { value = null; break; }
            this.recordLocalOwnerSettings(r, stockRecord(exit.value), access?.allowedProviders);
            const projected = this.settings(r, hostScoped || access?.projectSettingsAllowed === false ? [] : (access?.allowedProviders ?? []));
            value = this.containsRegisteredSecret(r, projected) ? null : projected;
            break;
          }
          case "server.updateSettings": {
            if (!this.providerSetupAdmitted(r)) {
              this.failedRpc(r, id, requestId, request.method, "unauthorized");
              continue;
            }
            const access = await this.authorizeSettings(r, true, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)])).catch(() => null);
            if (r.sockets.get(id) !== socket) continue;
            if (!access || !this.providerSetupAdmitted(r)) {
              this.failedRpc(r, id, requestId, request.method, "unauthorized");
              continue;
            }
            const rawOut = stockRecord(exit.value);
            const settingsOut = rawOut?._tag === "SparseServerSettings" ? stockRecord(rawOut.settings) : rawOut;
            this.recordLocalOwnerSettings(r, settingsOut, access.allowedProviders);
            const projected = this.settings(r, hostScoped || access.projectSettingsAllowed === false ? [] : access.allowedProviders);
            value = this.containsRegisteredSecret(r, projected) ? null : projected;
            break;
          }
          case "server.getUsageSummary": {
            if (!isLocalOwnerStockScope(r.scope)) { value = null; break; }
            value = this.sanitizeUsageSummary(r, exit.value);
            break;
          }
          case "server.getHostResources":
          case "server.getTraceDiagnostics": {
            if (!isLocalOwnerStockScope(r.scope)) { value = null; break; }
            const cleaned = stockRecord(clean(exit.value));
            value = cleaned && !this.containsRegisteredSecret(r, cleaned) ? cleaned : null;
            break;
          }
          case "server.getProcessDiagnostics": {
            if (!isLocalOwnerStockScope(r.scope)) { value = null; break; }
            value = this.sanitizeProcessDiagnostics(r, exit.value);
            break;
          }
          case "server.getProcessResourceHistory":
          case "server.getResourceTelemetryHistory": {
            if (!isLocalOwnerStockScope(r.scope)) { value = null; break; }
            value = this.sanitizeProcessOrTelemetryHistory(r, exit.value);
            break;
          }
          case "server.refreshUsageRates":
          case "server.retryResourceTelemetry":
          case "server.signalProcess":
          case "server.runStorageCleanup":
          case "server.reclaimDatabaseSpace": {
            if (!this.providerSetupAdmitted(r)) {
              this.failedRpc(r, id, requestId, request.method, "unauthorized");
              continue;
            }
            const access = await this.authorizeSettings(r, true, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)])).catch(() => null);
            if (r.sockets.get(id) !== socket) continue;
            if (!access || !this.providerSetupAdmitted(r)) {
              this.failedRpc(r, id, requestId, request.method, "unauthorized");
              continue;
            }
            if (request.method === "server.reclaimDatabaseSpace") {
              break;
            }
            if (request.method === "server.runStorageCleanup") {
              value = this.sanitizeStorageCleanupReport(r, exit.value);
            } else if (request.method === "server.retryResourceTelemetry") {
              const out = stockRecord(exit.value);
              const snapshot = out ? this.sanitizeResourceTelemetrySnapshot(r, out.snapshot) : null;
              value = out && typeof out.accepted === "boolean" && snapshot
                ? { accepted: out.accepted, snapshot }
                : null;
            } else if (request.method === "server.signalProcess") {
              const out = stockRecord(exit.value);
              const cleaned = out ? stockRecord(clean(out)) : null;
              value = cleaned &&
                typeof cleaned.pid === "number" &&
                (cleaned.signal === "SIGINT" || cleaned.signal === "SIGKILL") &&
                typeof cleaned.signaled === "boolean" &&
                !this.containsRegisteredSecret(r, cleaned)
                ? cleaned
                : null;
            } else {
              const cleaned = stockRecord(clean(exit.value));
              value = cleaned && !this.containsRegisteredSecret(r, cleaned) ? cleaned : null;
            }
            break;
          }
          case "server.refreshProviders": {
            const out = stockRecord(exit.value);
            const access = r.scope.keyId && this.options.authorizeSettings
              ? await this.authorizeSettings(r, false, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)])).catch(() => null)
              : undefined;
            if (r.sockets.get(id) !== socket) continue;
            if (hostScoped && !access) { value = null; break; }
            value = { providers: this.sanitizeProviders(r, out?.providers, access?.allowedProviders) };
            break;
          }
          case "server.getProviderRuntimeModeLimits": {
            const out = stockRecord(exit.value);
            const limits = Array.isArray(out?.limits) ? clean(out.limits) : [];
            value = { limits: Array.isArray(limits) ? limits : [] };
            break;
          }
          case "projects.listEntries":
          case "projects.searchEntries":
          case "projects.readFile":
          case "projects.searchContents":
          case "projects.listIgnoredFiles":
          case "review.getBranchCommits":
          case "review.getDiffFileContents":
          case "vcs.pull":
          case "vcs.createRef":
          case "vcs.switchRef":
            value = stockRecord(clean(exit.value));
            break;
          case "review.getDiffPreview": {
            const cleaned = stockRecord(clean(exit.value));
            value = cleaned && r.scope.workspaceRoot ? { ...cleaned, cwd: r.scope.workspaceRoot } : null;
            break;
          }
          case "vcs.listRefs":
            value = scopedVcsListRefs(exit.value, r.scope, clean);
            break;
          case "vcs.refreshStatus":
            value = scopedVcsStatusValue(exit.value, r.scope, clean);
            break;
          case "terminal.open":
            value = scopedTerminalSnapshot(exit.value, r.scope, clean);
            break;
          case "pullRequests.list":
          case "pullRequests.listStats":
          case "pullRequests.filterOptions":
          case "pullRequests.routing":
          case "pullRequests.summary":
          case "pullRequests.preview":
          case "pullRequests.detail":
          case "pullRequests.checks":
          case "pullRequests.stack":
          case "pullRequests.changeBreakdown":
          case "pullRequests.activity":
          case "pullRequests.threadComments":
          case "pullRequests.linkedThreads":
          case "pullRequests.diffFileContents":
          case "pullRequests.filesViewed":
          case "pullRequests.invalidate":
          case "pullRequests.labelCandidates":
          case "pullRequests.reportState":
          case "pullRequests.reviewGuide":
          case "pullRequests.reviewerCandidates":
          case "pullRequests.routingIdentity":
          case "pullRequests.comment":
          case "pullRequests.replyToThread":
          case "pullRequests.requestReviewers":
          case "pullRequests.runAction":
          case "pullRequests.setFilesViewed":
          case "pullRequests.setLabels":
          case "pullRequests.setReaction":
          case "pullRequests.setThreadResolution":
          case "pullRequests.submitReview":
          case "pullRequests.update":
          case "pullRequests.updateComment": {
            const prOutcome = scopedPullRequestResult(
              request.method,
              exit.value,
              r.scope,
              clean,
              r.familyThreadIds,
              (rawKey, rawValue) => this.mintPrCursor(r, rawKey, rawValue),
            );
            if (!prOutcome.ok) {
              this.failedRpc(r, id, requestId, request.method, "filtered_output");
              continue;
            }
            this.finishRpc(r, id, requestId, prOutcome.value);
            continue;
          }
          case "mcpApps.callTool":
          case "mcpApps.toolInfo":
          case "mcpApps.readResource":
          case "mcpApps.updateModelContext":
          case "tools.list":
          case "mcpGateway.servers":
          case "mcpGateway.serverIcons":
          case "server.searchAcpRegistry":
          case "server.listAcpRegistryProviders":
          case "server.listAcpRegistrySessions": {
            const method = request.method;
            const outcome = method.startsWith("mcpApps.")
              ? scopedMcpAppResult(method, exit.value, clean)
              : method === "tools.list"
                ? scopedToolsResult(exit.value, r.scope, clean)
                : method.startsWith("mcpGateway.")
                  ? (this.mcpSettingsAdmitted(r) ? scopedMcpGatewayResult(method, exit.value, clean) : { ok: false as const })
                  : scopedAcpResult(method, exit.value, r.scope, clean, (path) => {
                    try {
                      return realpathSync(path);
                    } catch {
                      return null;
                    }
                  }, (threadId) => r.familyThreadIds.has(threadId));
            if (!outcome.ok || this.containsRegisteredSecret(r, outcome.value)) {
              this.failedRpc(r, id, requestId, method, "filtered_output");
              continue;
            }
            this.finishRpc(r, id, requestId, outcome.value);
            continue;
          }
          case "orchestration.searchThreads": {
            const searchResult = scopedThreadSearchResult(exit.value, r.scope, clean, r.familyThreadIds);
            value = searchResult && !this.containsRegisteredSecret(r, searchResult) ? searchResult : null;
            break;
          }
          case "orchestration.getOlderSettledThreads":
          case "orchestration.getArchivedShellSnapshot":
            value = scopedThreadShellPage(
              request.method === "orchestration.getArchivedShellSnapshot" ? "archived" : "olderSettled",
              exit.value, r.scope, clean, this.scopeContext(r),
            );
            break;
          case "orchestration.getNativeChildWork": {
            const reqThreadId = request.payload?.threadId;
            const admitted = typeof reqThreadId === "string" && (
              reqThreadId === r.scope.threadId ||
              (isLocalOwnerStockScope(r.scope) && r.familyThreadIds.has(reqThreadId))
            );
            const out = admitted ? stockRecord(exit.value) : null;
            value = out && !this.containsRegisteredSecret(r, out)
              ? scopedNativeChildWork(out, r.scope, clean)
              : null;
            break;
          }
          case "orchestration.getWorkflowScript": {
            const reqThreadId = request.payload?.threadId;
            const reqScriptPath = request.payload?.scriptPath;
            const admitted = typeof reqThreadId === "string" && typeof reqScriptPath === "string" && (
              reqThreadId === r.scope.threadId ||
              (isLocalOwnerStockScope(r.scope) && r.familyThreadIds.has(reqThreadId))
            );
            const out = admitted ? stockRecord(exit.value) : null;
            const script = out && !this.containsRegisteredSecret(r, out) ? stockRecord(clean(out)) : null;
            value = script && script.scriptPath === reqScriptPath && typeof script.contents === "string" &&
              typeof script.truncated === "boolean"
              ? { scriptPath: reqScriptPath, contents: script.contents, truncated: script.truncated }
              : null;
            break;
          }
          case "workflows.get":
          case "workflows.about":
          case "workflows.getDefinition":
          case "workflows.answer":
          case "workflows.resume":
          case "workflows.cancel": {
            const access = await this.authorizeSettings(
              r,
              stockDisposition("rpc", request.method) === "scoped_write",
              AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)]),
            ).catch(() => null);
            if (r.sockets.get(id) !== socket) continue;
            if (!access) { value = null; break; }
            if (request.method === "workflows.answer" || request.method === "workflows.resume" ||
                request.method === "workflows.cancel") break;
            value = this.containsRegisteredSecret(r, exit.value)
              ? null : stockRecord(scopedWorkflowValue(exit.value, r.scope, clean));
            break;
          }
          case "device.list":
          case "device.configure":
          case "device.detail":
          case "device.open":
          case "device.close":
          case "device.shutdown":
          case "device.action":
          case "peerLinks.names":
          case "threadHandoff.options":
          case "threadHandoff.start":
          case "threadHandoff.cancel":
          case "threadHandoff.adopt": {
            // The reply is the owner's own only while the owner still holds live settings authority.
            if (!this.providerSetupAdmitted(r)) {
              this.failedRpc(r, id, requestId, request.method, "unauthorized");
              continue;
            }
            const ownerAccess = await this.authorizeSettings(
              r,
              stockDisposition("rpc", request.method) === "local_owner_write",
              AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)]),
            ).catch(() => null);
            if (r.sockets.get(id) !== socket) continue;
            if (!ownerAccess || !this.providerSetupAdmitted(r)) {
              this.failedRpc(r, id, requestId, request.method, "unauthorized");
              continue;
            }
            if (this.containsRegisteredSecret(r, exit.value)) {
              value = null;
              break;
            }
            switch (request.method) {
              case "device.list":
              case "device.configure": {
                value = this.deviceState(r, exit.value);
                break;
              }
              case "device.detail":
              case "device.action":
                value = typeof request.payload?.deviceId === "string"
                  ? scopedDeviceDetail(exit.value, request.payload.deviceId, clean) : null;
                break;
              case "device.open": {
                const session = scopedDeviceSession(exit.value, r.scope, clean);
                if (session && r.observedDeviceSessions.size < MAX_OBSERVED_DEVICES) {
                  r.observedDeviceSessions.add(session.deviceId as string);
                }
                value = session;
                break;
              }
              case "peerLinks.names":
                value = scopedPeerLinkNames(exit.value, clean);
                if (value) this.observePeerEnvironments(r, value, "links");
                break;
              case "threadHandoff.options":
                value = scopedThreadHandoffOptions(exit.value, clean);
                if (value) this.observePeerEnvironments(r, value, "options");
                break;
              case "threadHandoff.start":
                value = scopedThreadHandoffResult(exit.value, clean);
                break;
              case "threadHandoff.cancel":
              case "threadHandoff.adopt":
                value = {};
                break;
              default:
                // device.close and device.shutdown succeed with no value.
                break;
            }
            break;
          }
          case "issueTrackers.list":
          case "issues.candidates":
          case "issues.comments":
          case "issues.detail":
          case "issues.linkedThreads":
          case "issues.list":
          case "issues.templates":
          case "issues.comment":
          case "issues.create":
          case "issues.react":
          case "issues.setState":
          case "issues.update":
          case "server.discoverSourceControl":
          case "sourceControl.appAccess":
          case "sourceControl.lookupRepository":
          case "sourceControl.starred":
          case "sourceControl.star":
          case "git.resolvePullRequest":
          case "git.preparePullRequestThread": {
            const outcome = request.method.startsWith("issue")
              ? scopedIssueResult(request.method, exit.value, r.scope, clean, r.familyThreadIds)
              : scopedSourceControlResult(request.method, exit.value, r.scope, clean, (path) => {
                try {
                  return realpathSync(path);
                } catch {
                  return null;
                }
              });
            if (!outcome.ok || this.containsRegisteredSecret(r, outcome.value)) {
              this.failedRpc(r, id, requestId, request.method, "filtered_output");
              continue;
            }
            this.finishRpc(r, id, requestId, outcome.value);
            continue;
          }
          case "assets.createUrl":
            value = this.mintResource(r, request.payload, exit.value);
            break;
          case "attachments.createUploadUrl":
            value = this.mintUpload(r, request.payload, exit.value);
            break;
          case "attachments.delete": {
            const attachment = request.payload?.attachmentId;
            for (const [key, upload] of this.uploads) {
              if (upload.attachmentId === attachment) this.uploads.delete(key);
            }
            if (typeof attachment === "string") {
              r.attachments.delete(attachment);
              r.htmlRenderAttachments.delete(attachment);
            }
            break;
          }
          default:
            return reject();
        }
        if (value === null) {
          this.failedRpc(r, id, requestId, request.method, "filtered_output");
          continue;
        }
        if (request.method === "orchestration.getThreadProjection") {
          this.recordProjectionAttachments(r, value, request.viewThreadId);
        } else if (request.method === "orchestration.getTurnItem") {
          this.recordTurnItemAttachments(r, stockRecord(value)?.item, request.viewThreadId);
        }
        this.finishRpc(r, id, requestId, value);
      } else {
        return reject();
      }
    }
  }

  closeFromRenderer(event: StockCaller, raw: unknown) {
    const { r, input } = this.ref(event, raw);
    this.close(r, safeId(input.id));
  }

  private close(r: Registration, id: string) {
    const socket = r.sockets.get(id);
    if (!socket) return;
    const hadShellOrPendingFamilyInvalidation =
      socket.pendingFamilyInvalidations > 0 ||
      [...socket.requests.values()].some((req) => req.method === "orchestration.subscribeShell");
    r.sockets.delete(id);
    socket.requests.clear();
    socket.syntheticShells.clear();
    socket.tails.clear();
    socket.inFlightRequests = 0;
    socket.pendingFamilyInvalidations = 0;
    if (hadShellOrPendingFamilyInvalidation && isLocalOwnerStockScope(r.scope)) {
      this.invalidateFamilyToRoot(r);
    }
    for (const setup of socket.setup.values()) setup.stop.abort();
    socket.setup.clear();
    try { socket.network.close(); } catch { /* Transport is already gone. */ }
    this.emit(r, { id, kind: "close" });
  }

  private attachmentInput(r: Registration, method: string, raw: unknown): StockRecord | null {
    if (isHostScopedStockBinding(r.scope)) return null;
    const input = stockRecord(raw);
    if (!r.scope.canWrite || r.scope.role === "viewer" || !input || stockDisposition("rpc", method) !== "scoped_write") return null;
    if (method === "attachments.delete") {
      return [...this.uploads.values()].some(upload => upload.attachmentId === input.attachmentId && !upload.uploading)
        ? { attachmentId: input.attachmentId } : null;
    }
    if (typeof input.mimeType !== "string" || !UPLOAD_TYPE.test(input.mimeType) ||
        typeof input.sizeBytes !== "number" || !Number.isSafeInteger(input.sizeBytes) ||
        input.sizeBytes < 1 || input.sizeBytes > MAX_UPLOAD_BYTES ||
        typeof input.name !== "string" || !input.name.trim() || input.name.length > 255 ||
        /[\x00-\x1f\x7f/\\]/.test(input.name) ||
        (input.type !== "file" && (input.type !== undefined && input.type !== "image" || !input.mimeType.startsWith("image/")))) return null;
    return { type: input.type === "file" ? "file" : "image", name: input.name, mimeType: input.mimeType, sizeBytes: input.sizeBytes };
  }

  private mintUpload(r: Registration, input: StockRecord | undefined, raw: unknown) {
    if (isHostScopedStockBinding(r.scope)) return null;
    for (const [key, upload] of this.uploads) {
      if (!upload.uploading && upload.expiresAt <= this.now()) this.uploads.delete(key);
    }
    const result = stockRecord(raw);
    const path = result?.relativeUrl;
    const attachmentId = result?.attachmentId;
    if (r.origin !== "app://commonswarm" || typeof path !== "string" || !path.startsWith(STOCK_UPLOAD_PREFIX) ||
        !/^[\w.-]{3,4096}$/.test(path.slice(STOCK_UPLOAD_PREFIX.length)) ||
        typeof attachmentId !== "string" || !STOCK_ID.test(attachmentId) ||
        typeof result?.expiresAt !== "number" || result.expiresAt <= this.now() ||
        typeof input?.sizeBytes !== "number" || typeof input.mimeType !== "string" ||
        this.uploads.size >= MAX_RESOURCES) return null;
    const id = randomUUID();
    const expiresAt = Math.min(result.expiresAt, this.now() + RESOURCE_TTL);
    this.uploads.set(id, { registration: r, path, expiresAt, attachmentId,
      sizeBytes: input.sizeBytes, mimeType: input.mimeType, uploading: false, uploaded: false });
    return { relativeUrl: STOCK_UPLOAD_PREFIX + id, expiresAt, attachmentId };
  }

  private uploadGrant(url: string): Upload | undefined {
    const prefix = "app://commonswarm" + STOCK_UPLOAD_PREFIX;
    const grant = url.startsWith(prefix) ? this.uploads.get(url.slice(prefix.length)) : undefined;
    if (grant && grant.expiresAt > this.now() && this.current(grant.registration)) return grant;
  }

  async uploadResource(request: Request): Promise<Response> {
    const headers = { "cache-control": "no-store", "x-content-type-options": "nosniff" };
    const grant = this.uploadGrant(request.url);
    if (!grant || request.method !== "POST" || grant.uploading || grant.uploaded || !request.body ||
        request.headers.get("content-type") !== grant.mimeType ||
        stockDisposition("http", "POST /api/attachments/upload/*") !== "scoped_write") {
      return new Response(null, { status: 404, headers });
    }
    const r = grant.registration;
    const signal = AbortSignal.any([request.signal, AbortSignal.timeout(grant.expiresAt - this.now())]);
    const task = this.begin(r, randomUUID(), signal);
    const reader = request.body.getReader();
    const abort = () => { void reader.cancel().catch(() => {}); };
    task.signal.addEventListener("abort", abort, { once: true });
    grant.uploading = true;
    try {
      await this.authorize(r, task.signal, true);
      const bytes = Buffer.alloc(grant.sizeBytes);
      let offset = 0;
      for (;;) {
        const { value, done } = await reader.read();
        task.signal.throwIfAborted();
        if (done) break;
        if (offset + value.byteLength > bytes.byteLength) return reject();
        bytes.set(value, offset);
        offset += value.byteLength;
      }
      if (offset !== bytes.byteLength || (grant.mimeType.startsWith("image/") &&
          detectImageMimeFromMagicBytes(bytes) !== grant.mimeType)) return reject();
      const response = await this.network(r, grant.path, "POST", task.signal, undefined, { bytes, mimeType: grant.mimeType });
      this.rememberCookies(r, response.headers);
      await response.body?.cancel();
      await this.authorize(r, task.signal, true);
      if (!response.ok) return reject();
      grant.uploaded = true;
      r.attachments.add(grant.attachmentId);
      return new Response(null, { status: 204, headers });
    } catch {
      return new Response(null, { status: 404, headers });
    } finally {
      grant.uploading = false;
      task.signal.removeEventListener("abort", abort);
      abort();
      task.end();
    }
  }

  private mintResource(r: Registration, requestPayload: StockRecord | undefined, raw: unknown) {
    if (isHostScopedStockBinding(r.scope)) return null;
    const asset = stockRecord(raw);
    const path = asset?.relativeUrl;
    const engineExpiry = asset?.expiresAt;
    if (r.origin !== "app://commonswarm" || typeof path !== "string" || !RESOURCE_PATH.test(path) ||
        path.split("/").some((part) => /^(?:\.|%2e){1,2}$/i.test(part)) ||
        /%(?![0-9a-f]{2})|%2f|%5c|%25/i.test(path) ||
        typeof engineExpiry !== "number" || engineExpiry <= this.now()) return null;
    const requested = stockRecord(requestPayload?.resource);
    const disposition =
      requested?.disposition === "inline" || requested?.disposition === "attachment"
        ? requested.disposition
        : undefined;
    const requestedAttachmentId =
      requested?._tag === "attachment" && typeof requested.attachmentId === "string"
        ? requested.attachmentId
        : null;
    const allowHtmlRender =
      requestedAttachmentId !== null &&
      r.htmlRenderAttachments.has(requestedAttachmentId) &&
      requested?.mimeType === "text/html" &&
      disposition === "inline";
    if (this.resources.size >= MAX_RESOURCES) this.resources.delete(this.resources.keys().next().value!);
    const id = randomUUID();
    const expiresAt = Math.min(engineExpiry, this.now() + RESOURCE_TTL);
    this.resources.set(id, {
      registration: r,
      path,
      expiresAt,
      ...(disposition ? { disposition } : {}),
      allowHtmlRender,
    });
    // An MCP App document keeps the engine's per-document proof, which the document's own
    // handshake checks. The document is served as bytes the parent reads, never as a page.
    const proof = requested?.renderIntent === "mcp-app" && typeof asset?.mcpAppDocumentProof === "string" &&
      MCP_APP_DOCUMENT_PROOF.test(asset.mcpAppDocumentProof) ? asset.mcpAppDocumentProof : undefined;
    return { relativeUrl: STOCK_RESOURCE_PREFIX + id, expiresAt, ...(proof ? { mcpAppDocumentProof: proof } : {}) };
  }

  private resource(url: string): Resource | undefined {
    const prefix = "app://commonswarm" + STOCK_RESOURCE_PREFIX;
    if (!url.startsWith(prefix)) return undefined;
    const rest = url.slice(prefix.length);
    const queryIndex = rest.indexOf("?");
    const key = queryIndex === -1 ? rest : rest.slice(0, queryIndex);
    const query = queryIndex === -1 ? "" : rest.slice(queryIndex + 1);
    if (!/^[a-f0-9-]{36}$/.test(key)) return undefined;
    if (query && !SCOPED_RESOURCE_QUERY.test(query)) return undefined;
    const resource = this.resources.get(key);
    if (!resource || resource.expiresAt <= this.now() || !this.current(resource.registration)) return undefined;
    return resource;
  }

  /**
   * The registration a device hub proxy URL belongs to, while it may still use the hub: the
   * current local owner with provider setup admitted and device support on.
   */
  private deviceHubRegistration(url: string): Registration | undefined {
    const prefix = STOCK_DEVICE_HUB_ORIGIN + STOCK_DEVICE_HUB_PREFIX;
    const r = this.registration;
    if (!url.startsWith(prefix) || !r || !this.current(r)) return undefined;
    const key = url.slice(prefix.length).split(/[/?]/, 1)[0];
    return key === r.deviceHubKey && this.providerSetupAdmitted(r) && r.deviceSupportEnabled ? r : undefined;
  }

  private previewAdmitted(r: Registration): boolean {
    return Boolean(this.options.previewFence &&
      !isHostScopedStockBinding(r.scope) && this.providerSetupAdmitted(r));
  }

  private previewThread(r: Registration, thread: unknown): thread is string {
    return this.previewAdmitted(r) && (thread === r.scope.threadId ||
      (!this.hasPendingFamilyInvalidation(r) && this.sideChatTarget(r, thread) !== null));
  }

  private async previewAuthority(r: Registration, signal: AbortSignal, live: () => boolean) {
    const fence = this.options.previewFence;
    if (!fence || !live()) return reject();
    await this.authorize(r, signal, true);
    const check = await fence(r.context, r.scope, signal);
    const dispatch = () => {
      if (signal.aborted || !this.current(r) || !live()) return reject();
      check();
    };
    dispatch();
    return dispatch;
  }

  private closeTabStreams(r: Registration, thread: string, tabId: string) {
    for (const [id, stream] of r.previewStreams) {
      if (stream.threadId === thread && stream.tabId === tabId) this.closePreview(r, id, 4404);
    }
  }

  private *sideChatStreams(r: Registration) {
    for (const [id, socket] of r.sockets) {
      for (const [key, request] of socket.requests) {
        if (request.viewThreadId && stockDisposition("subscription", request.method) === "scoped_stream") {
          yield { id, socket, key, request };
        }
      }
    }
  }

  // A quiet thread subscription may be the only open stream for this registration.
  private watchSideChats(r: Registration) {
    if (r.sideChatTimer || !this.current(r)) return;
    r.sideChatTimer = setTimeout(async () => {
      if (!this.current(r) || this.sideChatStreams(r).next().done) {
        r.sideChatTimer = undefined;
        return;
      }
      try {
        await this.refreshSideChats(r, AbortSignal.any([r.stop.signal, AbortSignal.timeout(DEADLINE)]));
      } catch {
        if (this.current(r)) this.invalidateFamilyToRoot(r);
      } finally {
        r.sideChatTimer = undefined;
        this.watchSideChats(r);
      }
    }, DEVICE_HUB_SETTINGS_RECHECK_MS);
    r.sideChatTimer.unref();
  }

  private sweepPreviews(r: Registration) {
    for (const [id, stream] of r.previewStreams) {
      if (!this.previewThread(r, stream.threadId)) this.closePreview(r, id, 4404);
    }
    const invalidating = this.hasPendingFamilyInvalidation(r);
    for (const { id, socket, key, request } of this.sideChatStreams(r)) {
      if (!invalidating && this.sideChatTarget(r, request.viewThreadId)) continue;
      socket.requests.delete(key);
      try {
        socket.network.send(JSON.stringify({ _tag: "Interrupt", requestId: request.wireId }));
      } catch {
        this.close(r, id);
        continue;
      }
      this.failedRpc(r, id, request.wireId, request.method, "unauthorized");
    }
  }

  private closePreview(r: Registration, id: string, code: number) {
    const stream = r.previewStreams.get(id);
    if (!stream) return;
    r.previewStreams.delete(id);
    r.previewHandles.close(stream);
    stream.stop.abort();
    clearInterval(stream.timer);
    stream.socket?.terminate();
    this.emit(r, { kind: "stream", id: r.id, stream: id, type: "close",
      code: [1000, 1008, 4401, 4404, 4500].includes(code) ? code : 1011 });
  }

  // Count IPC deliveries until preload confirms receipt, and WS writes until their callbacks run.
  private reservePreview(r: Registration, id: string, stream: PreviewStream, bytes: number) {
    let total = bytes;
    for (const entry of r.previewStreams.values()) total += entry.queued;
    if (stream.queued + bytes > STOCK_PREVIEW_STREAM_QUEUE_BYTES || total > STOCK_PREVIEW_REGISTRATION_QUEUE_BYTES ||
        stream.pending.size >= 256) {
      this.closePreview(r, id, 1008);
      return false;
    }
    stream.queued += bytes;
    return true;
  }

  async stockStream(event: StockCaller, raw: unknown): Promise<void> {
    const { r, input } = this.ref(event, raw);
    const cmd = previewCommand(input, r.deviceHubKey);
    if (!cmd || !this.previewAdmitted(r) ||
        stockDisposition("http", "GET /api/preview-stream/*") !== "scoped_stream") return reject();
    const id = cmd.stream;
    const existing = r.previewStreams.get(id);
    if (cmd.action !== "open") {
      if (!existing || !this.previewThread(r, existing.threadId)) return reject();
      if (cmd.action === "close") return this.closePreview(r, id, 1000);
      if (cmd.action === "received") {
        const bytes = existing.pending.get(cmd.receipt);
        if (!bytes) return reject();
        existing.pending.delete(cmd.receipt);
        existing.queued -= bytes;
        return;
      }
      if (cmd.action === "popup") {
        const open = this.options.openPreviewExternal;
        const signal = AbortSignal.any([existing.stop.signal, r.stop.signal, AbortSignal.timeout(DEADLINE)]);
        const fence = await this.previewAuthority(r, signal, () => r.previewStreams.get(id) === existing);
        const tabId = r.previewHandles.takePopup(existing, cmd.handle);
        const url = tabId && r.previewTabs.popup(existing.threadId, existing.tabId, tabId);
        if (!url || !open) return reject();
        fence();
        return open(url);
      }
      if (cmd.action !== "send" || existing.socket?.readyState !== 1) return reject();
      const bytes = Buffer.byteLength(cmd.frame);
      if (!this.reservePreview(r, id, existing, bytes)) return reject();
      existing.socket.send(cmd.frame, (error) => {
        existing.queued -= bytes;
        if (error && r.previewStreams.get(id) === existing) this.closePreview(r, id, 1011);
      });
      return;
    }
    if (existing || r.previewStreams.size >= STOCK_PREVIEW_MAX_STREAMS || !this.previewThread(r, cmd.target.threadId) ||
        !r.previewTabs.has(cmd.target.threadId, cmd.target.tabId)) {
      return reject();
    }
    const stream: PreviewStream = { ...cmd.target, stop: new AbortController(), pending: new Map(), queued: 0 };
    r.previewStreams.set(id, stream);
    const live = () => this.current(r) && r.previewStreams.get(id) === stream && this.previewThread(r, stream.threadId);
    const close = (code: number) => {
      if (r.previewStreams.get(id) === stream) this.closePreview(r, id, code);
    };
    const authorize = (signal: AbortSignal) => this.previewAuthority(r, signal, live);
    const timeout = () => AbortSignal.any([r.stop.signal, stream.stop.signal, AbortSignal.timeout(DEADLINE)]);
    try {
      const setup = timeout();
      const ticket = await previewTicket(r.lease, setup, authorize, (value) => {
        const retire = this.registerPreviewTicket(r, value);
        stream.stop.signal.addEventListener("abort", retire, { once: true });
      });
      if (!live()) return reject();
      const beforeDispatch = await authorize(setup);
      const socket = await connectAuthenticatedEngine(r.lease, setup, async () => {}, {
        path: stockPreviewEngineStreamPath(stream, ticket), maxPayload: STOCK_PREVIEW_SOCKET_MAX_PAYLOAD, beforeDispatch,
      });
      if (!live()) { socket.terminate(); return reject(); }
      stream.socket = socket;
      socket.once("error", () => close(1011));
      socket.once("close", (code) => close(code));
      socket.once("open", () => {
        if (!live()) return close(4404);
        this.emit(r, { kind: "stream", id: r.id, stream: id, type: "open" });
      });
      socket.on("message", (data, binary) => {
        if (!live()) return close(4404);
        const bytes = Array.isArray(data) ? Buffer.concat(data) : Buffer.isBuffer(data) ? data : Buffer.from(data);
        if ([...r.secretValues].some((secret) => bytes.includes(secret))) return;
        let payload: { frame: string } | { binary: Uint8Array };
        if (binary) {
          if (!isStockPreviewFrame(bytes)) {
            // The timing probe is empty. Acknowledge locally so it cannot stall the engine.
            if (!bytes.length && socket.readyState === 1) socket.send('{"type":"ack"}');
            return;
          }
          payload = { binary: new Uint8Array(bytes) };
        } else {
          const frame = stockPreviewEngineEvent(bytes.toString("utf8"), r.previewHandles, stream);
          if (!frame || this.containsRegisteredSecret(r, frame) || !this.clean(r, frame)) return;
          payload = { frame };
        }
        const size = "binary" in payload ? payload.binary.byteLength : Buffer.byteLength(payload.frame);
        if (!this.reservePreview(r, id, stream, size)) return;
        const receipt = randomUUID();
        stream.pending.set(receipt, size);
        this.emit(r, { kind: "stream", id: r.id, stream: id, type: "message", receipt, ...payload });
      });
      let checking = false;
      stream.timer = setInterval(() => {
        if (checking) return close(1008);
        checking = true;
        const signal = timeout();
        void (async () => {
          if (stream.threadId !== r.scope.threadId) await this.refreshSideChats(r, signal);
          await authorize(signal);
        })().catch(() => close(1008)).finally(() => { checking = false; });
      }, DEVICE_HUB_SETTINGS_RECHECK_MS);
      stream.timer.unref?.();
    } catch {
      close(1008);
      return reject();
    }
  }

  private previewGrant(url: string, method: string) {
    const r = this.registration;
    if (!r?.admitted || !this.current(r)) return null;
    const route = method === "GET" ? "GET /api/preview-stream/*" : "POST /api/preview-stream/upload";
    if (stockDisposition("http", route) !== (method === "GET" ? "scoped_stream" : "scoped_write")) return null;
    const grant = r.previewHandles.resolve(r.deviceHubKey, url, method);
    return grant && this.previewThread(r, grant.source.threadId) ? { r, grant } : null;
  }

  allowsResourceRequest(
    url: string,
    sender: unknown,
    frame: unknown,
    options?: { readonly allowSubFrame?: boolean },
  ): boolean {
    if (url.startsWith(STOCK_PREVIEW_ORIGIN + STOCK_PREVIEW_PREFIX)) {
      const owner = (this.previewGrant(url, "GET") ?? this.previewGrant(url, "POST"))?.r;
      return Boolean(!options?.allowSubFrame && owner && owner.window === sender && owner.frame === frame);
    }
    const hub = options?.allowSubFrame === true ? undefined : this.deviceHubRegistration(url);
    if (hub) return hub.window === sender && hub.frame === frame;
    const resourceGrant = this.resource(url);
    if (options?.allowSubFrame === true) {
      const r = resourceGrant?.registration;
      if (!r || r.window !== sender || resourceGrant.disposition === "attachment") return false;
      return (
        frame !== r.frame &&
        typeof frame === "object" &&
        frame !== null &&
        (frame as { readonly parent?: unknown }).parent === r.frame
      );
    }
    const uploadGrant = resourceGrant ? undefined : this.uploadGrant(url);
    const r = (resourceGrant ?? uploadGrant)?.registration;
    return Boolean(r && r.window === sender && r.frame === frame);
  }

  /**
   * Proxies one device hub request for the local owner. Settings authority is read before the
   * engine call and again on every chunk, the device must be one the engine listed, and a body
   * holding a registered secret ends the stream.
   */
  private async readDeviceHub(request: Request, r: Registration): Promise<Response> {
    const missing = () => new Response(null, { status: 404, headers: { "cache-control": "no-store" } });
    const hub = stockDeviceHubRequest(request.url, request.method);
    const admitted = () =>
      this.current(r) && this.providerSetupAdmitted(r) && r.deviceSupportEnabled &&
      Boolean(hub && hub.key === r.deviceHubKey && hub.deviceIds.every((device) => r.observedDevices.has(device)));
    if (!hub || !admitted()) return missing();
    let task: ReturnType<StockEngineBridge["begin"]> | undefined;
    try {
      let upload: { bytes: Uint8Array; mimeType: string } | undefined;
      if (hub.method === "POST") {
        const type = request.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
        const bytes = new Uint8Array(await request.arrayBuffer());
        if (type !== "application/json" || bytes.byteLength > STOCK_DEVICE_HUB_MAX_BODY) return missing();
        upload = { bytes, mimeType: "application/json" };
      }
      task = this.begin(r, randomUUID(), request.signal);
      const activeTask = task;
      const authorized = async () => {
        await this.authorize(r, activeTask.signal);
        await this.authorizeSettings(r, hub.method === "POST", activeTask.signal);
        if (!admitted()) return reject();
      };
      await authorized();
      const response = await requestStockEngine(r.lease, hub.enginePath, hub.method, task.signal, authorized, undefined, upload);
      await authorized();
      // Settings authority is read again on this cadence while a long-lived stream flows, so a
      // Desktop policy change stops it within one interval instead of at the next request.
      const settingsCheckedAt = this.now();
      const headers = stockDeviceHubResponseHeaders(response.headers);
      if (response.status < 200 || response.status >= 300 || !headers || !response.body) {
        await response.body?.cancel();
        task.end();
        return new Response(null, {
          status: response.status === 401 || response.status === 403 ? 403 : 404,
          headers: { "cache-control": "no-store" },
        });
      }
      return this.ownerBody(r, activeTask, response, headers, admitted,
        () => this.authorizeSettings(r, hub.method === "POST", activeTask.signal), settingsCheckedAt, "Device hub unavailable.");
    } catch {
      task?.end();
      return missing();
    }
  }

  private ownerBody(
    r: Registration, activeTask: ReturnType<StockEngineBridge["begin"]>, response: Response, headers: Headers,
    admitted: () => boolean, recheck: () => Promise<unknown>, settingsCheckedAt: number, errorMessage: string,
  ) {
    const reader = response.body!.getReader();
    let abort: () => void;
    const finish = () => {
      activeTask.signal.removeEventListener("abort", abort);
      void reader.cancel().catch(() => {});
      activeTask.end();
    };
    let tail = Buffer.alloc(0);
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        abort = () => {
          controller.error(new Error(errorMessage));
          finish();
        };
        activeTask.signal.addEventListener("abort", abort, { once: true });
      },
      pull: async (controller) => {
        try {
          for (;;) {
            const next = await reader.read();
            await this.authorize(r, activeTask.signal);
            activeTask.signal.throwIfAborted();
            if (!admitted()) return reject();
            if (this.now() - settingsCheckedAt >= DEVICE_HUB_SETTINGS_RECHECK_MS) {
              await recheck();
              settingsCheckedAt = this.now();
              activeTask.signal.throwIfAborted();
              if (!admitted()) return reject();
            }
            if (next.done) {
              if (tail.length) controller.enqueue(new Uint8Array(tail));
              finish();
              controller.close();
              return;
            }
            const bytes = Buffer.concat([tail, next.value]);
            let held = 0;
            for (const secret of r.secretValues) {
              const needle = Buffer.from(secret);
              if (bytes.includes(needle)) return reject();
              for (let length = Math.min(bytes.length, needle.length - 1); length > held; length--) {
                if (bytes.subarray(-length).equals(needle.subarray(0, length))) {
                  held = length;
                  break;
                }
              }
            }
            tail = Buffer.from(bytes.subarray(bytes.length - held));
            if (bytes.length > held) {
              controller.enqueue(new Uint8Array(bytes.subarray(0, bytes.length - held)));
              return;
            }
          }
        } catch {
          finish();
          controller.error(new Error(errorMessage));
        }
      },
      cancel: finish,
    }, { highWaterMark: 0 });
    return new Response(body, { status: response.status, headers });
  }

  private async readPreview(request: Request): Promise<Response> {
    const missing = () => new Response(null, { status: 404, headers: { "cache-control": "no-store" } });
    const resolved = this.previewGrant(request.url, request.method);
    if (!resolved) return missing();
    const { r, grant } = resolved;
    const live = () => this.previewGrant(request.url, request.method)?.grant === grant;
    const authorize = (signal: AbortSignal) => this.previewAuthority(r, signal, live);
    const upload = grant.kind === "chooser";
    if (upload && r.previewUploads >= MAX_PREVIEW_UPLOADS) return missing();
    if (upload) r.previewUploads++;
    let task: ReturnType<StockEngineBridge["begin"]> | undefined;
    let retire: (() => void) | undefined;
    const end = () => {
      retire?.();
      retire = undefined;
      task?.end();
    };
    try {
      task = this.begin(r, randomUUID(), AbortSignal.any([request.signal, grant.source.stop.signal]));
      const { signal } = task;
      const response = await previewTransfer(request, grant, r.lease, signal, authorize, (ticket) => {
        retire = this.registerPreviewTicket(r, ticket);
      });
      if (signal.aborted || !live()) {
        await response.body?.cancel();
        return reject();
      }
      if (upload) {
        r.previewHandles.withdraw(grant.source, "chooser", grant.engineId);
        end();
        return response;
      }
      return this.ownerBody(r, { signal, end }, response, response.headers, live, () => authorize(signal),
        this.now(), "Resource unavailable.");
    } catch {
      end();
      return missing();
    } finally {
      if (upload) r.previewUploads--;
    }
  }

  async readResource(request: Request): Promise<Response> {
    const missing = () => new Response(null, { status: 404, headers: { "cache-control": "no-store" } });
    if (request.url.startsWith(STOCK_PREVIEW_ORIGIN + STOCK_PREVIEW_PREFIX)) return this.readPreview(request);
    const hub = this.deviceHubRegistration(request.url);
    if (hub) return this.readDeviceHub(request, hub);
    const grant = this.resource(request.url);
    if (!grant || (request.method !== "GET" && request.method !== "HEAD")) return missing();
    const r = grant.registration;
    const range = request.headers.get("range");
    if (range !== null && (!/^bytes=(?:\d{1,15}-\d{0,15}|-\d{1,15})$/.test(range) || request.method !== "GET")) {
      return new Response(null, { status: 416, headers: { "cache-control": "no-store" } });
    }
    let task: ReturnType<StockEngineBridge["begin"]> | undefined;
    try {
      const signal = AbortSignal.any([request.signal, AbortSignal.timeout(grant.expiresAt - this.now())]);
      task = this.begin(r, randomUUID(), signal);
      await this.authorize(r, task.signal);
      const response = await this.network(r, grant.path, request.method, task.signal, range ?? undefined);
      this.rememberCookies(r, response.headers);
      await this.authorize(r, task.signal);
      task.signal.throwIfAborted();
      if (![200, 206, 416].includes(response.status)) {
        await response.body?.cancel();
        task.end();
        return missing();
      }
      const length = Number(response.headers.get("content-length"));
      if (!Number.isFinite(length) || length > MAX_UPLOAD_BYTES) return reject();
      const type = response.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase() ?? "";
      const forcedDownload = grant.disposition === "attachment";
      const isHtmlRender = !forcedDownload && grant.allowHtmlRender && SANDBOXED_HTML_RENDER.test(type);
      const isInlinePreview = !forcedDownload && !isHtmlRender && (INLINE_MEDIA.test(type) || INLINE_PREVIEW_MIME.test(type));
      const headers = new Headers({
        "cache-control": "no-store",
        "content-security-policy": isHtmlRender
          ? SANDBOXED_HTML_RENDER_CSP
          : isInlinePreview
            ? INLINE_PREVIEW_CSP
            : DEFAULT_RESOURCE_CSP,
        "x-content-type-options": "nosniff",
        "accept-ranges": "bytes",
      });
      headers.set("content-type", isHtmlRender ? "text/html; charset=utf-8" : isInlinePreview ? type : "application/octet-stream");
      headers.set("content-disposition", isHtmlRender || isInlinePreview ? "inline" : 'attachment; filename="attachment"');
      for (const name of ["content-length", "content-range"]) {
        const value = response.headers.get(name);
        if (value && /^(?:\d+|bytes (?:\d+-\d+|\*)\/\d+)$/.test(value)) headers.set(name, value);
      }
      if (request.method === "HEAD" || response.status === 416 || !response.body) {
        if (response.status === 416) headers.delete("content-length");
        await response.body?.cancel();
        task.signal.throwIfAborted();
        task.end();
        return new Response(null, { status: response.status, headers });
      }
      const reader = response.body.getReader();
      const activeTask = task;
      let abort: () => void;
      const finish = () => {
        activeTask.signal.removeEventListener("abort", abort);
        void reader.cancel().catch(() => {});
        activeTask.end();
      };
      let tail = Buffer.alloc(0);
      let total = 0;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          abort = () => {
            controller.error(new Error("Scoped resource unavailable."));
            finish();
          };
          activeTask.signal.addEventListener("abort", abort, { once: true });
        },
        pull: async (controller) => {
          try {
            for (;;) {
              const next = await reader.read();
              await this.authorize(r, activeTask.signal);
              activeTask.signal.throwIfAborted();
              if (next.done) {
                if (tail.length) controller.enqueue(new Uint8Array(tail));
                finish();
                controller.close();
                return;
              }
              total += next.value.byteLength;
              if (total > MAX_UPLOAD_BYTES) return reject();
              const bytes = Buffer.concat([tail, next.value]);
              let held = 0;
              for (const secret of r.secretValues) {
                const needle = Buffer.from(secret);
                if (bytes.includes(needle)) return reject();
                // A chunk boundary must never release the start of a credential.
                for (let length = Math.min(bytes.length, needle.length - 1); length > held; length--) {
                  if (bytes.subarray(-length).equals(needle.subarray(0, length))) {
                    held = length;
                    break;
                  }
                }
              }
              tail = Buffer.from(bytes.subarray(bytes.length - held));
              if (bytes.length > held) {
                controller.enqueue(new Uint8Array(bytes.subarray(0, bytes.length - held)));
                return;
              }
            }
          } catch {
            finish();
            controller.error(new Error("Scoped resource unavailable."));
          }
        },
        cancel: finish,
      }, { highWaterMark: 0 });
      return new Response(body, { status: response.status, headers });
    } catch {
      task?.end();
      return missing();
    }
  }
}
