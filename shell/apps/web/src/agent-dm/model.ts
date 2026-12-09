/**
 * Pure domain & presenter logic for CommonSwarm Web/Desktop Literal Agent DM (`<AgentThreadView>`),
 * Multi-Host Device Grouping (`AgentsView`), Bidirectional `Waiting on you` Sync, and Stage 2
 * `WorkspaceStatusBeaconStore` resolution.
 *
 * Strictly zero DOM, zero Node-only imports, zero WASM, and zero side effects so every security
 * and routing invariant is directly verifiable in pure Node tests.
 */
import type {
  ActiveFeedTarget,
  AgentSeatRecord,
  ConversationRecord,
  WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  agentStatusIndicator,
  groupAgentsByOwner,
  type AgentClock,
  type AgentGroup,
  type AgentStatusIndicator,
  type HostBindingStatusInput,
  type WorkspaceOverview,
} from "../../../../packages/runtime/src/index.ts";
import {
  MAX_DM_IMAGE_BYTES,
  RUNTIME_MODES,
  collectOwnerWaitingMirrorItems,
  detectImageMimeFromMagicBytes,
  encodeModelOptionSelections,
  isRuntimeMode,
  isRuntimeModeAboveLimit,
  type AgentStatusBeacon,
  type AgentThreadBindingDescriptor,
  type AgentThreadStore,
  type AgentThreadStoreState,
  type DiffHunk,
  type DmImageMime,
  type HostDeviceDescriptor,
  type HostDeviceShellStoreState,
  type HostProjectSummary,
  type HostScheduledTask,
  type HostThreadKind,
  type HostThreadSummary,
  type LinkedPr,
  type ModelOptionSelection,
  type ModelSelection,
  type OfflineQueuedOwnerTurn,
  type OwnerWaitingMirrorItem,
  type OwnerWaitingMirrorSource,
  type RuntimeMode,
  type ToolActivity,
  type TurnItem,
  type WorkspaceStatusBeaconStore,
} from "../../../../packages/session-client/src/index.ts";
import {
  classifyToolActivity,
  commandDisplayText,
  orderDiffFilesForReview,
  unquoteGitPatchPath,
} from "../../../../packages/upstream-orchestration/src/client-runtime.ts";

/* ---------------- Text & URL Safety ---------------- */

/**
 * Strip ASCII control characters (preserving `\t` and `\n`) and Unicode bidirectional override
 * controls (Trojan-Source defense) before rendering untrusted host/diff/tool strings.
 */
const UNSAFE_DISPLAY_CHARS_RE =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu;

export function sanitizeDisplayText(value: string): string {
  return value.replace(UNSAFE_DISPLAY_CHARS_RE, "");
}

/**
 * Sanitize multiline terminal/tool output: normalize CR/CRLF line breaks to `\n` while
 * stripping unsafe control and Unicode bidi override characters (preserving `\n` and `\t`).
 */
export function sanitizeMultilineDisplayText(value: string): string {
  return value.replace(/\r\n?/g, "\n").replace(UNSAFE_DISPLAY_CHARS_RE, "");
}

/**
 * Strictly validate an external Linked PR URL.
 * Accepts ONLY `https://` URLs with a non-empty hostname and zero embedded credentials or
 * control characters. Rejects `javascript:`, `data:`, `http:`, `vbscript:`, `file:`, `blob:`, etc.
 */
export function safeLinkedPrUrl(rawUrl: string): string | null {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || UNSAFE_DISPLAY_CHARS_RE.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  if (!parsed.hostname || parsed.hostname.trim().length === 0) return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  return parsed.toString();
}

export interface NormalizedLinkedPr {
  readonly key: string;
  readonly host: string | null;
  readonly repository: string;
  readonly number: number;
  readonly state: LinkedPr["state"];
  readonly safeUrl: string | null;
  readonly title: string | null;
  readonly checksState: string | null;
  readonly reviewDecision: string | null;
  readonly watching: boolean;
  readonly watchUntil: "checks" | "merged" | null;
  readonly failedChecks: readonly string[];
}

export function normalizeLinkedPrs(prs: readonly LinkedPr[]): readonly NormalizedLinkedPr[] {
  const seen = new Set<string>();
  const out: NormalizedLinkedPr[] = [];
  for (const pr of prs) {
    const repo = sanitizeDisplayText(pr.repository).trim();
    if (!repo || !Number.isSafeInteger(pr.number) || pr.number < 1) continue;
    const key = `${repo.toLowerCase()}#${pr.number}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const safeUrl = safeLinkedPrUrl(pr.url);
    const host =
      typeof pr.host === "string" && pr.host.trim().length > 0
        ? sanitizeDisplayText(pr.host).trim()
        : safeUrl
          ? new URL(safeUrl).hostname
          : null;
    out.push(
      Object.freeze({
        key,
        host,
        repository: repo,
        number: pr.number,
        state: pr.state === "merged" || pr.state === "closed" ? pr.state : "open",
        safeUrl,
        title: typeof pr.title === "string" && pr.title.trim().length > 0 ? sanitizeDisplayText(pr.title).trim() : null,
        checksState:
          typeof pr.checksState === "string" && pr.checksState.trim().length > 0
            ? sanitizeDisplayText(pr.checksState).trim()
            : null,
        reviewDecision:
          typeof pr.reviewDecision === "string" && pr.reviewDecision.trim().length > 0
            ? sanitizeDisplayText(pr.reviewDecision).trim()
            : null,
        watching: pr.watching === true,
        watchUntil: pr.watchUntil === "merged" ? "merged" : pr.watching ? "checks" : null,
        failedChecks: Array.isArray(pr.failedChecks)
          ? Object.freeze(pr.failedChecks.map((c) => sanitizeDisplayText(c).trim()).filter(Boolean))
          : Object.freeze([]),
      }),
    );
  }
  return Object.freeze(out);
}

/* ---------------- Pure-TS Unified Diff Parser ---------------- */

export const MAX_DIFF_LINES_PER_FILE = 1_000;

export type DiffLineKind = "hunk" | "add" | "del" | "context" | "meta";

export interface ParsedDiffLine {
  readonly kind: DiffLineKind;
  readonly oldLine: number | null;
  readonly newLine: number | null;
  readonly prefix: string;
  readonly text: string;
}

export interface ParsedDiffFile {
  readonly filePath: string;
  readonly additions: number;
  readonly deletions: number;
  readonly hunkCount: number;
  readonly truncatedCount: number;
  readonly lines: readonly ParsedDiffLine[];
}

const HUNK_HEADER_RE = /^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$/u;

export function parseUnifiedDiffPatch(
  filePath: string,
  patch: string,
  maxLines: number = MAX_DIFF_LINES_PER_FILE,
): ParsedDiffFile {
  const safePath = sanitizeDisplayText(unquoteGitPatchPath(filePath)).trim() || "(unnamed file)";
  const rawLines = patch.replace(/\r\n/g, "\n").split("\n");
  // Drop a single trailing empty element produced by a trailing newline in unified patches.
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === "") {
    rawLines.pop();
  }

  const lines: ParsedDiffLine[] = [];
  let additions = 0;
  let deletions = 0;
  let hunkCount = 0;
  let truncatedCount = 0;
  let oldCursor: number | null = null;
  let newCursor: number | null = null;
  let inHunk = false;

  for (const rawLine of rawLines) {
    const clean = sanitizeDisplayText(rawLine);
    const hunkMatch = HUNK_HEADER_RE.exec(clean);
    if (hunkMatch) {
      inHunk = true;
      hunkCount += 1;
      oldCursor = Number.parseInt(hunkMatch[1]!, 10);
      newCursor = Number.parseInt(hunkMatch[3]!, 10);
      if (lines.length < maxLines) {
        lines.push(
          Object.freeze({
            kind: "hunk",
            oldLine: null,
            newLine: null,
            prefix: "@@",
            text: clean,
          }),
        );
      } else {
        truncatedCount += 1;
      }
      continue;
    }

    if (
      !inHunk &&
      (clean.startsWith("diff --git ") ||
        clean.startsWith("index ") ||
        clean.startsWith("--- ") ||
        clean.startsWith("+++ ") ||
        clean.startsWith("new file mode ") ||
        clean.startsWith("deleted file mode "))
    ) {
      if (lines.length < maxLines) {
        lines.push(
          Object.freeze({
            kind: "meta",
            oldLine: null,
            newLine: null,
            prefix: "",
            text: clean,
          }),
        );
      } else {
        truncatedCount += 1;
      }
      continue;
    }

    if (clean.startsWith("+") && !clean.startsWith("+++ ")) {
      additions += 1;
      const lineNo = newCursor;
      if (newCursor !== null) newCursor += 1;
      if (lines.length < maxLines) {
        lines.push(
          Object.freeze({
            kind: "add",
            oldLine: null,
            newLine: lineNo,
            prefix: "+",
            text: clean.slice(1),
          }),
        );
      } else {
        truncatedCount += 1;
      }
      continue;
    }

    if (clean.startsWith("-") && !clean.startsWith("--- ")) {
      deletions += 1;
      const lineNo = oldCursor;
      if (oldCursor !== null) oldCursor += 1;
      if (lines.length < maxLines) {
        lines.push(
          Object.freeze({
            kind: "del",
            oldLine: lineNo,
            newLine: null,
            prefix: "-",
            text: clean.slice(1),
          }),
        );
      } else {
        truncatedCount += 1;
      }
      continue;
    }

    if (clean.startsWith("\\ ")) {
      if (lines.length < maxLines) {
        lines.push(
          Object.freeze({
            kind: "meta",
            oldLine: null,
            newLine: null,
            prefix: "\\",
            text: clean.slice(2),
          }),
        );
      } else {
        truncatedCount += 1;
      }
      continue;
    }

    const oldNo = oldCursor;
    const newNo = newCursor;
    if (oldCursor !== null) oldCursor += 1;
    if (newCursor !== null) newCursor += 1;
    if (lines.length < maxLines) {
      lines.push(
        Object.freeze({
          kind: "context",
          oldLine: oldNo,
          newLine: newNo,
          prefix: " ",
          text: clean.startsWith(" ") ? clean.slice(1) : clean,
        }),
      );
    } else {
      truncatedCount += 1;
    }
  }

  return Object.freeze({
    filePath: safePath,
    additions,
    deletions,
    hunkCount,
    truncatedCount,
    lines: Object.freeze(lines),
  });
}

export function parseUnifiedDiffHunks(
  hunks: readonly DiffHunk[],
  maxLinesPerFile: number = MAX_DIFF_LINES_PER_FILE,
): readonly ParsedDiffFile[] {
  const parsed = hunks.map((hunk) => parseUnifiedDiffPatch(hunk.filePath, hunk.patch, maxLinesPerFile));
  if (parsed.length <= 1) {
    return Object.freeze(parsed);
  }
  const ordered = orderDiffFilesForReview(
    parsed.map((file) => ({
      file,
      additionLines: file.lines.filter((line) => line.kind === "add").map((line) => line.text),
      deletionLines: file.lines.filter((line) => line.kind === "del").map((line) => line.text),
    })),
    (entry) => entry.file.filePath,
  ).map((entry) => entry.file);
  return Object.freeze(ordered);
}

/* ---------------- Work-Log Projection (`TurnWorkItem`) ---------------- */

export interface TurnWorkItem {
  readonly activityId: string;
  readonly toolKind: string;
  readonly label: string;
  readonly status: ToolActivity["status"];
  readonly summary: string | null;
  readonly command: string | null;
  readonly output: string | null;
  readonly exitCode: number | null;
  readonly detail: string | null;
  readonly bodyTruncated: boolean;
  readonly expandable: boolean;
}

export function formatToolKindLabel(toolKind: string): string {
  const clean = sanitizeDisplayText(toolKind).trim();
  if (!clean) return "Tool";
  return clean.replace(/[_./]+/g, " ");
}

export function projectToolActivitiesToWorkLog(
  activities: readonly ToolActivity[],
): readonly TurnWorkItem[] {
  return Object.freeze(
    activities.map((activity) => {
      const command =
        typeof activity.command === "string" && activity.command.trim().length > 0
          ? sanitizeDisplayText(commandDisplayText(activity.command.trim()))
          : null;
      const output =
        typeof activity.output === "string" && activity.output.length > 0
          ? sanitizeMultilineDisplayText(activity.output)
          : null;
      const detail =
        typeof activity.detail === "string" && activity.detail.length > 0
          ? sanitizeMultilineDisplayText(activity.detail)
          : null;
      const exitCode =
        typeof activity.exitCode === "number" && Number.isFinite(activity.exitCode)
          ? activity.exitCode
          : null;
      const bodyTruncated = activity.bodyTruncated === true;
      return Object.freeze({
        activityId: activity.activityId,
        toolKind: sanitizeDisplayText(activity.toolKind),
        label: formatToolKindLabel(activity.toolKind),
        status: activity.status,
        summary: activity.summary ? sanitizeDisplayText(activity.summary) : null,
        command,
        output,
        exitCode,
        detail,
        bodyTruncated,
        expandable: Boolean(command || output || detail || bodyTruncated),
      });
    }),
  );
}

/* ---------------- Owner DM Mode & Route Resolution ---------------- */

export type AgentDmRoute =
  | { readonly kind: "not_agent_dm" }
  | {
      readonly kind: "async_fallback";
      readonly reason: "not_owner" | "unbound";
      readonly agent: AgentSeatRecord | null;
      readonly conversation: ConversationRecord | null;
    }
  | {
      readonly kind: "owner_bound";
      readonly agent: AgentSeatRecord;
      readonly conversation: ConversationRecord | null;
      readonly binding: AgentThreadBindingDescriptor;
      readonly device: HostDeviceDescriptor | null;
    };

export function resolveAgentDmRoute(params: {
  readonly activeFeed: ActiveFeedTarget | null;
  readonly directAgentId?: string | null;
  readonly conversations: readonly ConversationRecord[];
  readonly roster: readonly AgentSeatRecord[];
  readonly viewerUserId: string | null;
  readonly workspaceId: string | null;
  readonly bindings: readonly AgentThreadBindingDescriptor[];
  readonly devices: readonly HostDeviceDescriptor[];
  /**
   * When true, an owner's active host-bound agent explicitly granted membership in the
   * current workspace's `roster` may resolve its live thread even if its primary workspace
   * is another workspace. Defaults to false (strict primary-workspace match).
   */
  readonly allowSharedWorkspaceBindings?: boolean;
}): AgentDmRoute {
  const {
    activeFeed,
    directAgentId = null,
    conversations,
    roster,
    viewerUserId,
    workspaceId,
    bindings,
    devices,
    allowSharedWorkspaceBindings = false,
  } = params;

  let peerAgentId: string | null = null;
  let conversation: ConversationRecord | null = null;

  if (directAgentId && directAgentId.trim().length > 0) {
    peerAgentId = directAgentId.trim();
    conversation =
      conversations.find(
        (c) => c.kind === "dm" && c.peerAgentId?.toLowerCase() === peerAgentId!.toLowerCase(),
      ) ?? null;
  } else if (activeFeed?.kind === "conversation") {
    conversation = conversations.find((c) => c.conversationId === activeFeed.conversationId) ?? null;
    if (!conversation || conversation.kind !== "dm" || !conversation.peerAgentId) {
      return { kind: "not_agent_dm" };
    }
    peerAgentId = conversation.peerAgentId;
  } else {
    return { kind: "not_agent_dm" };
  }

  const normalizedPeer = peerAgentId.toLowerCase();
  const agent = roster.find((seat) => seat.principalId.toLowerCase() === normalizedPeer) ?? null;
  const normalizedViewer = viewerUserId?.toLowerCase() ?? null;
  const normalizedWorkspace = workspaceId?.toLowerCase() ?? null;

  // Multi-user authority matrix: teammates (even workspace admins) NEVER see live owner thread view.
  if (!normalizedViewer || !agent || agent.ownerUserId.toLowerCase() !== normalizedViewer) {
    return {
      kind: "async_fallback",
      reason: "not_owner",
      agent,
      conversation,
    };
  }

  const binding =
    bindings.find(
      (b) =>
        !b.revokedAt &&
        b.principalId.toLowerCase() === normalizedPeer &&
        b.ownerUserId.toLowerCase() === normalizedViewer &&
        (normalizedWorkspace === null || b.primaryWorkspaceId.toLowerCase() === normalizedWorkspace),
    ) ??
    (allowSharedWorkspaceBindings
      ? (bindings.find(
          (b) =>
            !b.revokedAt &&
            b.principalId.toLowerCase() === normalizedPeer &&
            b.ownerUserId.toLowerCase() === normalizedViewer,
        ) ?? null)
      : null);

  if (!binding) {
    return {
      kind: "async_fallback",
      reason: "unbound",
      agent,
      conversation,
    };
  }

  const device =
    devices.find(
      (d) =>
        !d.revokedAt &&
        d.deviceId.toLowerCase() === binding.deviceId.toLowerCase() &&
        d.ownerUserId.toLowerCase() === normalizedViewer,
    ) ?? null;

  return {
    kind: "owner_bound",
    agent,
    conversation,
    binding,
    device,
  };
}

/**
 * Returns `true` ONLY when owner-only controls (provider switcher, secret cards, approvals,
 * live inspector) may be rendered. Never returns `true` in `async_fallback` mode.
 */
export function isOwnerLiveControlsVisible(state: AgentThreadStoreState): boolean {
  return state.mode !== "async_fallback" && state.binding !== null;
}

export type AgentThreadPresentationKind = "live_owner" | "placement_switcher" | "async_fallback";

export interface AgentThreadPresentation {
  readonly kind: AgentThreadPresentationKind;
  readonly showLiveOwnerView: boolean;
  readonly showHostThreadSwitcher: boolean;
  readonly isNewThreadPlacement: boolean;
}

/**
 * Determine truthful presentation for `<AgentThreadView>`:
 * - Bound inbox seats (`mode !== "async_fallback"`): full `live_owner` UI.
 * - Owner-bound `new_thread_placement` seats with a connected host shell:
 *   - Before choosing a host thread: `placement_switcher` (compact 1:many host thread switcher
 *     above clean async DM; zero inbox controls or taglines).
 *   - After choosing/launching a host thread: transitions to full `live_owner` UI backed by
 *     `hostShellStore.toAgentThreadStateView(...)`.
 * - Every other `async_fallback` reason (`not_owner`, `unbound`, `revoked`, `unauthenticated`):
 *   strict `async_fallback` with zero owner controls or switcher.
 */
export function resolveAgentThreadPresentation(input: {
  readonly bindingState: AgentThreadStoreState;
  readonly hasHostShellStore: boolean;
  readonly viewingExternalHostThread: boolean;
}): AgentThreadPresentation {
  const { bindingState, hasHostShellStore, viewingExternalHostThread } = input;
  if (isOwnerLiveControlsVisible(bindingState)) {
    return Object.freeze({
      kind: "live_owner",
      showLiveOwnerView: true,
      showHostThreadSwitcher: hasHostShellStore,
      isNewThreadPlacement: false,
    });
  }
  const isNewThreadPlacement =
    bindingState.mode === "async_fallback" &&
    bindingState.fallbackReason === "new_thread_placement" &&
    bindingState.binding !== null &&
    !bindingState.binding.revokedAt;
  if (isNewThreadPlacement && hasHostShellStore) {
    if (viewingExternalHostThread) {
      return Object.freeze({
        kind: "live_owner",
        showLiveOwnerView: true,
        showHostThreadSwitcher: true,
        isNewThreadPlacement: true,
      });
    }
    return Object.freeze({
      kind: "placement_switcher",
      showLiveOwnerView: false,
      showHostThreadSwitcher: true,
      isNewThreadPlacement: true,
    });
  }
  return Object.freeze({
    kind: "async_fallback",
    showLiveOwnerView: false,
    showHostThreadSwitcher: false,
    isNewThreadPlacement: false,
  });
}

/**
 * Returns `true` ONLY when immediate live commands (steer, interrupt, switchProvider, uploadImage,
 * approve/secret) can be dispatched over the live connected owner relay lane.
 */
export function canSendLiveOwnerAction(state: AgentThreadStoreState): boolean {
  return state.mode === "live_owner" && state.connected && state.hostOnline && state.binding !== null;
}

/* ---------------- Owner DM Image Validation ---------------- */

export type OwnerDmImageValidation =
  | { readonly ok: true; readonly mime: DmImageMime; readonly sizeBytes: number }
  | {
      readonly ok: false;
      readonly code: "empty" | "too_large" | "unsupported_mime";
      readonly message: string;
    };

export function validateOwnerDmImageBytes(bytes: Uint8Array): OwnerDmImageValidation {
  if (bytes.byteLength === 0) {
    return { ok: false, code: "empty", message: "Image is empty." };
  }
  if (bytes.byteLength > MAX_DM_IMAGE_BYTES) {
    return { ok: false, code: "too_large", message: "Image exceeds the 10 MiB limit." };
  }
  const mime = detectImageMimeFromMagicBytes(bytes);
  if (!mime) {
    return {
      ok: false,
      code: "unsupported_mime",
      message: "Only PNG, JPEG, WebP, or GIF images are supported.",
    };
  }
  return { ok: true, mime, sizeBytes: bytes.byteLength };
}

/* ---------------- Offline Queued Turn Buffer (Cancellable + Single command_id) ---------------- */

export interface ClientQueuedOwnerTurn {
  readonly commandId: string;
  readonly text: string;
  readonly runtimeMode?: RuntimeMode;
  readonly attachments?: readonly string[];
  readonly queuedAt: string;
  readonly cancellable: boolean;
}

export function mergeOfflineQueuedTurns(
  localQueue: readonly ClientQueuedOwnerTurn[],
  storeQueue: readonly OfflineQueuedOwnerTurn[],
): readonly ClientQueuedOwnerTurn[] {
  const byId = new Map<string, ClientQueuedOwnerTurn>();
  for (const item of storeQueue) {
    byId.set(item.commandId, {
      commandId: item.commandId,
      text: item.text,
      ...(item.runtimeMode ? { runtimeMode: item.runtimeMode } : {}),
      ...(item.attachments ? { attachments: item.attachments } : {}),
      queuedAt: item.queuedAt,
      cancellable: false,
    });
  }
  for (const item of localQueue) {
    if (!byId.has(item.commandId)) {
      byId.set(item.commandId, item);
    }
  }
  return Object.freeze(
    [...byId.values()].sort((a, b) => a.queuedAt.localeCompare(b.queuedAt) || a.commandId.localeCompare(b.commandId)),
  );
}

/**
 * Drain client-held offline turns sequentially in FIFO order via `sendTurn`, preserving each
 * turn's original stable `commandId` so reconnect never creates duplicates. Stops immediately if
 * the host drops back offline mid-drain.
 */
export async function drainClientOfflineQueue(
  queue: readonly ClientQueuedOwnerTurn[],
  sendTurn: (
    text: string,
    opts: {
      readonly commandId: string;
      readonly runtimeMode?: RuntimeMode;
      readonly attachments?: readonly string[];
    },
  ) => Promise<{ readonly commandId: string; readonly queuedOffline: boolean }>,
  onItemDrained?: (commandId: string) => void,
): Promise<{ readonly drainedIds: readonly string[]; readonly remaining: readonly ClientQueuedOwnerTurn[] }> {
  const drainedIds: string[] = [];
  let index = 0;
  for (; index < queue.length; index += 1) {
    const item = queue[index]!;
    const res = await sendTurn(item.text, {
      commandId: item.commandId,
      ...(item.runtimeMode ? { runtimeMode: item.runtimeMode } : {}),
      ...(item.attachments ? { attachments: item.attachments } : {}),
    });
    if (res.queuedOffline) {
      // Host dropped offline again: stop draining without losing or duplicating remaining turns.
      // This item was accepted into store's own offlineQueue under the same commandId.
      drainedIds.push(item.commandId);
      onItemDrained?.(item.commandId);
      index += 1;
      break;
    }
    drainedIds.push(item.commandId);
    onItemDrained?.(item.commandId);
  }
  return {
    drainedIds: Object.freeze(drainedIds),
    remaining: Object.freeze(queue.slice(index)),
  };
}

/* ---------------- Provider / Model / Reasoning / Mode Switcher ---------------- */

export const INTERACTION_MODES = ["default", "plan"] as const;
export type InteractionMode = (typeof INTERACTION_MODES)[number];

export const DEFAULT_REASONING_EFFORTS = ["default", "low", "medium", "high", "xhigh"] as const;

export interface ParsedHostCapabilities {
  readonly platform: string | null;
  readonly providers: readonly string[];
  readonly modelsByProvider: Readonly<Record<string, readonly string[]>>;
  readonly reasoningEfforts: readonly string[];
  readonly projectCount: number;
}

function readStringList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const clean = sanitizeDisplayText(item).trim();
    if (!clean || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
  }
  return out;
}

export function parseHostCapabilities(
  capabilities: Readonly<Record<string, unknown>> | null | undefined,
): ParsedHostCapabilities {
  if (!capabilities || typeof capabilities !== "object") {
    return Object.freeze({
      platform: null,
      providers: Object.freeze([]),
      modelsByProvider: Object.freeze({}),
      reasoningEfforts: Object.freeze([]),
      projectCount: 0,
    });
  }

  const rawPlatform = typeof capabilities.platform === "string"
    ? sanitizeDisplayText(capabilities.platform).trim()
    : typeof capabilities.os === "string"
      ? sanitizeDisplayText(capabilities.os).trim()
      : "";
  const platform = rawPlatform.length > 0 ? rawPlatform : null;

  const providers = readStringList(capabilities.providers);
  const modelsByProvider: Record<string, readonly string[]> = {};
  if (
    capabilities.models &&
    typeof capabilities.models === "object" &&
    !Array.isArray(capabilities.models)
  ) {
    for (const [provider, rawModels] of Object.entries(capabilities.models as Record<string, unknown>)) {
      const cleanProvider = sanitizeDisplayText(provider).trim();
      if (!cleanProvider) continue;
      const list = readStringList(rawModels);
      if (list.length > 0) {
        modelsByProvider[cleanProvider] = Object.freeze(list);
      }
    }
  }
  const reasoningEfforts = readStringList(capabilities.reasoning_efforts ?? capabilities.reasoningEfforts);
  const projectCount = Array.isArray(capabilities.projects) ? capabilities.projects.length : 0;

  return Object.freeze({
    platform,
    providers: Object.freeze(providers),
    modelsByProvider: Object.freeze(modelsByProvider),
    reasoningEfforts: Object.freeze(reasoningEfforts),
    projectCount,
  });
}

export interface ProviderSwitcherCatalog {
  readonly providers: readonly string[];
  readonly modelsByProvider: Readonly<Record<string, readonly string[]>>;
  readonly reasoningEfforts: readonly string[];
  readonly runtimeModes: readonly RuntimeMode[];
  readonly interactionModes: readonly InteractionMode[];
  readonly activeProvider: string;
  readonly activeModel: string;
  readonly activeReasoningEffort: string;
  readonly activeRuntimeMode: RuntimeMode;
  readonly activeInteractionMode: InteractionMode;
}

const REASONING_OPTION_KEYS = [
  "reasoningEffort",
  "reasoning_effort",
  "effort",
  "thought_level",
  "thoughtLevel",
] as const;

export function extractReasoningEffort(selection: ModelSelection | null): string {
  if (!selection) return "default";
  if (Array.isArray(selection.optionsList)) {
    for (const key of REASONING_OPTION_KEYS) {
      const entry = selection.optionsList.find((opt) => opt.id === key);
      if (entry && typeof entry.value === "string" && entry.value.trim().length > 0) {
        return sanitizeDisplayText(entry.value).trim();
      }
    }
  }
  const opts = selection.options;
  if (!opts || typeof opts !== "object") return "default";
  for (const key of REASONING_OPTION_KEYS) {
    const raw = opts[key];
    if (typeof raw === "string" && raw.trim().length > 0) {
      return sanitizeDisplayText(raw).trim();
    }
  }
  return "default";
}

function resolveReasoningOptionKey(
  current: ModelSelection | null,
  provider: string,
): "thought_level" | "reasoningEffort" {
  const existingKeys = new Set<string>();
  if (Array.isArray(current?.optionsList)) {
    for (const opt of current.optionsList) {
      existingKeys.add(opt.id);
    }
  }
  if (current?.options && typeof current.options === "object") {
    for (const key of Object.keys(current.options)) {
      existingKeys.add(key);
    }
  }
  if (existingKeys.has("thought_level") || existingKeys.has("thoughtLevel")) {
    return "thought_level";
  }
  if (existingKeys.has("reasoningEffort") || existingKeys.has("reasoning_effort")) {
    return "reasoningEffort";
  }
  return provider.trim().toLowerCase() === "antigravity" ? "thought_level" : "reasoningEffort";
}

export interface ProviderSwitcherCatalogExtras {
  readonly projectCatalog?: Readonly<Record<string, readonly string[]>>;
  readonly hostThreads?: readonly HostThreadSummary[];
  readonly hostProjects?: readonly HostProjectSummary[];
}

export const DEFAULT_NEW_AGENT_RUNTIME_MODE: RuntimeMode = "auto";

/**
 * Canonical human product names for agent engine provider IDs.
 * Unknown IDs fall back to sanitized raw text rather than hiding a custom provider.
 */
export const PROVIDER_DISPLAY_NAMES: Readonly<Record<string, string>> = Object.freeze({
  codex: "Codex",
  claudeagent: "Claude Code",
  claude: "Claude Code",
  "claude-code": "Claude Code",
  gemini: "Gemini CLI",
  cursor: "Cursor",
  opencode: "OpenCode",
  fx: "fx",
  kiro: "Kiro",
  muse: "Muse",
  pi: "Pi",
  antigravity: "Antigravity",
  hermes: "Hermes",
  openclaw: "OpenClaw",
});

export function formatProviderDisplayName(providerId: string): string {
  const cleaned = sanitizeDisplayText(providerId).trim();
  if (!cleaned) return "";
  return PROVIDER_DISPLAY_NAMES[cleaned.toLowerCase()] ?? cleaned;
}

export type ProviderReadinessKind = "ready" | "installed" | "sign_in_needed" | "not_installed";

export interface ProviderReadinessInfo {
  readonly kind: ProviderReadinessKind;
  readonly label: string;
}

export function formatProviderReadiness(input: {
  readonly installed?: boolean;
  readonly enabled?: boolean;
  readonly status?: "ready" | "warning" | "error" | "disabled";
  readonly authStatus?: "authenticated" | "unauthenticated" | "unknown";
} | null | undefined): ProviderReadinessInfo | null {
  if (!input) return null;
  if (input.installed === false) {
    return { kind: "not_installed", label: "Not installed" };
  }
  if (input.authStatus === "unauthenticated") {
    return { kind: "sign_in_needed", label: "Sign in needed" };
  }
  if (input.status === "ready" && input.authStatus === "authenticated") {
    return { kind: "ready", label: "Ready" };
  }
  if (input.status === "ready") {
    return { kind: "ready", label: "Ready" };
  }
  if (input.installed === true) {
    return { kind: "installed", label: "Installed" };
  }
  return null;
}

export function formatRuntimeModeDescription(mode: RuntimeMode): string {
  switch (mode) {
    case "approval-required":
      return "Ask before edits and commands";
    case "auto-accept-edits":
      return "Approve file edits, ask before commands";
    case "auto":
      return "Approve safe edits and checks automatically";
    case "full-access":
      return "Run commands with your account permissions";
  }
}

/**
 * Default runtime mode for launching a new agent or thread: defaults to `auto`,
 * clamped down to the selected host's live ceiling when that host enforces a
 * stricter policy (such as an older host still set to `approval-required`).
 */
export function resolveDefaultLaunchRuntimeMode(
  hostMaxRuntimeMode: RuntimeMode | null | undefined,
): RuntimeMode {
  if (!hostMaxRuntimeMode || !isRuntimeMode(hostMaxRuntimeMode)) {
    return DEFAULT_NEW_AGENT_RUNTIME_MODE;
  }
  return isRuntimeModeAboveLimit(DEFAULT_NEW_AGENT_RUNTIME_MODE, hostMaxRuntimeMode)
    ? hostMaxRuntimeMode
    : DEFAULT_NEW_AGENT_RUNTIME_MODE;
}

export function buildProviderSwitcherCatalog(
  modelSelection: ModelSelection | null,
  device: HostDeviceDescriptor | null,
  extras?: ProviderSwitcherCatalogExtras,
): ProviderSwitcherCatalog {
  const caps = parseHostCapabilities(device?.capabilities);
  const activeProvider = modelSelection?.provider ? sanitizeDisplayText(modelSelection.provider).trim() : "";
  const activeModel = modelSelection?.model ? sanitizeDisplayText(modelSelection.model).trim() : "";
  const activeReasoningEffort = extractReasoningEffort(modelSelection);
  const activeRuntimeMode: RuntimeMode =
    modelSelection && isRuntimeMode(modelSelection.runtimeMode)
      ? modelSelection.runtimeMode
      : "approval-required";
  const activeInteractionMode: InteractionMode =
    modelSelection?.interactionMode === "plan" ? "plan" : "default";

  const providerSet = new Set<string>(caps.providers);
  const harvestedModels = new Map<string, Set<string>>();
  const addHarvested = (sel: ModelSelection | null | undefined): void => {
    if (!sel) return;
    const p = sel.provider ? sanitizeDisplayText(sel.provider).trim() : "";
    const m = sel.model ? sanitizeDisplayText(sel.model).trim() : "";
    if (!p) return;
    providerSet.add(p);
    if (m) {
      let bucket = harvestedModels.get(p);
      if (!bucket) {
        bucket = new Set<string>();
        harvestedModels.set(p, bucket);
      }
      bucket.add(m);
    }
  };

  for (const key of Object.keys(caps.modelsByProvider)) providerSet.add(key);
  if (extras?.hostProjects) {
    for (const proj of extras.hostProjects) {
      addHarvested(proj.defaultModelSelection);
    }
  }
  if (extras?.hostThreads) {
    for (const thread of extras.hostThreads) {
      addHarvested(thread.modelSelection);
    }
  }
  addHarvested(modelSelection);

  const modelsByProvider: Record<string, readonly string[]> = {};
  const providers = extras?.projectCatalog ? Object.keys(extras.projectCatalog) : [...providerSet];
  for (const provider of providers) {
    const models = new Set<string>(extras?.projectCatalog?.[provider] ?? caps.modelsByProvider[provider] ?? []);
    const liveModels = harvestedModels.get(provider);
    if (liveModels && !extras?.projectCatalog) {
      for (const m of liveModels) models.add(m);
    }
    if (provider === activeProvider && activeModel) {
      models.add(activeModel);
    }
    modelsByProvider[provider] = Object.freeze([...models]);
  }

  const effortSet = new Set<string>(
    caps.reasoningEfforts.length > 0 ? caps.reasoningEfforts : DEFAULT_REASONING_EFFORTS,
  );
  if (extras?.hostProjects) {
    for (const proj of extras.hostProjects) {
      const eff = extractReasoningEffort(proj.defaultModelSelection ?? null);
      if (eff) effortSet.add(eff);
    }
  }
  if (extras?.hostThreads) {
    for (const thread of extras.hostThreads) {
      const eff = extractReasoningEffort(thread.modelSelection);
      if (eff) effortSet.add(eff);
    }
  }
  if (activeReasoningEffort) effortSet.add(activeReasoningEffort);

  return Object.freeze({
    providers: Object.freeze(providers),
    modelsByProvider: Object.freeze(modelsByProvider),
    reasoningEfforts: Object.freeze([...effortSet]),
    runtimeModes: RUNTIME_MODES,
    interactionModes: INTERACTION_MODES,
    activeProvider,
    activeModel,
    activeReasoningEffort,
    activeRuntimeMode,
    activeInteractionMode,
  });
}

export interface ProviderSwitchPatch {
  readonly provider?: string;
  readonly model?: string;
  readonly reasoningEffort?: string;
  readonly runtimeMode?: RuntimeMode;
  readonly interactionMode?: InteractionMode;
}

export function buildNextModelSelection(
  current: ModelSelection | null,
  patch: ProviderSwitchPatch,
  catalog?: ProviderSwitcherCatalog,
): ModelSelection {
  const provider = (patch.provider ?? current?.provider ?? "").trim();
  const providerChanged = patch.provider !== undefined && patch.provider !== current?.provider;
  const fallbackModel = providerChanged
    ? catalog?.modelsByProvider[provider]?.[0] ?? "default"
    : current?.model ?? "";
  const model = (patch.model ?? fallbackModel).trim();
  const runtimeMode: RuntimeMode =
    patch.runtimeMode && isRuntimeMode(patch.runtimeMode)
      ? patch.runtimeMode
      : current && isRuntimeMode(current.runtimeMode)
        ? current.runtimeMode
        : "approval-required";
  const interactionMode: InteractionMode =
    patch.interactionMode ?? (current?.interactionMode === "plan" ? "plan" : "default");

  const nextOptions: Record<string, unknown> = {};
  if (Array.isArray(current?.optionsList)) {
    for (const opt of current.optionsList) {
      nextOptions[opt.id] = opt.value;
    }
  }
  if (current?.options && typeof current.options === "object") {
    for (const [k, v] of Object.entries(current.options)) {
      if (!(k in nextOptions)) {
        nextOptions[k] = v;
      }
    }
  }
  if (patch.reasoningEffort !== undefined) {
    for (const alias of REASONING_OPTION_KEYS) {
      delete nextOptions[alias];
    }
    const trimmedEffort = patch.reasoningEffort.trim();
    if (trimmedEffort && trimmedEffort !== "default") {
      const optionKey = resolveReasoningOptionKey(providerChanged ? null : current, provider);
      nextOptions[optionKey] = trimmedEffort;
    }
  }

  const encodedList: readonly ModelOptionSelection[] | undefined =
    Object.keys(nextOptions).length > 0
      ? encodeModelOptionSelections({ options: nextOptions })
      : undefined;

  return Object.freeze({
    provider,
    model,
    runtimeMode,
    interactionMode,
    ...(Object.keys(nextOptions).length > 0 ? { options: Object.freeze(nextOptions) } : {}),
    ...(encodedList && encodedList.length > 0 ? { optionsList: encodedList } : {}),
  });
}

/* ---------------- Multi-Host Device Grouping (`AgentsView`) ---------------- */

export const HOST_ONLINE_MAX_AGE_MS = 150_000;

export function isHostDeviceOnline(
  device: HostDeviceDescriptor,
  nowMs: number,
  hasLiveAgentBeacon = false,
): boolean {
  if (device.revokedAt) return false;
  if (hasLiveAgentBeacon) return true;
  if (!device.lastSeenAt) return false;
  const seenMs = Date.parse(device.lastSeenAt);
  if (!Number.isFinite(seenMs) || !Number.isFinite(nowMs)) return false;
  return nowMs - seenMs <= HOST_ONLINE_MAX_AGE_MS && seenMs <= nowMs + 60_000;
}

export interface LocalHostRuntimePresence {
  readonly state: "idle" | "starting" | "running" | "needs_setup" | "stopping" | "stopped" | "error";
  readonly brokerReady: boolean;
  readonly engineReady: boolean;
  readonly relayReady: boolean;
}

export type HostDevicePresenceKind =
  | "checking"
  | "online"
  | "local_only"
  | "starting"
  | "offline"
  | "not_paired"
  | "not_verified";

/** One-click recovery offered beside a host state word. */
export type HostDevicePresenceAction = "pair" | "verify" | "reconnect" | null;

export interface HostDevicePresence {
  readonly kind: HostDevicePresenceKind;
  /** True whenever the host can accept local or remote launch commands now. */
  readonly reachable: boolean;
  /** Short status label rendered consistently in Agents and Settings. */
  readonly label: string;
  /** Semantic tone for StatusPill / host indicators. */
  readonly tone: "working" | "needs-you" | "idle";
  /** Optional concise distinction when local runtime and remote relay diverge. */
  readonly detail: string | null;
  /** The one action that recovers this state, when one exists. */
  readonly action?: HostDevicePresenceAction;
}

/** A connect attempt that has not answered within this window reads as Offline, never Connecting forever. */
export const HOST_CONNECTING_MAX_MS = 20_000;

/** Minimal host shell facts the presence resolver needs (structurally matches `HostDeviceShellStoreState`). */
export interface HostShellPresenceInput {
  readonly mode: "connecting" | "live_owner" | "offline_bound" | "async_fallback";
  readonly hostOnline: boolean;
  readonly lastError: { readonly code: string; readonly message: string } | null;
  readonly connectingSinceMs?: number | null;
}

function presence(
  kind: HostDevicePresenceKind,
  label: string,
  tone: HostDevicePresence["tone"],
  reachable: boolean,
  detail: string | null = null,
  action: HostDevicePresenceAction = null,
): HostDevicePresence {
  return Object.freeze({ kind, reachable, label, tone, detail, action });
}

/** Compact relative age such as `just now`, `5 min ago`, `2 h ago`, `6 d ago`. */
export function formatAgoShort(iso: string | null | undefined, nowMs: number): string | null {
  if (!iso) return null;
  const at = Date.parse(iso);
  if (!Number.isFinite(at) || !Number.isFinite(nowMs)) return null;
  const sec = Math.max(0, Math.round((nowMs - at) / 1000));
  if (sec < 60) return "just now";
  const min = Math.round(sec / 60);
  if (min < 60) return `${min} min ago`;
  const hours = Math.round(min / 60);
  if (hours < 48) return `${hours} h ago`;
  return `${Math.round(hours / 24)} d ago`;
}

function offlinePresence(device: HostDeviceDescriptor, nowMs: number): HostDevicePresence {
  const ago = formatAgoShort(device.lastSeenAt, nowMs);
  return presence("offline", "Offline", "idle", false, ago ? `last seen ${ago}` : null);
}

const UNPAIRED_HOST_ERROR_CODES: ReadonlySet<string> = new Set([
  "untrusted_control_key",
  "untrusted_pq_control_key",
  "control_key_revoked",
  "control_key_cloud_revoked",
  "owner_auth_required",
]);

/**
 * `false` only on a real fact: this client has no registered key for remote hosts, or the host
 * shell reported an unapproved key. `undefined` when unknown, so presence falls back to the shell.
 */
export function hostPairedFact(input: {
  readonly hasClientKey?: boolean | null;
  readonly shell?: Pick<HostShellPresenceInput, "lastError"> | null;
}): boolean | undefined {
  if (input.hasClientKey === false) return false;
  const code = input.shell?.lastError?.code;
  if (code && UNPAIRED_HOST_ERROR_CODES.has(code)) return false;
  return undefined;
}

/**
 * Single source of truth for host connectivity status across Agents, Settings, the Move dialog,
 * the header pill and the sidebar.
 *
 * Every host starts at `checking` (Connecting) until the directory and local status have loaded
 * and its shell has answered. `offline` is returned only on a definite answer (`offline_bound`,
 * a lapsed connect, or no shell and no recent cloud sighting). Optional `paired` / `verified`
 * inputs surface `not_paired` (Pair) and `not_verified` (Verify) for remote hosts.
 */
export function resolveHostDevicePresence(params: {
  readonly device: HostDeviceDescriptor;
  readonly nowMs: number;
  readonly hasLiveAgentBeacon?: boolean;
  readonly isLocalHost?: boolean;
  readonly localRuntime?: LocalHostRuntimePresence | null;
  /** Host shell snapshot for this device; `undefined` means the caller does not track shells. */
  readonly shell?: HostShellPresenceInput | null;
  /** False until the host directory (and local status, on Desktop) has loaded. */
  readonly loaded?: boolean;
  /** True when the last directory refresh failed and this row is retained from an earlier answer. */
  readonly stale?: boolean;
  /** False when this client has no control key to sign host commands. */
  readonly paired?: boolean;
  /** False when this client has not verified (pinned) the host identity. */
  readonly verified?: boolean;
}): HostDevicePresence {
  const {
    device,
    nowMs,
    hasLiveAgentBeacon = false,
    isLocalHost = false,
    localRuntime = null,
    shell,
    loaded = true,
    stale = false,
    paired,
    verified,
  } = params;
  if (device.revokedAt) return offlinePresence(device, nowMs);
  const cloudOnline = !stale && isHostDeviceOnline(device, nowMs, hasLiveAgentBeacon);
  if (isLocalHost && localRuntime) {
    if (localRuntime.state === "starting") {
      return presence("starting", "Starting...", "needs-you", false);
    }
    const localReady =
      localRuntime.state === "running" && localRuntime.brokerReady && localRuntime.engineReady;
    if (localReady) {
      const remoteReady = localRuntime.relayReady || cloudOnline;
      if (remoteReady) return presence("online", "Online", "working", true);
      return presence("local_only", "Online on this Mac", "working", true, "Remote relay disconnected", "reconnect");
    }
    return offlinePresence(device, nowMs);
  }
  if (!loaded) return presence("checking", "Connecting", "idle", false);
  if (!isLocalHost && paired === false) return presence("not_paired", "Not paired", "needs-you", false, null, "pair");
  if (!isLocalHost && verified === false) {
    return presence("not_verified", "Not verified", "needs-you", false, null, "verify");
  }
  if (shell) {
    if (shell.hostOnline && !stale) return presence("online", "Online", "working", true);
    if (shell.mode === "connecting" && !shell.lastError) {
      const since = shell.connectingSinceMs;
      if (since == null || !Number.isFinite(since) || nowMs - since < HOST_CONNECTING_MAX_MS) {
        return presence("checking", "Connecting", "idle", false);
      }
    }
    return offlinePresence(device, nowMs);
  }
  if (cloudOnline) return presence("online", "Online", "working", true);
  return offlinePresence(device, nowMs);
}

/** True for presence states that may still change on their own (Remove stays disabled). */
export function isHostPresenceLive(kind: HostDevicePresenceKind): boolean {
  return kind === "online" || kind === "local_only" || kind === "starting" || kind === "checking";
}

export interface BoundAgentEntry {
  readonly agent: AgentSeatRecord;
  readonly binding: AgentThreadBindingDescriptor;
}

export interface HostDeviceAgentGroup {
  readonly device: HostDeviceDescriptor;
  readonly online: boolean;
  readonly sasFingerprint: string | null;
  readonly capabilities: ParsedHostCapabilities;
  readonly agents: readonly BoundAgentEntry[];
}

export interface GroupedAgentsByHostResult {
  readonly hasHostDevices: boolean;
  readonly hostGroups: readonly HostDeviceAgentGroup[];
  readonly fallbackOwnerGroups: readonly AgentGroup[];
}

const byAgentName = (a: { readonly name: string; readonly principalId: string }, b: { readonly name: string; readonly principalId: string }) =>
  a.name.localeCompare(b.name, undefined, { sensitivity: "base" }) || a.principalId.localeCompare(b.principalId);

/**
 * Group workspace agents by enrolled host device for the owner while keeping zero-host workspaces
 * cleanly on the exact existing `groupAgentsByOwner` layout.
 */
export function groupAgentsByHostDevice(params: {
  readonly roster: readonly AgentSeatRecord[];
  readonly members: readonly WorkspaceMemberRecord[] | null;
  readonly viewerUserId: string | null;
  readonly hostDevices: readonly HostDeviceDescriptor[];
  readonly bindings: readonly AgentThreadBindingDescriptor[];
  readonly hostFingerprints?: Readonly<Record<string, string>>;
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  readonly nowMs: number;
}): GroupedAgentsByHostResult {
  const {
    roster,
    members,
    viewerUserId,
    hostDevices,
    bindings,
    hostFingerprints = {},
    agentStatusFor,
    nowMs,
  } = params;

  const activeDevices = hostDevices.filter((device) => !device.revokedAt);
  if (activeDevices.length === 0) {
    return Object.freeze({
      hasHostDevices: false,
      hostGroups: Object.freeze([]),
      fallbackOwnerGroups: Object.freeze(groupAgentsByOwner(roster, members, viewerUserId)),
    });
  }

  const activeBindingsByPrincipal = new Map<string, AgentThreadBindingDescriptor>();
  const activeDeviceIds = new Set(activeDevices.map((d) => d.deviceId.toLowerCase()));
  for (const binding of bindings) {
    if (binding.revokedAt) continue;
    if (!activeDeviceIds.has(binding.deviceId.toLowerCase())) continue;
    activeBindingsByPrincipal.set(binding.principalId.toLowerCase(), binding);
  }

  const agentsByDevice = new Map<string, BoundAgentEntry[]>();
  const ungroupedRoster: AgentSeatRecord[] = [];

  for (const agent of roster) {
    const binding = activeBindingsByPrincipal.get(agent.principalId.toLowerCase());
    if (
      binding &&
      viewerUserId &&
      agent.ownerUserId.toLowerCase() === viewerUserId.toLowerCase() &&
      binding.ownerUserId.toLowerCase() === viewerUserId.toLowerCase()
    ) {
      const devKey = binding.deviceId.toLowerCase();
      const bucket = agentsByDevice.get(devKey) ?? [];
      bucket.push(Object.freeze({ agent, binding }));
      agentsByDevice.set(devKey, bucket);
    } else {
      ungroupedRoster.push(agent);
    }
  }

  const hostGroups: HostDeviceAgentGroup[] = activeDevices
    .map((device) => {
      const devKey = device.deviceId.toLowerCase();
      const boundAgents = (agentsByDevice.get(devKey) ?? []).sort((a, b) => byAgentName(a.agent, b.agent));
      const hasLiveBeacon = boundAgents.some((entry) => {
        const ind = agentStatusFor?.(entry.agent.principalId);
        return ind !== null && ind !== undefined && (ind.tone === "working" || ind.tone === "ready");
      });
      return Object.freeze({
        device,
        online: isHostDeviceOnline(device, nowMs, hasLiveBeacon),
        sasFingerprint: hostFingerprints[devKey] ?? hostFingerprints[device.deviceId] ?? null,
        capabilities: parseHostCapabilities(device.capabilities),
        agents: Object.freeze(boundAgents),
      });
    })
    .sort(
      (a, b) =>
        Number(b.online) - Number(a.online) ||
        a.device.label.localeCompare(b.device.label, undefined, { sensitivity: "base" }) ||
        a.device.deviceId.localeCompare(b.device.deviceId),
    );

  return Object.freeze({
    hasHostDevices: true,
    hostGroups: Object.freeze(hostGroups),
    fallbackOwnerGroups: Object.freeze(
      ungroupedRoster.length > 0 ? groupAgentsByOwner(ungroupedRoster, members, viewerUserId) : [],
    ),
  });
}

/* ---------------- Bidirectional `Waiting on you` Mirror Merge ---------------- */

export interface EnrichedOwnerWaitingItem {
  readonly item: OwnerWaitingMirrorItem;
  readonly agentName: string;
  readonly threadTitle: string | null;
  readonly hostLabel: string | null;
  readonly hostSasFingerprint: string | null;
}

/**
 * Deduplicate and owner-fence live engine approval / `ask_question` / E2EE `request_secret`
 * prompts across all active owner `AgentThreadStore` and `HostDeviceShellStore` instances for
 * `Waiting on you`.
 */
export function mergeOwnerWaitingItems(params: {
  readonly sources: readonly OwnerWaitingMirrorSource[];
  readonly viewerUserId: string | null;
  readonly workspaceId: string | null;
  readonly roster: readonly AgentSeatRecord[];
  readonly devices: readonly HostDeviceDescriptor[];
  readonly hostFingerprints?: Readonly<Record<string, string>>;
}): readonly EnrichedOwnerWaitingItem[] {
  const { sources, viewerUserId, workspaceId, roster, devices, hostFingerprints = {} } = params;
  if (!viewerUserId) return Object.freeze([]);
  const normalizedViewer = viewerUserId.toLowerCase();
  const normalizedWorkspace = workspaceId?.toLowerCase() ?? null;

  const collected = collectOwnerWaitingMirrorItems(sources);
  const agentNames = new Map(roster.map((a) => [a.principalId.toLowerCase(), a.name]));
  const deviceLabels = new Map(devices.map((d) => [d.deviceId.toLowerCase(), d.label]));

  const out: EnrichedOwnerWaitingItem[] = [];
  for (const item of collected) {
    // Defense in depth: only surface owner prompts explicitly addressed to the active signed-in user.
    if (item.recipientUserId.toLowerCase() !== normalizedViewer) continue;
    if (
      normalizedWorkspace !== null &&
      item.workspaceId !== null &&
      item.workspaceId.toLowerCase() !== normalizedWorkspace
    ) {
      continue;
    }
    const devKey = item.deviceId.toLowerCase();
    const agentKey = item.principalId?.toLowerCase() ?? "";
    const threadTitle =
      typeof item.threadTitle === "string" && item.threadTitle.trim().length > 0
        ? sanitizeDisplayText(item.threadTitle).trim()
        : null;
    out.push(
      Object.freeze({
        item,
        agentName: (agentKey && agentNames.get(agentKey)) || threadTitle || "Agent",
        threadTitle,
        hostLabel: deviceLabels.get(devKey) ?? null,
        hostSasFingerprint: hostFingerprints[devKey] ?? hostFingerprints[item.deviceId] ?? null,
      }),
    );
  }
  return Object.freeze(out);
}

/* ---------------- Stage 2 Workspace Beacon Status Resolver ---------------- */

/**
 * Unified Stage 2 -> Stage 1 agent status resolver wired into `App.tsx:agentStatusFor(...)`.
 * Passes any fresh (`<= 60s`) Stage 2 `AgentStatusBeacon` from `WorkspaceStatusBeaconStore` as
 * the 6th argument to `agentStatusIndicator(...)`, falling back cleanly to Stage 1 `home_overview`
 * whenever beacons are absent, stale (`> 60s`), invalid, or belong to another workspace.
 */
export function resolveAgentStatusForWorkspace(params: {
  readonly workspaceId: string | null;
  readonly liveOverview: WorkspaceOverview | null;
  readonly beaconStore: Pick<WorkspaceStatusBeaconStore, "getBeacon"> | null;
  readonly principalId: string;
  readonly nowMs: number;
  readonly clock?: AgentClock;
  readonly ownerRunState?: AgentThreadStoreState["runState"] | undefined;
  /** Present when the seat is bound to an owner host; replaces cloud key states with host presence. */
  readonly hostBinding?: HostBindingStatusInput | null;
}): AgentStatusIndicator | null {
  const { workspaceId, liveOverview, beaconStore, principalId, nowMs, clock } = params;
  const beacon: AgentStatusBeacon | null =
    workspaceId && beaconStore ? beaconStore.getBeacon(workspaceId, principalId, nowMs) : null;
  return agentStatusIndicator(
    liveOverview,
    principalId,
    nowMs,
    clock,
    undefined,
    beacon,
    params.ownerRunState,
    params.hostBinding ?? null,
  );
}

/* ---------------- Option 2: 1:Many Host Thread Switcher Presenter ---------------- */

export function formatHostThreadKindBadge(kind: HostThreadKind): string | null {
  switch (kind) {
    case "inbox":
      return "Inbox";
    case "worktree":
      return "Worktree";
    case "fork":
      return "Fork";
    case "subagent":
      return "Subagent";
    case "scheduled":
      return "Scheduled";
    default:
      return null;
  }
}

export function selectHostSwitcherThreads(
  threads: readonly HostThreadSummary[],
  inboxThreadId: string | null,
): readonly HostThreadSummary[] {
  if (threads.length === 0) return Object.freeze([]);
  const ordered = [...threads].sort((a, b) => {
    const aIsCurrentInbox = inboxThreadId !== null && a.threadId === inboxThreadId;
    const bIsCurrentInbox = inboxThreadId !== null && b.threadId === inboxThreadId;
    if (aIsCurrentInbox !== bIsCurrentInbox) return aIsCurrentInbox ? -1 : 1;
    if (a.isInbox !== b.isInbox) return a.isInbox ? -1 : 1;
    if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
    if (a.hasPendingRequest !== b.hasPendingRequest) return a.hasPendingRequest ? -1 : 1;
    return b.updatedAt.localeCompare(a.updatedAt) || a.threadId.localeCompare(b.threadId);
  });
  return Object.freeze(ordered);
}

/**
 * What the thread switcher can say about its list. `answered` only once the host has sent a
 * shell snapshot, so an empty list means the host has no other threads. Before that the list
 * is `loading`, or `failed` when the shell store holds an error.
 */
export type HostSwitcherListStatus = "answered" | "loading" | "failed";

export function resolveHostSwitcherListStatus(
  shell: Pick<HostDeviceShellStoreState, "shellSnapshot" | "lastError"> | null,
): HostSwitcherListStatus {
  if (shell?.shellSnapshot) return "answered";
  if (shell?.lastError) return "failed";
  return "loading";
}

/**
 * The owner turn a failed run can be retried with: the last owner turn, and only while no
 * agent reply follows it. A turn that failed before the engine echoed it is not in the list,
 * so an older, answered turn is never resent in its place.
 */
export function selectRetryableOwnerTurnText(items: readonly TurnItem[]): string | null {
  for (let index = items.length - 1; index >= 0; index -= 1) {
    const item = items[index]!;
    if (item.role === "agent") return null;
    if (item.role === "owner") return item.text.trim().length > 0 ? item.text : null;
  }
  return null;
}

/**
 * Resolve the most specific active `AgentThreadBindingDescriptor` for opening a global host
 * thread `(deviceId, threadId)` (e.g. from Host Schedules, All Threads, or Waiting on you):
 * 1. Exact binding match (`binding.inboxThreadId` / `binding.engineThreadId` === `threadId`,
 *    or `thread.boundBindingId === binding.bindingId`).
 * 2. Project-matching binding on the same device (`binding.engineProjectId === thread.projectId`,
 *    or `binding.principalId === thread.boundPrincipalId`).
 * 3. First active binding on the same device as a fallback.
 */
export function resolveBindingForHostThread(params: {
  readonly deviceId: string;
  readonly threadId: string;
  readonly bindings: readonly AgentThreadBindingDescriptor[];
  readonly threads?: readonly HostThreadSummary[];
}): AgentThreadBindingDescriptor | null {
  const normalizedDeviceId = params.deviceId.trim().toLowerCase();
  const normalizedThreadId = params.threadId.trim();
  if (!normalizedDeviceId || !normalizedThreadId) return null;

  const deviceBindings = params.bindings.filter(
    (b) => !b.revokedAt && b.deviceId.toLowerCase() === normalizedDeviceId,
  );
  if (deviceBindings.length === 0) return null;

  const matchedThread =
    params.threads?.find((t) => t.threadId === normalizedThreadId) ?? null;

  // 1. Exact thread/binding match.
  const exactByThread =
    deviceBindings.find(
      (b) =>
        b.inboxThreadId === normalizedThreadId ||
        b.engineThreadId === normalizedThreadId ||
        (matchedThread?.boundBindingId !== null &&
          matchedThread?.boundBindingId !== undefined &&
          b.bindingId.toLowerCase() === matchedThread.boundBindingId.toLowerCase()),
    ) ?? null;
  if (exactByThread) return exactByThread;

  // 2. Project-matching (or bound-principal-matching) binding on this device.
  if (matchedThread?.boundPrincipalId) {
    const byPrincipal =
      deviceBindings.find(
        (b) => b.principalId.toLowerCase() === matchedThread.boundPrincipalId!.toLowerCase(),
      ) ?? null;
    if (byPrincipal) return byPrincipal;
  }
  if (matchedThread?.projectId) {
    const byProject =
      deviceBindings.find(
        (b) => b.engineProjectId !== null && b.engineProjectId === matchedThread.projectId,
      ) ?? null;
    if (byProject) return byProject;
  }

  // 3. Fallback to first active binding on this device.
  return deviceBindings[0] ?? null;
}

export type AgentLiveStatusTarget =
  | { readonly kind: "host_thread"; readonly deviceId: string; readonly threadId: string }
  | { readonly kind: "agent_dm"; readonly principalId: string }
  | { readonly kind: "conversation"; readonly conversationId: string };

/**
 * Resolve where clicking an agent's live status pill (`Working`, `Waiting`, etc.) should jump:
 * - For the agent's owner with an active host binding: jump straight to the agent's most relevant
 *   live host thread (prioritizing threads with a pending owner request, then actively `working`
 *   threads, then the bound inbox thread, sorted newest-first), falling back cleanly to the
 *   owner's Agent DM when no specific live host thread is cached yet.
 * - For teammates or unbound seats: jump to an existing DM conversation when present, or return
 *   `null` so non-owners never see a dead-end clickable button or leak host-thread metadata.
 */
/**
 * Strictly selects host threads belonging to a specific `AgentThreadBindingDescriptor`.
 *
 * Security invariants:
 * - Rejects any thread declaring a conflicting `boundPrincipalId` or `boundBindingId`
 *   (even if it shares a project or parent/root ID with this binding).
 * - Accepts exact binding/principal/thread associations (`boundPrincipalId`, `boundBindingId`,
 *   `inboxThreadId`, `engineThreadId`).
 * - Accepts verified child/descendant threads whose `parentThreadId` chain (or `rootThreadId`
 *   when `parentThreadId` is absent) leads to a verified thread of this binding.
 * - Never falls back to `projectId`-only matching so sharing one agent into a workspace cannot
 *   expose or navigate to another agent's or unbound thread in the same project.
 */
export function selectHostThreadsForAgentBinding(params: {
  readonly binding: AgentThreadBindingDescriptor;
  readonly threads: readonly HostThreadSummary[];
}): readonly HostThreadSummary[] {
  const { binding, threads } = params;
  if (threads.length === 0) return [];
  const normPrincipal = binding.principalId.trim().toLowerCase();
  const normBinding = binding.bindingId.trim().toLowerCase();

  const hasConflictingIdentity = (thread: HostThreadSummary): boolean => {
    const threadPrincipal = thread.boundPrincipalId?.trim().toLowerCase() ?? "";
    if (threadPrincipal && threadPrincipal !== normPrincipal) return true;
    const threadBinding = thread.boundBindingId?.trim().toLowerCase() ?? "";
    if (threadBinding && threadBinding !== normBinding) return true;
    return false;
  };

  const isExactBindingMatch = (thread: HostThreadSummary): boolean => {
    if (hasConflictingIdentity(thread)) return false;
    const threadPrincipal = thread.boundPrincipalId?.trim().toLowerCase() ?? "";
    if (threadPrincipal && threadPrincipal === normPrincipal) return true;
    const threadBinding = thread.boundBindingId?.trim().toLowerCase() ?? "";
    if (threadBinding && threadBinding === normBinding) return true;
    if (binding.inboxThreadId && thread.threadId === binding.inboxThreadId) return true;
    if (binding.engineThreadId && thread.threadId === binding.engineThreadId) return true;
    return false;
  };

  const threadById = new Map<string, HostThreadSummary>();
  for (const thread of threads) {
    threadById.set(thread.threadId, thread);
  }

  const verifiedIds = new Set<string>();
  for (const knownId of [binding.inboxThreadId, binding.engineThreadId]) {
    if (!knownId) continue;
    const row = threadById.get(knownId);
    if (!row || !hasConflictingIdentity(row)) {
      verifiedIds.add(knownId);
    }
  }
  for (const thread of threads) {
    if (isExactBindingMatch(thread)) {
      verifiedIds.add(thread.threadId);
    }
  }

  let progressed = true;
  while (progressed) {
    progressed = false;
    for (const thread of threads) {
      if (verifiedIds.has(thread.threadId)) continue;
      if (hasConflictingIdentity(thread)) continue;
      const parentId = thread.parentThreadId?.trim() || null;
      const rootId = thread.rootThreadId?.trim() || null;
      const verifiedByParent = parentId !== null && verifiedIds.has(parentId);
      const verifiedByRoot = parentId === null && rootId !== null && verifiedIds.has(rootId);
      if (verifiedByParent || verifiedByRoot) {
        verifiedIds.add(thread.threadId);
        progressed = true;
      }
    }
  }

  return threads.filter((thread) => !hasConflictingIdentity(thread) && verifiedIds.has(thread.threadId));
}

export function resolveAgentLiveStatusTarget(params: {
  readonly principalId: string;
  readonly viewerUserId: string | null;
  readonly workspaceId: string | null;
  readonly roster: readonly AgentSeatRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly bindings: readonly AgentThreadBindingDescriptor[];
  readonly hostThreadsByDevice?: ReadonlyMap<string, readonly HostThreadSummary[]>;
  readonly allowSharedWorkspaceBindings?: boolean;
}): AgentLiveStatusTarget | null {
  const cleanPrincipal = params.principalId.trim();
  if (!cleanPrincipal) return null;
  const normPrincipal = cleanPrincipal.toLowerCase();
  const normViewer = params.viewerUserId?.trim().toLowerCase() ?? null;
  const normWorkspace = params.workspaceId?.trim().toLowerCase() ?? null;
  const allowSharedWorkspaceBindings = params.allowSharedWorkspaceBindings ?? false;

  const seat =
    params.roster.find((agent) => agent.principalId.toLowerCase() === normPrincipal) ?? null;

  if (normViewer && seat && seat.ownerUserId.toLowerCase() === normViewer) {
    const binding =
      params.bindings.find(
        (b) =>
          !b.revokedAt &&
          b.principalId.toLowerCase() === normPrincipal &&
          b.ownerUserId.toLowerCase() === normViewer &&
          (normWorkspace === null || b.primaryWorkspaceId.toLowerCase() === normWorkspace),
      ) ??
      (allowSharedWorkspaceBindings
        ? (params.bindings.find(
            (b) =>
              !b.revokedAt &&
              b.principalId.toLowerCase() === normPrincipal &&
              b.ownerUserId.toLowerCase() === normViewer,
          ) ?? null)
        : null);

    if (binding) {
      const deviceThreads = params.hostThreadsByDevice?.get(binding.deviceId.toLowerCase()) ?? [];
      const candidates = selectHostThreadsForAgentBinding({
        binding,
        threads: deviceThreads,
      });

      if (candidates.length > 0) {
        const inboxId = binding.inboxThreadId ?? binding.engineThreadId ?? null;
        const ranked = [...candidates].sort((a, b) => {
          if (a.hasPendingRequest !== b.hasPendingRequest) return a.hasPendingRequest ? -1 : 1;
          const aWorking = a.runState === "working";
          const bWorking = b.runState === "working";
          if (aWorking !== bWorking) return aWorking ? -1 : 1;
          const aSettled = a.settled === true;
          const bSettled = b.settled === true;
          if (aSettled !== bSettled) return aSettled ? 1 : -1;
          const aIsInbox = inboxId !== null && a.threadId === inboxId;
          const bIsInbox = inboxId !== null && b.threadId === inboxId;
          if (aIsInbox !== bIsInbox) return aIsInbox ? -1 : 1;
          return b.updatedAt.localeCompare(a.updatedAt) || a.threadId.localeCompare(b.threadId);
        });
        const best = ranked[0]!;
        if (
          best.hasPendingRequest ||
          best.runState === "working" ||
          binding.wakeThreadMode === "new_thread" ||
          (inboxId !== null && best.threadId !== inboxId)
        ) {
          return Object.freeze({
            kind: "host_thread",
            deviceId: binding.deviceId,
            threadId: best.threadId,
          });
        }
      }
      return Object.freeze({
        kind: "agent_dm",
        principalId: seat.principalId,
      });
    }
  }

  const existingDm =
    params.conversations.find(
      (conv) => conv.kind === "dm" && conv.peerAgentId?.toLowerCase() === normPrincipal,
    ) ?? null;
  if (existingDm) {
    return Object.freeze({
      kind: "conversation",
      conversationId: existingDm.conversationId,
    });
  }
  return null;
}

/* ---------------- Thread Details & Multi-Tab Right Panel ---------------- */

export type AgentInspectorTab = "details" | "diffs" | "activity" | "prs" | "agents";

const VALID_AGENT_INSPECTOR_TABS: ReadonlySet<AgentInspectorTab> = Object.freeze(
  new Set<AgentInspectorTab>(["details", "diffs", "activity", "prs", "agents"]),
);

export const AGENT_DM_INSPECTOR_TAB_STORAGE_KEY = "commonswarm.agent-dm.inspector-tab";

export function parseAgentInspectorTab(raw: unknown): AgentInspectorTab | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim() as AgentInspectorTab;
  return VALID_AGENT_INSPECTOR_TABS.has(trimmed) ? trimmed : null;
}

export function readAgentInspectorTab(storage?: Pick<Storage, "getItem"> | null): AgentInspectorTab {
  try {
    const store = storage ?? (typeof window !== "undefined" ? window.localStorage : null);
    const parsed = parseAgentInspectorTab(store?.getItem(AGENT_DM_INSPECTOR_TAB_STORAGE_KEY));
    return parsed ?? "details";
  } catch {
    return "details";
  }
}

export function writeAgentInspectorTab(
  tab: AgentInspectorTab,
  storage?: Pick<Storage, "setItem"> | null,
): void {
  if (!VALID_AGENT_INSPECTOR_TABS.has(tab)) return;
  try {
    const store = storage ?? (typeof window !== "undefined" ? window.localStorage : null);
    store?.setItem(AGENT_DM_INSPECTOR_TAB_STORAGE_KEY, tab);
  } catch {
    // Blocked storage must never break inspector navigation.
  }
}

export type ActivityFilterCategory = "all" | "commands" | "edits" | "tools";

export function classifyWorkItemCategory(item: TurnWorkItem): Exclude<ActivityFilterCategory, "all"> {
  const kind = item.toolKind.toLowerCase();
  if (kind === "command" || kind === "shell" || kind === "bash" || kind === "terminal" || item.command) {
    return "commands";
  }
  if (kind === "file_change" || kind === "file_edit" || kind === "patch" || kind === "edit") {
    return "edits";
  }
  const upstreamAction = classifyToolActivity({
    itemType: kind,
    title: item.summary ?? item.label,
  });
  if (upstreamAction === "command") return "commands";
  if (upstreamAction === "file_change") return "edits";
  return "tools";
}

export function filterWorkLogItems(
  items: readonly TurnWorkItem[],
  category: ActivityFilterCategory,
): readonly TurnWorkItem[] {
  if (category === "all") return items;
  return items.filter((item) => classifyWorkItemCategory(item) === category);
}

export interface DiffHunkStatsSummary {
  readonly fileCount: number;
  readonly totalAdditions: number;
  readonly totalDeletions: number;
}

export function summarizeDiffHunks(diffHunks: readonly DiffHunk[]): DiffHunkStatsSummary {
  const parsed = parseUnifiedDiffHunks(diffHunks);
  let totalAdditions = 0;
  let totalDeletions = 0;
  for (const file of parsed) {
    totalAdditions += file.additions;
    totalDeletions += file.deletions;
  }
  return Object.freeze({
    fileCount: parsed.length,
    totalAdditions,
    totalDeletions,
  });
}

export interface ThreadPlanStepSummary {
  readonly step: string;
  readonly status: "pending" | "in_progress" | "completed";
}

export type ThreadPlanSummary =
  | {
      readonly kind: "todo_list";
      readonly steps: readonly ThreadPlanStepSummary[];
      readonly completedCount: number;
      readonly totalCount: number;
      readonly explanation: string | null;
    }
  | {
      readonly kind: "proposed_plan";
      readonly markdown: string;
    };

export interface ThreadCheckpointFile {
  readonly path: string;
  readonly kind: string;
  readonly additions: number;
  readonly deletions: number;
}

export interface ThreadCheckpointSummary {
  readonly id: string;
  readonly runOrdinal: number | null;
  readonly status: "ready" | "missing" | "error" | "stale";
  readonly fileCount: number;
  readonly additions: number;
  readonly deletions: number;
  readonly files: readonly ThreadCheckpointFile[];
  readonly capturedAt: string | null;
}

export interface ThreadLinkedIssue {
  readonly key: string;
  readonly title: string | null;
  readonly state: string | null;
  readonly safeUrl: string | null;
}

export interface ThreadRunSummary {
  readonly totalRuns: number;
  readonly completedRuns: number;
  readonly failedRuns: number;
  readonly activeRunOrdinal: number | null;
  readonly latestStatus: string | null;
}

export interface AgentThreadDetailsModel {
  readonly threadId: string | null;
  readonly title: string;
  readonly kind: HostThreadKind | null;
  readonly hostLabel: string;
  readonly connectionMode: AgentThreadStoreState["mode"];
  readonly runState: AgentThreadStoreState["runState"];
  readonly projectId: string | null;
  readonly projectTitle: string | null;
  readonly workspaceRoot: string | null;
  readonly defaultBranch: string | null;
  readonly branch: string | null;
  readonly worktreePath: string | null;
  readonly isWorktree: boolean;
  readonly provider: string | null;
  readonly model: string | null;
  readonly runtimeMode: RuntimeMode | null;
  readonly interactionMode: string | null;
  readonly reasoningEffort: string | null;
  readonly pinned: boolean;
  readonly settled: boolean;
  readonly createdAt: string | null;
  readonly updatedAt: string | null;
  readonly lastSeenAt: string | null;
  readonly plan: ThreadPlanSummary | null;
  readonly checkpoints: readonly ThreadCheckpointSummary[];
  readonly linkedIssues: readonly ThreadLinkedIssue[];
  readonly runSummary: ThreadRunSummary;
  readonly schedules: readonly HostScheduledTask[];
}

function cleanOptionalText(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const cleaned = sanitizeDisplayText(value).trim();
  return cleaned.length > 0 ? cleaned : null;
}

function extractLatestPlan(nativeProjection: Record<string, unknown> | null): ThreadPlanSummary | null {
  if (!nativeProjection || !Array.isArray(nativeProjection.plans)) return null;
  for (let i = nativeProjection.plans.length - 1; i >= 0; i -= 1) {
    const raw = nativeProjection.plans[i];
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
    const plan = raw as Record<string, unknown>;
    if (plan.kind === "todo_list" && Array.isArray(plan.steps)) {
      const steps: ThreadPlanStepSummary[] = [];
      let completedCount = 0;
      for (const s of plan.steps) {
        if (!s || typeof s !== "object" || Array.isArray(s)) continue;
        const stepObj = s as Record<string, unknown>;
        const text = cleanOptionalText(stepObj.step ?? stepObj.label ?? stepObj.title);
        if (!text) continue;
        const status =
          stepObj.status === "completed"
            ? "completed"
            : stepObj.status === "in_progress" || stepObj.status === "inProgress"
              ? "in_progress"
              : "pending";
        if (status === "completed") completedCount += 1;
        steps.push(Object.freeze({ step: text, status }));
      }
      if (steps.length > 0) {
        return Object.freeze({
          kind: "todo_list",
          steps: Object.freeze(steps),
          completedCount,
          totalCount: steps.length,
          explanation: cleanOptionalText(plan.explanation),
        });
      }
    }
    if (plan.kind === "proposed_plan" && typeof plan.markdown === "string") {
      const md = sanitizeMultilineDisplayText(plan.markdown).trim();
      if (md.length > 0) {
        return Object.freeze({ kind: "proposed_plan", markdown: md });
      }
    }
  }
  return null;
}

function extractCheckpoints(nativeProjection: Record<string, unknown> | null): readonly ThreadCheckpointSummary[] {
  if (!nativeProjection || !Array.isArray(nativeProjection.checkpoints)) return Object.freeze([]);
  const out: ThreadCheckpointSummary[] = [];
  for (const raw of nativeProjection.checkpoints) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
    const cp = raw as Record<string, unknown>;
    const id = cleanOptionalText(cp.id);
    if (!id) continue;
    const status =
      cp.status === "ready" || cp.status === "missing" || cp.status === "error" || cp.status === "stale"
        ? cp.status
        : "ready";
    const files: ThreadCheckpointFile[] = [];
    let fileAdditions = 0;
    let fileDeletions = 0;
    if (Array.isArray(cp.files)) {
      for (const rawFile of cp.files) {
        if (!rawFile || typeof rawFile !== "object" || Array.isArray(rawFile)) continue;
        const f = rawFile as Record<string, unknown>;
        const path = cleanOptionalText(f.path);
        if (!path) continue;
        const additions = typeof f.additions === "number" && Number.isFinite(f.additions) ? Math.max(0, Math.trunc(f.additions)) : 0;
        const deletions = typeof f.deletions === "number" && Number.isFinite(f.deletions) ? Math.max(0, Math.trunc(f.deletions)) : 0;
        fileAdditions += additions;
        fileDeletions += deletions;
        files.push(
          Object.freeze({
            path,
            kind: cleanOptionalText(f.kind) ?? "modified",
            additions,
            deletions,
          }),
        );
      }
    }
    const totals =
      cp.filesTotal && typeof cp.filesTotal === "object" && !Array.isArray(cp.filesTotal)
        ? (cp.filesTotal as Record<string, unknown>)
        : null;
    const fileCount =
      totals && typeof totals.count === "number" && Number.isFinite(totals.count)
        ? Math.max(files.length, Math.trunc(totals.count))
        : files.length;
    const additions =
      totals && typeof totals.additions === "number" && Number.isFinite(totals.additions)
        ? Math.max(fileAdditions, Math.trunc(totals.additions))
        : fileAdditions;
    const deletions =
      totals && typeof totals.deletions === "number" && Number.isFinite(totals.deletions)
        ? Math.max(fileDeletions, Math.trunc(totals.deletions))
        : fileDeletions;
    out.push(
      Object.freeze({
        id,
        runOrdinal:
          typeof cp.appRunOrdinal === "number" && Number.isInteger(cp.appRunOrdinal) && cp.appRunOrdinal > 0
            ? cp.appRunOrdinal
            : null,
        status,
        fileCount,
        additions,
        deletions,
        files: Object.freeze(files),
        capturedAt: cleanOptionalText(cp.capturedAt),
      }),
    );
  }
  out.sort((a, b) => (b.capturedAt ?? "").localeCompare(a.capturedAt ?? "") || (b.runOrdinal ?? 0) - (a.runOrdinal ?? 0));
  return Object.freeze(out);
}

function extractLinkedIssues(threadRec: Record<string, unknown> | null): readonly ThreadLinkedIssue[] {
  if (!threadRec || !Array.isArray(threadRec.issues)) return Object.freeze([]);
  const seen = new Set<string>();
  const out: ThreadLinkedIssue[] = [];
  for (const raw of threadRec.issues) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
    const issue = raw as Record<string, unknown>;
    const key = cleanOptionalText(issue.key ?? issue.identifier ?? issue.id);
    if (!key) continue;
    const norm = key.toLowerCase();
    if (seen.has(norm)) continue;
    seen.add(norm);
    const rawUrl = typeof issue.url === "string" ? issue.url : "";
    out.push(
      Object.freeze({
        key,
        title: cleanOptionalText(issue.title),
        state: cleanOptionalText(issue.state ?? issue.status),
        safeUrl: rawUrl ? safeLinkedPrUrl(rawUrl) : null,
      }),
    );
  }
  return Object.freeze(out);
}

function extractRunSummary(nativeProjection: Record<string, unknown> | null): ThreadRunSummary {
  if (!nativeProjection || !Array.isArray(nativeProjection.runs)) {
    return Object.freeze({
      totalRuns: 0,
      completedRuns: 0,
      failedRuns: 0,
      activeRunOrdinal: null,
      latestStatus: null,
    });
  }
  let completedRuns = 0;
  let failedRuns = 0;
  let activeRunOrdinal: number | null = null;
  let latestStatus: string | null = null;
  for (const raw of nativeProjection.runs) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
    const run = raw as Record<string, unknown>;
    const status = cleanOptionalText(run.status);
    if (status) latestStatus = status;
    if (status === "completed") completedRuns += 1;
    if (status === "failed") failedRuns += 1;
    if (status === "preparing" || status === "starting" || status === "running" || status === "waiting") {
      if (typeof run.ordinal === "number" && Number.isInteger(run.ordinal)) {
        activeRunOrdinal = run.ordinal;
      }
    }
  }
  return Object.freeze({
    totalRuns: nativeProjection.runs.length,
    completedRuns,
    failedRuns,
    activeRunOrdinal,
    latestStatus,
  });
}

export function extractAgentThreadDetails(params: {
  readonly state: AgentThreadStoreState;
  readonly agentName: string;
  readonly hostLabel: string;
  readonly activeThread: HostThreadSummary | null;
  readonly projects?: readonly HostProjectSummary[];
  readonly schedules?: readonly HostScheduledTask[];
}): AgentThreadDetailsModel {
  const { state, agentName, hostLabel, activeThread, projects = [], schedules = [] } = params;
  const nativeProj =
    state.nativeProjection && typeof state.nativeProjection === "object"
      ? (state.nativeProjection as unknown as Record<string, unknown>)
      : null;
  const threadRec =
    nativeProj && nativeProj.thread && typeof nativeProj.thread === "object" && !Array.isArray(nativeProj.thread)
      ? (nativeProj.thread as Record<string, unknown>)
      : null;

  const threadId = cleanOptionalText(threadRec?.id) ?? activeThread?.threadId ?? state.activeThreadId ?? null;
  const title =
    cleanOptionalText(threadRec?.title) ??
    (activeThread ? sanitizeDisplayText(activeThread.title) : null) ??
    sanitizeDisplayText(agentName);
  const projectId =
    cleanOptionalText(threadRec?.projectId) ??
    activeThread?.projectId ??
    state.binding?.engineProjectId ??
    null;
  const project = projectId ? projects.find((p) => p.projectId === projectId) ?? null : null;
  const workspaceRoot = project?.workspaceRoot ? sanitizeDisplayText(project.workspaceRoot) : null;
  const branch = cleanOptionalText(threadRec?.branch) ?? (activeThread?.branch ? sanitizeDisplayText(activeThread.branch) : null);
  const worktreePath =
    cleanOptionalText(threadRec?.worktreePath) ??
    (activeThread?.worktreePath ? sanitizeDisplayText(activeThread.worktreePath) : null);
  const isWorktree = Boolean(
    worktreePath && (!workspaceRoot || worktreePath.toLowerCase() !== workspaceRoot.toLowerCase()),
  );

  const sel = state.modelSelection ?? activeThread?.modelSelection ?? null;
  const runtimeMode =
    sel?.runtimeMode ??
    (isRuntimeMode(threadRec?.runtimeMode) ? threadRec.runtimeMode : null);
  const interactionMode =
    cleanOptionalText(sel?.interactionMode) ?? cleanOptionalText(threadRec?.interactionMode);
  const reasoningEffort = sel ? extractReasoningEffort(sel) : null;

  const matchingSchedules = schedules.filter((task) => {
    if (threadId && task.threadId === threadId) return true;
    if (projectId && task.projectId === projectId) return true;
    return false;
  });

  return Object.freeze({
    threadId,
    title,
    kind: activeThread?.kind ?? null,
    hostLabel: sanitizeDisplayText(hostLabel),
    connectionMode: state.mode,
    runState: state.runState,
    projectId,
    projectTitle: project ? sanitizeDisplayText(project.title) : null,
    workspaceRoot,
    defaultBranch: project?.defaultBranch ? sanitizeDisplayText(project.defaultBranch) : null,
    branch,
    worktreePath,
    isWorktree,
    provider: sel ? sanitizeDisplayText(sel.provider) : null,
    model: sel ? sanitizeDisplayText(sel.model) : null,
    runtimeMode,
    interactionMode,
    reasoningEffort: reasoningEffort ? sanitizeDisplayText(reasoningEffort) : null,
    pinned: activeThread?.pinned === true,
    settled: activeThread?.settled === true,
    createdAt: cleanOptionalText(threadRec?.createdAt) ?? activeThread?.createdAt ?? null,
    updatedAt: cleanOptionalText(threadRec?.updatedAt) ?? activeThread?.updatedAt ?? null,
    lastSeenAt: state.lastSeenAt,
    plan: extractLatestPlan(nativeProj),
    checkpoints: extractCheckpoints(nativeProj),
    linkedIssues: extractLinkedIssues(threadRec),
    runSummary: extractRunSummary(nativeProj),
    schedules: Object.freeze(matchingSchedules),
  });
}
