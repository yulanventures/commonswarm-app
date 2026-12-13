import { isRuntimeMode, minRuntimeMode, type RuntimeMode } from "../engine-adapter/types.js";

function record(raw: unknown): Record<string, unknown> | undefined {
  return raw && typeof raw === "object" && !Array.isArray(raw) ? raw as Record<string, unknown> : undefined;
}

const id = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$/.test(value);

/**
 * Match opaque wire IDs only by exact equality against engine projections.
 * Never URL-decode them or interpolate them into filesystem or URL paths.
 */
export function isOpaqueEngineId(value: unknown): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= 512 &&
    /^[A-Za-z0-9_-](?:[A-Za-z0-9_.:-]|%[0-9A-Fa-f]{2})*$/.test(value) &&
    !/(\.\.|%(?:2e|2f|5c|00))/i.test(value);
}

export const STOCK_THREAD_ID = /^(?!.*\.\.)(?=[A-Za-z0-9_.:-]{1,128}$)[A-Za-z0-9_-][A-Za-z0-9_.-]*(?::[A-Za-z0-9_-][A-Za-z0-9_.-]*)*$/;

/** The only commands the local owner may send into a side chat of the bound thread. */
export const STOCK_SIDE_CHAT_WRITE_TYPES: ReadonlySet<string> = new Set([
  "message.dispatch", "run.interrupt", "thread.stop", "runtime-request.respond", "thread.user-input.dismiss", "thread.archive",
  "thread.runtime-mode.set", "thread.delete", "thread.model-selection.set", "thread.interaction-mode.set", "thread.visit",
]);
/** Side chats one seat binding may create, archived ones included. */
export const STOCK_SIDE_CHAT_LIMIT = 8;
const SIDE_CHAT_FORK_KEYS = [
  "type", "commandId", "createdBy", "creationSource", "sourceThreadId", "targetThreadId", "sourcePoint", "sideChat", "title",
] as const;
const MERGE_BACK_KEYS = ["type", "commandId", "createdBy", "creationSource", "sourceThreadId", "targetThreadId", "sourcePoint"] as const;

const validAttachmentName = (value: unknown): value is string =>
  typeof value === "string" &&
  value.length > 0 &&
  value.length <= 255 &&
  value.trim().length > 0 &&
  value !== "." &&
  value !== ".." &&
  !/[/\\\x00-\x1f\x7f]/.test(value);

const safeRelativePath = (value: unknown): value is string => {
  if (typeof value !== "string" || value.length === 0 || value.length > 2048) return false;
  if (/[\x00-\x1f\x7f\\]/.test(value) || value.startsWith("/") || /^[A-Za-z]:/.test(value)) return false;
  return !value.split("/").some((segment) => segment === "..");
};

const safeString = (value: unknown, maxLength: number): value is string =>
  typeof value === "string" && value.length <= maxLength && !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value);

const APPROVAL_DECISIONS = new Set(["accept", "acceptForSession", "acceptAlways", "decline", "cancel"]);
const PR_LINK_SOURCES = new Set(["manual", "created", "agent", "stack", "stack-dismissed"]);
const PR_WATCH_UNTIL = new Set(["checks", "merged"]);
const ISSUE_LINK_SOURCES = new Set(["manual", "agent"]);
const PR_KEY_FIELDS = ["type", "commandId", "threadId", "host", "repository", "number"] as const;
const ISSUE_KEY_FIELDS = ["type", "commandId", "threadId", "tracker", "host", "scope", "key"] as const;

function onlyKeys(input: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(input).every((key) => allowed.includes(key));
}

function boundedText(raw: unknown, max: number): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 && trimmed.length <= max && !/[\x00-\x1f\x7f]/.test(trimmed) ? trimmed : null;
}

function safePrNumber(raw: unknown): number | null {
  return typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 1 && raw <= 2_147_483_647 ? raw : null;
}

/** `ThreadPullRequestKey`: host, repository and number, as the watch command spells them. */
function threadPullRequestKey(input: Record<string, unknown>): { host: string; repository: string; number: number } | null {
  const host = safePrHost(input.host);
  const repository = safePrRepo(input.repository);
  const number = safePrNumber(input.number);
  return host && repository && number !== null ? { host, repository, number } : null;
}

/** `ThreadIssueKey`: tracker, host, tracker scope and issue key. */
function threadIssueKey(input: Record<string, unknown>): { tracker: string; host: string; scope: string; key: string } | null {
  const tracker = typeof input.tracker === "string" && /^[a-z][a-z0-9-]{0,63}$/.test(input.tracker) ? input.tracker : null;
  const host = safePrHost(input.host);
  const scope = boundedText(input.scope, 256);
  const key = boundedText(input.key, 256);
  return tracker && host && scope && key ? { tracker, host, scope, key } : null;
}
const STRICT_ISO_TIMESTAMP =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;

function safeIsoTimestamp(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length > 40 || !STRICT_ISO_TIMESTAMP.test(raw)) return null;
  return Number.isFinite(Date.parse(raw)) ? raw : null;
}

function safePinOrderKey(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 128) return null;
  return /^[A-Za-z0-9_-]+$/.test(raw) ? raw : null;
}

/** Mirrors upstream `ThreadTag`: trimmed, 1 to 64 characters, no control characters. */
export function safeThreadTag(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const tag = raw.trim();
  return tag.length > 0 && tag.length <= 64 && !/\p{Cc}/u.test(tag) ? tag : null;
}

/** Mirrors upstream `ThreadGroup`; undefined when malformed. */
/** A server or skill name a thread may switch: the engine skips names it does not define. */
export const TOOL_OVERRIDE_NAME = /^[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,127}$/;
export const MAX_TOOL_OVERRIDES = 64;

/**
 * A thread's tool switches as a client may set them: `mcpServers` and `skills` maps only, each
 * with at most 64 names and boolean values. Returns null for anything else.
 */
export function safeToolOverrides(raw: unknown): Record<string, Record<string, boolean>> | null {
  const input = record(raw);
  if (!input || Object.keys(input).some((key) => key !== "mcpServers" && key !== "skills")) return null;
  const out: Record<string, Record<string, boolean>> = {};
  for (const key of ["mcpServers", "skills"] as const) {
    if (input[key] === undefined) continue;
    const map = record(input[key]);
    if (!map) return null;
    const entries = Object.entries(map);
    if (entries.length > MAX_TOOL_OVERRIDES) return null;
    const safe: Record<string, boolean> = {};
    for (const [name, enabled] of entries) {
      if (!TOOL_OVERRIDE_NAME.test(name) || name in Object.prototype || typeof enabled !== "boolean") return null;
      safe[name] = enabled;
    }
    out[key] = safe;
  }
  return out;
}

export function safeThreadGroup(raw: unknown): { id: string; name: string } | undefined {
  const group = record(raw);
  if (!group || typeof group.id !== "string" || typeof group.name !== "string") return undefined;
  const groupId = group.id.trim();
  const name = group.name.trim();
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(groupId) || name.length === 0 || name.length > 80 || /\p{Cc}/u.test(name)) {
    return undefined;
  }
  return { id: groupId, name };
}

function safePrHost(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 255 || !/^[A-Za-z0-9.-]+(?::\d{1,5})?$/.test(trimmed) || trimmed.includes("..")) {
    return null;
  }
  return trimmed;
}

function safePrRepo(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed.length > 255 ||
    trimmed.includes("..") ||
    !/^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)+$/.test(trimmed)
  ) {
    return null;
  }
  return trimmed;
}

function safeHttpsPrUrl(raw: unknown, expectedHost?: string): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048 || /[\x00-\x1f\x7f]/.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password) return null;
  const hostLower = parsed.hostname.toLowerCase();
  if (!hostLower || hostLower === "localhost" || hostLower === "127.0.0.1" || hostLower === "[::1]" || hostLower === "::1") {
    return null;
  }
  if (expectedHost && parsed.host.toLowerCase() !== expectedHost.toLowerCase() && hostLower !== expectedHost.toLowerCase()) {
    return null;
  }
  return parsed.toString();
}

export function sanitizeStockModelSelection(
  raw: unknown,
  allowedProviders?: readonly string[],
): {
  instanceId: string;
  model: string;
  options?: Array<{ id: string; value: string | boolean }>;
} | null {
  const input = record(raw);
  if (!input) return null;
  const instanceId = typeof input.instanceId === "string" ? input.instanceId : undefined;
  const model = typeof input.model === "string" ? input.model.trim() : "";
  if (!id(instanceId) || !model || model.length > 200 || /[\x00-\x1f\x7f]/.test(model)) return null;
  if (allowedProviders && !allowedProviders.includes(instanceId)) return null;
  let safeOptions: Array<{ id: string; value: string | boolean }> | undefined;
  if (input.options !== undefined && input.options !== null) {
    safeOptions = [];
    if (Array.isArray(input.options)) {
      if (input.options.length > 32) return null;
      const seen = new Set<string>();
      for (const entry of input.options) {
        const option = record(entry);
        if (!option || !id(option.id) || seen.has(option.id)) return null;
        if (typeof option.value === "boolean") {
          seen.add(option.id);
          safeOptions.push({ id: option.id, value: option.value });
        } else if (typeof option.value === "string" && option.value.trim().length > 0 &&
            option.value.length <= 256 && !/[\x00-\x1f\x7f]/.test(option.value)) {
          seen.add(option.id);
          safeOptions.push({ id: option.id, value: option.value.trim() });
        } else {
          return null;
        }
      }
    } else {
      const optionMap = record(input.options);
      if (!optionMap) return null;
      const entries = Object.entries(optionMap);
      if (entries.length > 32) return null;
      for (const [key, value] of entries) {
        if (!id(key) || key in Object.prototype) return null;
        if (typeof value === "boolean") {
          safeOptions.push({ id: key, value });
        } else if (typeof value === "string" && value.trim().length > 0 &&
            value.length <= 256 && !/[\x00-\x1f\x7f]/.test(value)) {
          safeOptions.push({ id: key, value: value.trim() });
        } else {
          return null;
        }
      }
    }
  }
  return {
    instanceId,
    model,
    ...(safeOptions !== undefined ? { options: safeOptions } : {}),
  };
}

function sanitizeAttachmentList(
  raw: unknown,
  hasAttachment: (attachment: string) => boolean,
): Array<{ id: string; type: "image" | "file"; name: string; mimeType: string; sizeBytes: number }> | null {
  if (!Array.isArray(raw) || raw.length > 12) return null;
  const safeAttachments: Array<{
    id: string; type: "image" | "file"; name: string; mimeType: string; sizeBytes: number;
  }> = [];
  for (const rawAttachment of raw) {
    const attachment = record(rawAttachment);
    if (!attachment || !id(attachment.id) || !hasAttachment(attachment.id) ||
        (attachment.type !== "image" && attachment.type !== "file") ||
        !validAttachmentName(attachment.name) ||
        typeof attachment.mimeType !== "string" || attachment.mimeType.length > 100 ||
        typeof attachment.sizeBytes !== "number" || !Number.isSafeInteger(attachment.sizeBytes) ||
        attachment.sizeBytes < 1) return null;
    safeAttachments.push({
      id: attachment.id, type: attachment.type, name: attachment.name,
      mimeType: attachment.mimeType, sizeBytes: attachment.sizeBytes,
    });
  }
  return safeAttachments;
}

/** Upstream's `fnv1a64` from `shared/composerContextReferences.ts`, for its composer context ids. */
function composerContextHash(value: string): string {
  let forward = 0x811c9dc5;
  let reverse = 0x9dc5811c;
  for (let index = 0; index < value.length; index += 1) {
    forward ^= value.charCodeAt(index);
    forward = Math.imul(forward, 0x01000193) >>> 0;
    reverse ^= value.charCodeAt(value.length - 1 - index);
    reverse = Math.imul(reverse, 0x01000193) >>> 0;
  }
  return `${forward.toString(16).padStart(8, "0")}${reverse.toString(16).padStart(8, "0")}`;
}

/** The context id upstream's `toKindScopedComposerContextId("thread", threadId)` builds. */
export function stockThreadContextId(threadId: string): string {
  const producerId = `thread_${threadId}`;
  if (/^[a-z0-9_-]{1,128}$/i.test(producerId)) return producerId;
  const slug = producerId.replace(/[^a-z0-9_-]+/gi, "-").replace(/^-+|-+$/g, "").slice(0, 48);
  return `${slug || "ctx"}-${composerContextHash(producerId)}`;
}

/** A thread chip's label or title: trimmed, at most 200 characters, with none of the reference markup. */
function threadContextText(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const text = raw.trim();
  return text.length > 0 && text.length <= 200 && !/[\x00-\x1f\x7f-\x9f[\]\\]/.test(text) ? text : null;
}

/**
 * Which threads a `thread` context record may name, and the engine environment it is stamped with.
 * Without it, a `thread` record refuses the whole send.
 */
export interface StockThreadContextAdmission {
  readonly admitted: (threadId: string) => boolean;
  /** The engine's own environment id; absent, the record's id is kept when well formed. */
  readonly environmentId?: string;
}

function sanitizeComposerContext(
  raw: unknown,
  threadId: string,
  hasAttachment: (attachment: string) => boolean,
  threadContext?: StockThreadContextAdmission,
): { version: 1; records: Array<Record<string, unknown>> } | null {
  const ctx = record(raw);
  if (!ctx || ctx.version !== 1 || ctx.guest !== undefined || !Array.isArray(ctx.records) || ctx.records.length > 200) {
    return null;
  }
  const seen = new Set<string>();
  const records: Array<Record<string, unknown>> = [];
  let serializedSize = 0;
  for (const rawEntry of ctx.records) {
    const entry = record(rawEntry);
    if (!entry || entry.version !== 1 || typeof entry.contextId !== "string" ||
        !/^[a-z0-9_-]{1,128}$/i.test(entry.contextId) || seen.has(entry.contextId) ||
        !safeString(entry.label, 200)) return null;
    seen.add(entry.contextId);
    const base = { version: 1, contextId: entry.contextId, label: entry.label };
    let clean: Record<string, unknown> | null = null;
    switch (entry.kind) {
      case "image":
      case "file": {
        if (!id(entry.attachmentId) || !hasAttachment(entry.attachmentId) ||
            !validAttachmentName(entry.name) || typeof entry.mimeType !== "string" ||
            entry.mimeType.length > 100 || typeof entry.sizeBytes !== "number" ||
            !Number.isSafeInteger(entry.sizeBytes) || entry.sizeBytes < 0) return null;
        clean = {
          ...base, kind: entry.kind, attachmentId: entry.attachmentId, name: entry.name,
          mimeType: entry.mimeType, sizeBytes: entry.sizeBytes,
        };
        break;
      }
      case "thread": {
        // A side chat chip ("Add to chat"): only an admitted side chat of this seat, rebuilt to its id
        // and display fields; anything else it carries is dropped and the engine resolves the content.
        const named = entry.threadId;
        if (!threadContext || typeof named !== "string" || !STOCK_THREAD_ID.test(named) ||
            !threadContext.admitted(named) || entry.contextId !== stockThreadContextId(named)) return null;
        const label = threadContextText(entry.label);
        const title = threadContextText(entry.title);
        const environmentId = threadContext.environmentId ?? entry.environmentId;
        if (!label || !title || !id(environmentId)) return null;
        clean = { version: 1, kind: "thread", contextId: entry.contextId, label, environmentId, threadId: named, title };
        break;
      }
      case "mention": {
        if (!safeRelativePath(entry.path)) return null;
        clean = { ...base, kind: "mention", path: entry.path };
        break;
      }
      case "skill": {
        if (typeof entry.name !== "string" || !entry.name.trim() || entry.name.length > 255 ||
            /[\x00-\x1f\x7f]/.test(entry.name)) return null;
        clean = { ...base, kind: "skill", name: entry.name.trim() };
        break;
      }
      case "terminal": {
        if (!safeString(entry.terminalId, 255) || !entry.terminalId.trim() ||
            !safeString(entry.terminalLabel, 255) || !entry.terminalLabel.trim() ||
            typeof entry.lineStart !== "number" || !Number.isSafeInteger(entry.lineStart) || entry.lineStart < 0 ||
            typeof entry.lineEnd !== "number" || !Number.isSafeInteger(entry.lineEnd) || entry.lineEnd < entry.lineStart ||
            !safeString(entry.text, 64_000)) return null;
        clean = {
          ...base, kind: "terminal", terminalId: entry.terminalId.trim(),
          terminalLabel: entry.terminalLabel.trim(), lineStart: entry.lineStart,
          lineEnd: entry.lineEnd, text: entry.text,
        };
        break;
      }
      case "review-comment": {
        if (!safeString(entry.sectionId, 255) || !entry.sectionId ||
            !safeString(entry.sectionTitle, 2048) || !safeRelativePath(entry.filePath) ||
            typeof entry.startIndex !== "number" || !Number.isSafeInteger(entry.startIndex) || entry.startIndex < 0 ||
            typeof entry.endIndex !== "number" || !Number.isSafeInteger(entry.endIndex) || entry.endIndex < entry.startIndex ||
            !safeString(entry.rangeLabel, 2048) || !safeString(entry.text, 16_000) ||
            !safeString(entry.diff, 32_000)) return null;
        clean = {
          ...base, kind: "review-comment", sectionId: entry.sectionId, sectionTitle: entry.sectionTitle,
          filePath: entry.filePath, startIndex: entry.startIndex, endIndex: entry.endIndex,
          rangeLabel: entry.rangeLabel, text: entry.text, diff: entry.diff,
          ...(safeString(entry.fenceLanguage, 64) ? { fenceLanguage: entry.fenceLanguage } : {}),
        };
        break;
      }
      case "response": {
        const citation = record(entry.citation);
        if (!isOpaqueEngineId(entry.itemId) || !citation) return null;
        if (citation.threadId !== undefined && citation.threadId !== threadId) return null;
        const safeCitation: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(citation)) {
          if (k in Object.prototype || k === "environmentId") continue;
          if (k === "threadId") {
            if (v !== threadId) return null;
            safeCitation[k] = threadId;
          } else if (typeof v === "string" && safeString(v, 2048)) {
            safeCitation[k] = v;
          } else if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) {
            safeCitation[k] = v;
          } else if (typeof v === "boolean" || v === null) {
            safeCitation[k] = v;
          }
        }
        clean = { ...base, kind: "response", itemId: entry.itemId, citation: safeCitation };
        break;
      }
      default:
        return null;
    }
    if (!clean) return null;
    serializedSize += JSON.stringify(clean).length;
    if (serializedSize > 1_000_000) return null;
    records.push(clean);
  }
  return { version: 1, records };
}

function sanitizeAnswers(raw: unknown): Record<string, unknown> | null {
  const input = record(raw);
  if (!input) return null;
  const entries = Object.entries(input);
  if (entries.length > 64) return null;
  const out: Record<string, unknown> = {};
  let totalBytes = 0;
  for (const [key, value] of entries) {
    if (!key || key.length > 255 || key in Object.prototype || /[\x00-\x1f\x7f]/.test(key)) return null;
    if (typeof value === "string" && safeString(value, 16_000)) {
      out[key] = value;
      totalBytes += value.length;
    } else if (typeof value === "boolean" || (typeof value === "number" && Number.isFinite(value))) {
      out[key] = value;
      totalBytes += 16;
    } else if (Array.isArray(value) && value.length <= 64 && value.every((v) => typeof v === "string" && safeString(v, 4_000))) {
      out[key] = [...value];
      totalBytes += value.reduce((sum, item) => sum + item.length, 0);
    } else {
      return null;
    }
    if (totalBytes > 64_000) return null;
  }
  return out;
}

function creationFieldsOk(input: Record<string, unknown>): boolean {
  return (input.createdBy === undefined || input.createdBy === "user") &&
    (input.creationSource === undefined || (typeof input.creationSource === "string" && input.creationSource.length <= 64));
}

/**
 * A side chat of the bound thread, rebuilt field by field. The source is the bound thread only,
 * the copy point is its latest stable state, and every placement, provider and runtime field is
 * refused so the engine copies them from the bound thread.
 */
function stockSideChatFork(input: Record<string, unknown>, boundThreadId: string): Record<string, unknown> | null {
  if (!onlyKeys(input, SIDE_CHAT_FORK_KEYS) || !creationFieldsOk(input) || !id(input.commandId)) return null;
  if (input.sourceThreadId !== boundThreadId || input.sideChat !== true) return null;
  const target = input.targetThreadId;
  if (typeof target !== "string" || !STOCK_THREAD_ID.test(target) || target === boundThreadId) return null;
  const point = record(input.sourcePoint);
  if (!point || Object.keys(point).length !== 1 || point.type !== "latest_stable") return null;
  let title: string | undefined;
  if (input.title !== undefined) {
    if (typeof input.title !== "string" || /[\x00-\x1f\x7f-\x9f]/.test(input.title)) return null;
    title = input.title.trim();
    if (title.length === 0 || title.length > 200) return null;
  }
  return {
    type: "thread.fork", commandId: input.commandId, createdBy: "user", creationSource: "web",
    sourceThreadId: boundThreadId, targetThreadId: target, sourcePoint: { type: "latest_stable" }, sideChat: true,
    ...(title === undefined ? {} : { title }),
  };
}

/** A side chat's finished run merged back into the bound thread, and nowhere else. */
function stockMergeBack(input: Record<string, unknown>, boundThreadId: string): Record<string, unknown> | null {
  if (!onlyKeys(input, MERGE_BACK_KEYS) || !creationFieldsOk(input) || !id(input.commandId)) return null;
  const source = input.sourceThreadId;
  if (input.targetThreadId !== boundThreadId || typeof source !== "string" || !STOCK_THREAD_ID.test(source) ||
      source === boundThreadId) return null;
  const point = record(input.sourcePoint);
  if (!point || Object.keys(point).length !== 2 || point.type !== "run" || !isOpaqueEngineId(point.runId)) return null;
  return {
    type: "thread.merge_back", commandId: input.commandId, createdBy: "user", creationSource: "web",
    sourceThreadId: source, targetThreadId: boundThreadId, sourcePoint: { type: "run", runId: point.runId },
  };
}

export function stockCommand(
  raw: unknown,
  threadId: string,
  ceiling: RuntimeMode,
  hasAttachment: (attachment: string) => boolean,
  options?: {
    readonly allowedProviders?: readonly string[];
    readonly allowAcceptAlways?: boolean;
    readonly localOwner?: boolean;
    /** `threadId` is an admitted side chat of the local owner, not the bound thread. */
    readonly sideChat?: boolean;
    /** Side chats a composer `thread` record may name; only ever set for the local owner. */
    readonly threadContext?: StockThreadContextAdmission;
  },
): Record<string, unknown> | null {
  const input = record(raw);
  // Side chats name two threads and no `threadId`; `threadId` is then the bound thread.
  if (input?.type === "thread.fork" || input?.type === "thread.merge_back") {
    if (options?.localOwner !== true) return null;
    return input.type === "thread.fork" ? stockSideChatFork(input, threadId) : stockMergeBack(input, threadId);
  }
  if (input?.threadId !== threadId || !id(input.commandId)) return null;
  const command = { type: input.type, commandId: input.commandId, threadId };
  switch (input.type) {
    case "message.dispatch":
    case "queued-run.edit": {
      if (typeof input.text !== "string" || input.text.length > 100_000) return null;
      const attachments = input.attachments;
      let safeAttachments: Array<{
        id: string; type: "image" | "file"; name: string; mimeType: string; sizeBytes: number;
      }> = [];
      if (attachments !== undefined || input.type === "message.dispatch") {
        const parsed = sanitizeAttachmentList(attachments, hasAttachment);
        if (!parsed) return null;
        safeAttachments = parsed;
      }
      const modelSelection = input.modelSelection !== undefined
        ? sanitizeStockModelSelection(input.modelSelection, options?.allowedProviders)
        : undefined;
      if (input.modelSelection !== undefined && !modelSelection) return null;
      const context = input.context !== undefined
        ? sanitizeComposerContext(input.context, threadId, hasAttachment, options?.threadContext)
        : undefined;
      if (input.context !== undefined && !context) return null;
      if (input.type === "queued-run.edit") {
        return isOpaqueEngineId(input.runId) ? {
          ...command, runId: input.runId, text: input.text,
          ...(attachments === undefined ? {} : { attachments: safeAttachments }),
          ...(modelSelection ? { modelSelection } : {}),
          ...(context ? { context } : {}),
        } : null;
      }
      const mode = record(input.dispatchMode);
      if (!isOpaqueEngineId(input.messageId) || !mode) return null;
      const dispatchMode = mode.type === "start_immediately" || mode.type === "queue_after_active"
        ? { type: mode.type }
        : mode.type === "steer_active" && isOpaqueEngineId(mode.targetRunId)
          ? { type: mode.type, targetRunId: mode.targetRunId } : null;
      const intent = mode.type === "steer_active" ? "steer" : input.deliveryIntent;
      const titleSeed = typeof input.titleSeed === "string" && input.titleSeed.trim().length > 0 &&
        input.titleSeed.length <= 255 ? input.titleSeed.trim() : undefined;
      return dispatchMode ? {
        ...command, messageId: input.messageId, text: input.text, attachments: safeAttachments, dispatchMode,
        ...(modelSelection ? { modelSelection } : {}),
        ...(context ? { context } : {}),
        ...(titleSeed ? { titleSeed } : {}),
        ...(input.freshContext === true ? { freshContext: true } : {}),
        ...(isOpaqueEngineId(input.manualContinuationOfRunId) ? { manualContinuationOfRunId: input.manualContinuationOfRunId } : {}),
        ...(intent === "auto" || intent === "steer" || intent === "restart" ? { deliveryIntent: intent } : {}),
        ...(input.explicitQueue === true && mode.type === "queue_after_active" ? { explicitQueue: true } : {}),
        createdBy: "user", creationSource: "web",
      } : null;
    }
    case "thread.model-selection.set":
    case "provider.switch": {
      const modelSelection = sanitizeStockModelSelection(input.modelSelection, options?.allowedProviders);
      return modelSelection ? { ...command, modelSelection } : null;
    }
    case "runtime-request.respond": {
      if (!isOpaqueEngineId(input.requestId)) return null;
      let decision: string | undefined;
      if (input.decision !== undefined) {
        if (typeof input.decision !== "string" || !APPROVAL_DECISIONS.has(input.decision)) return null;
        if (input.decision === "acceptAlways" && options?.allowAcceptAlways !== true) return null;
        decision = input.decision;
      }
      let feedback: string | undefined;
      if (input.feedback !== undefined) {
        if (!safeString(input.feedback, 16_000)) return null;
        feedback = input.feedback;
      }
      let answers: Record<string, unknown> | undefined;
      if (input.answers !== undefined) {
        const parsed = sanitizeAnswers(input.answers);
        if (!parsed) return null;
        answers = parsed;
      }
      let attachmentsByQuestionId: Record<string, ReturnType<typeof sanitizeAttachmentList>> | undefined;
      if (input.attachmentsByQuestionId !== undefined) {
        const rawMap = record(input.attachmentsByQuestionId);
        if (!rawMap) return null;
        const entries = Object.entries(rawMap);
        if (entries.length > 32) return null;
        attachmentsByQuestionId = {};
        for (const [qId, list] of entries) {
          if (!qId || qId.length > 255 || qId in Object.prototype) return null;
          const parsed = sanitizeAttachmentList(list, hasAttachment);
          if (!parsed) return null;
          attachmentsByQuestionId[qId] = parsed;
        }
      }
      if (decision === undefined && answers === undefined) return null;
      return {
        ...command,
        requestId: input.requestId,
        ...(decision !== undefined ? { decision } : {}),
        ...(feedback !== undefined ? { feedback } : {}),
        ...(answers !== undefined ? { answers } : {}),
        ...(attachmentsByQuestionId !== undefined ? { attachmentsByQuestionId } : {}),
      };
    }
    case "thread.user-input.dismiss":
      return isOpaqueEngineId(input.requestId) ? { ...command, requestId: input.requestId } : null;
    case "checkpoint.rollback":
      return isOpaqueEngineId(input.scopeId) && isOpaqueEngineId(input.checkpointId)
        ? {
            ...command,
            scopeId: input.scopeId,
            checkpointId: input.checkpointId,
            ...(typeof input.restoreFiles === "boolean" ? { restoreFiles: input.restoreFiles } : {}),
          }
        : null;
    case "run.interrupt":
      return isOpaqueEngineId(input.runId) ? { ...command, runId: input.runId, holdQueue: true } : null;
    case "subagent.stop":
      return options?.localOwner === true && isOpaqueEngineId(input.runId) && isOpaqueEngineId(input.subagentId)
        ? { ...command, runId: input.runId, subagentId: input.subagentId }
        : null;
    case "thread.pull-request.watch": {
      if (options?.localOwner !== true) return null;
      const host = safePrHost(input.host);
      const repository = safePrRepo(input.repository);
      const number =
        typeof input.number === "number" && Number.isSafeInteger(input.number) && input.number >= 1 && input.number <= 2_147_483_647
          ? input.number
          : null;
      if (!host || !repository || number === null || typeof input.watching !== "boolean") return null;
      const out: Record<string, unknown> = { ...command, host, repository, number, watching: input.watching };
      if (input.until !== undefined) {
        if (typeof input.until !== "string" || !PR_WATCH_UNTIL.has(input.until)) return null;
        out.until = input.until;
      }
      if (input.checksPending !== undefined) {
        if (typeof input.checksPending !== "boolean") return null;
        out.checksPending = input.checksPending;
      }
      if (input.expectedEndedWatch !== undefined) {
        if (
          input.expectedEndedWatch !== null &&
          (typeof input.expectedEndedWatch !== "string" || input.expectedEndedWatch.length > 40 || !Number.isFinite(Date.parse(input.expectedEndedWatch)))
        ) {
          return null;
        }
        out.expectedEndedWatch = input.expectedEndedWatch;
      }
      if (input.link !== undefined) {
        const link = record(input.link);
        const url = safeHttpsPrUrl(link?.url, host);
        const source = typeof link?.source === "string" && PR_LINK_SOURCES.has(link.source) ? link.source : null;
        const repoUrl = link?.repositoryWebUrl === undefined ? undefined : safeHttpsPrUrl(link.repositoryWebUrl, host);
        if (!link || !url || !source || (link.repositoryWebUrl !== undefined && !repoUrl)) return null;
        out.link = { url, source, ...(repoUrl ? { repositoryWebUrl: repoUrl } : {}) };
      }
      return out;
    }
    case "thread.pull-request.link": {
      if (options?.localOwner !== true || !onlyKeys(input, [...PR_KEY_FIELDS, "url", "source", "repositoryWebUrl"])) return null;
      const key = threadPullRequestKey(input);
      if (!key) return null;
      const url = safeHttpsPrUrl(input.url, key.host);
      const source = typeof input.source === "string" && PR_LINK_SOURCES.has(input.source) ? input.source : null;
      const repoUrl = input.repositoryWebUrl === undefined ? undefined : safeHttpsPrUrl(input.repositoryWebUrl, key.host);
      if (!url || !source || (input.repositoryWebUrl !== undefined && !repoUrl)) return null;
      return { ...command, ...key, url, source, ...(repoUrl ? { repositoryWebUrl: repoUrl } : {}) };
    }
    case "thread.pull-request.unlink": {
      if (options?.localOwner !== true || !onlyKeys(input, PR_KEY_FIELDS)) return null;
      const key = threadPullRequestKey(input);
      return key ? { ...command, ...key } : null;
    }
    case "thread.issue.link": {
      if (options?.localOwner !== true ||
          !onlyKeys(input, [...ISSUE_KEY_FIELDS, "projectId", "url", "displayKey", "title", "source"])) return null;
      const key = threadIssueKey(input);
      const projectId = boundedText(input.projectId, 256);
      const url = safeHttpsPrUrl(input.url);
      const displayKey = boundedText(input.displayKey, 512);
      const title = boundedText(input.title, 512);
      const source = typeof input.source === "string" && ISSUE_LINK_SOURCES.has(input.source) ? input.source : null;
      if (!key || !projectId || projectId !== input.projectId || !url || !displayKey || !title || !source) return null;
      return { ...command, ...key, projectId, url, displayKey, title, source };
    }
    case "thread.issue.unlink": {
      if (options?.localOwner !== true || !onlyKeys(input, ISSUE_KEY_FIELDS)) return null;
      const key = threadIssueKey(input);
      return key ? { ...command, ...key } : null;
    }
    case "thread.tool-overrides.set": {
      // A thread switches servers and skills the environment defines; it never defines one.
      if (options?.localOwner !== true) return null;
      if (Object.keys(input).some((key) => !["type", "commandId", "threadId", "toolOverrides"].includes(key))) return null;
      const toolOverrides = safeToolOverrides(input.toolOverrides);
      return toolOverrides ? { ...command, toolOverrides } : null;
    }
    case "thread.stop":
    case "queue.resume":
      return command;
    case "queued-run.start":
    case "queued-run.cancel":
      return isOpaqueEngineId(input.runId) ? { ...command, runId: input.runId } : null;
    case "queued-run.reorder":
      return isOpaqueEngineId(input.runId) && (input.beforeRunId === null || isOpaqueEngineId(input.beforeRunId))
        ? { ...command, runId: input.runId, beforeRunId: input.beforeRunId } : null;
    case "queued-message.promote-to-steer":
      return isOpaqueEngineId(input.queuedRunId) && isOpaqueEngineId(input.targetRunId)
        ? { ...command, queuedRunId: input.queuedRunId, targetRunId: input.targetRunId } : null;
    case "thread.delete":
      // A side chat only: discarded while unused, or deleted outright by its Delete button.
      if (options?.localOwner !== true || options.sideChat !== true) return null;
      if (onlyKeys(input, ["type", "commandId", "threadId"])) return command;
      return input.onlyIfUnused === true && onlyKeys(input, ["type", "commandId", "threadId", "onlyIfUnused"])
        ? { ...command, onlyIfUnused: true } : null;
    case "thread.runtime-mode.set":
      return isRuntimeMode(input.runtimeMode)
        ? { ...command, runtimeMode: minRuntimeMode(input.runtimeMode, ceiling) } : null;
    case "thread.interaction-mode.set":
      return input.interactionMode === "default" || input.interactionMode === "plan"
        ? { ...command, interactionMode: input.interactionMode } : null;
    case "thread.metadata.update":
      if (input.regenerateTitle !== undefined) return null;
      return typeof input.title === "string" && input.title.trim().length > 0 && input.title.length <= 255
        ? { ...command, title: input.title.trim() } : null;
    case "thread.visit":
      return typeof input.visitedAt === "string" && input.visitedAt.length <= 40 && Number.isFinite(Date.parse(input.visitedAt))
        ? { ...command, visitedAt: input.visitedAt, opened: input.opened === true } : null;
    case "thread.pin": {
      if (input.orderKey === undefined) return command;
      const orderKey = safePinOrderKey(input.orderKey);
      return orderKey ? { ...command, orderKey } : null;
    }
    case "thread.tag.set": {
      const tag = safeThreadTag(input.tag);
      return tag !== null && typeof input.tagged === "boolean" ? { ...command, tag, tagged: input.tagged } : null;
    }
    case "thread.group.set": {
      const group = input.group === null ? null : safeThreadGroup(input.group);
      if (group === undefined) return null;
      if (input.expectedGroup === undefined) return { ...command, group };
      const expectedGroup = input.expectedGroup === null ? null : safeThreadGroup(input.expectedGroup);
      return expectedGroup === undefined ? null : { ...command, group, expectedGroup };
    }
    case "thread.pin.reorder":
    case "thread.active.reorder": {
      const orderKey = safePinOrderKey(input.orderKey);
      return orderKey ? { ...command, orderKey } : null;
    }
    case "thread.unpin":
    case "thread.settle":
    case "thread.mark-unread":
      return command;
    case "thread.archive":
    case "thread.unarchive":
      return Object.keys(input).length === 3 &&
        Object.keys(input).every((key) => key === "type" || key === "commandId" || key === "threadId")
        ? command
        : null;
    case "thread.unsettle": {
      if (input.reason !== "user") return null;
      if (input.restoreUnsettledAt === undefined) return { ...command, reason: "user" };
      if (input.restoreUnsettledAt === null) return { ...command, reason: "user", restoreUnsettledAt: null };
      const restoreUnsettledAt = safeIsoTimestamp(input.restoreUnsettledAt);
      return restoreUnsettledAt ? { ...command, reason: "user", restoreUnsettledAt } : null;
    }
    case "thread.snooze": {
      const snoozedUntil = safeIsoTimestamp(input.snoozedUntil);
      return snoozedUntil ? { ...command, snoozedUntil } : null;
    }
    case "thread.unsnooze":
      return input.reason === "user" ? { ...command, reason: "user" } : null;
    case "thread.auto-settle.set":
      return typeof input.enabled === "boolean" ? { ...command, enabled: input.enabled } : null;
    default:
      return null;
  }
}

export function stockCommandCanRun(command: Record<string, unknown>): boolean {
  return command.type === "message.dispatch" || command.type === "queue.resume" ||
    command.type === "queued-run.start" || command.type === "queued-message.promote-to-steer" ||
    (command.type === "thread.pull-request.watch" && command.watching === true) ||
    // A merge back starts a run on the bound thread.
    command.type === "thread.merge_back";
}

export function stockProviderOverride(
  raw: unknown, projectId: string, previous: Readonly<Record<string, { enabled: boolean }>>,
): { provider: string; enabled: boolean | null } | null {
  const input = record(raw);
  if (!input || Object.keys(input).some(key => !["patch", "sparseResult", "settingsDefaultsDigest"].includes(key))) return null;
  const patch = record(input.patch);
  const projects = record(patch?.projectSettingsOverrides);
  if (!patch || Object.keys(patch).length !== 1 || !projects || Object.keys(projects).length !== 1 ||
      !Object.hasOwn(projects, projectId)) return null;
  const project = record(projects[projectId]);
  if (projects[projectId] !== null && (!project || Object.keys(project).some(key => key !== "providerInstances"))) return null;
  const next = record(project?.providerInstances) ?? {};
  if (project?.providerInstances !== undefined && !record(project.providerInstances)) return null;
  for (const [provider, entry] of Object.entries(next)) {
    const value = record(entry);
    if (!id(provider) || provider in Object.prototype || !value ||
        Object.keys(value).length !== 1 || typeof value.enabled !== "boolean") return null;
  }
  const edits = [...new Set([...Object.keys(previous), ...Object.keys(next)])].flatMap(provider => {
    const before = previous[provider]?.enabled;
    const after = record(next[provider])?.enabled;
    return before === after ? [] : [{ provider, enabled: typeof after === "boolean" ? after : null }];
  });
  return edits.length === 1 ? edits[0]! : null;
}

export function stockProjectProviderOverrides(
  raw: unknown, projectId: string, allowed: readonly string[],
): Record<string, { enabled: boolean }> {
  const projects = record(raw);
  const project = projects && Object.hasOwn(projects, projectId) ? record(projects[projectId]) : undefined;
  const instances = record(project?.providerInstances) ?? {};
  return Object.fromEntries(Object.entries(instances).flatMap(([provider, entry]) => {
    const enabled = record(entry)?.enabled;
    return id(provider) && !(provider in Object.prototype) && allowed.includes(provider) && typeof enabled === "boolean"
      ? [[provider, { enabled }]] : [];
  }));
}

export function stockScheduleTarget(
  raw: unknown, projectId: string, threadId: string, allowed: readonly string[],
): Record<string, unknown> | null {
  const task = record(raw);
  const model = record(task?.modelSelection);
  const schedule = record(task?.schedule);
  const strategy = record(task?.workspaceStrategy);
  if (!task || task.projectId !== projectId || task.threadId !== threadId ||
      task.unbindThread === true ||
      (task.threadMode !== undefined && task.threadMode !== "continue" && task.threadMode !== "fresh_session") ||
      typeof model?.instanceId !== "string" || !allowed.includes(model.instanceId) ||
      !schedule || !["fixed_time", "interval", "once"].includes(String(schedule.type)) ||
      strategy?.type !== "root" || strategy.branch !== undefined ||
      strategy.worktreePath !== undefined || strategy.baseRef !== undefined ||
      strategy.repositories !== undefined) return null;
  return task;
}

export function stockScheduleWrite(
  method: string,
  raw: unknown,
  options?: { readonly localOwner?: boolean },
): Record<string, unknown> | null {
  const input = record(raw);
  if (!input) return null;
  const localOwner = options?.localOwner === true;
  if (method === "scheduledTasks.delete") {
    return Object.keys(input).length === 1 && id(input.id) ? { id: input.id } : null;
  }
  if (method === "scheduledTasks.runNow") {
    return localOwner && Object.keys(input).length === 1 && id(input.id) ? { id: input.id } : null;
  }
  if (method === "scheduledTasks.setEnabled") {
    if (Object.keys(input).length !== 2 || !id(input.id) || typeof input.enabled !== "boolean") return null;
    if (input.enabled === true && !localOwner) return null;
    return { id: input.id, enabled: input.enabled };
  }
  if (method !== "scheduledTasks.upsert" || !localOwner || typeof input.enabled !== "boolean" ||
      input.unbindThread === true ||
      (input.id !== undefined && !id(input.id)) || !id(input.projectId) || !id(input.threadId) ||
      (input.threadMode !== undefined && input.threadMode !== "continue" && input.threadMode !== "fresh_session") ||
      !isRuntimeMode(input.runtimeMode) || (input.interactionMode !== "default" && input.interactionMode !== "plan") ||
      typeof input.title !== "string" || !input.title.trim() || input.title.length > 200 || /[\x00-\x1f\x7f]/.test(input.title) ||
      typeof input.prompt !== "string" || !input.prompt.trim() || input.prompt.length > 64_000 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(input.prompt)) {
    return null;
  }
  const modelSelection = sanitizeStockModelSelection(input.modelSelection);
  const schedule = record(input.schedule);
  const strategy = record(input.workspaceStrategy);
  if (!modelSelection || !schedule || !["fixed_time", "interval", "once"].includes(String(schedule.type)) ||
      strategy?.type !== "root" || strategy.branch !== undefined ||
      strategy.worktreePath !== undefined || strategy.baseRef !== undefined ||
      strategy.repositories !== undefined) {
    return null;
  }
  return {
    ...(typeof input.id === "string" ? { id: input.id } : {}),
    ...(input.requireExisting === true ? { requireExisting: true } : {}),
    ...(typeof input.commandId === "string" && id(input.commandId) ? { commandId: input.commandId } : {}),
    title: input.title.trim(),
    prompt: input.prompt.trim(),
    enabled: input.enabled,
    schedule,
    projectId: input.projectId,
    threadId: input.threadId,
    threadMode: input.threadMode === "fresh_session" ? "fresh_session" : "continue",
    workspaceStrategy: { type: "root" },
    modelSelection,
    runtimeMode: input.runtimeMode,
    interactionMode: input.interactionMode,
  };
}
