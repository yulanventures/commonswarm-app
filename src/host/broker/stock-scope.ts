import inventory from "./stock-protocol-inventory.js";

export interface StockBinding {
  readonly ownerId: string;
  readonly workspaceId: string;
  readonly seatId: string;
  readonly projectId: string;
  readonly threadId: string;
  readonly engineId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly bindingId: string;
  readonly epoch: number;
  readonly runtimeCeiling?: "approval-required" | "auto-accept-edits" | "auto";
  readonly provider?: string;
  readonly canWrite?: boolean;
  readonly keyId?: string;
  readonly role: "owner" | "admin" | "member" | "viewer";
}

export const STOCK_UPLOAD_PREFIX = "/api/attachments/upload/";
export const STOCK_RESOURCE_PREFIX = "/api/assets/scoped/";
export const STOCK_HTTP_ORIGIN = "https://stock.invalid";
export const STOCK_WS_ORIGIN = "wss://stock.invalid";
export const STOCK_MAX_FRAME = 1024 * 1024;
export const STOCK_RESOURCE_CHUNK_BYTES = 192 * 1024;
export const STOCK_RESOURCE_MAX_BYTES = 16 * 1024 * 1024;
export const STOCK_ID = /^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$/;
export const STOCK_THREAD_ID = /^(?!.*\.\.)(?=[A-Za-z0-9_.:-]{1,128}$)[A-Za-z0-9_-][A-Za-z0-9_.-]*(?::[A-Za-z0-9_-][A-Za-z0-9_.-]*)*$/;
export const STOCK_TUNNEL_METHODS = [
  "register", "http", "open", "send", "closeFromRenderer", "cancel", "readResource", "uploadResource",
] as const;
export type StockTunnelMethod = (typeof STOCK_TUNNEL_METHODS)[number];

export function remoteStockEnvironmentId(bindingId: string, epoch: number, generation: number): string {
  return `stock-${bindingId}-${epoch}-${generation}`;
}

export type StockRecord = Record<string, unknown>;
export function stockRecord(value: unknown): StockRecord | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as StockRecord : null;
}

export function stockDisposition(kind: keyof typeof inventory.classifications, name: string): string {
  const entries: Readonly<Record<string, string>> = inventory.classifications[kind];
  return Object.hasOwn(entries, name) ? entries[name]! : "denied";
}

export function sameStockBinding(a: StockBinding, b: StockBinding): boolean {
  return a.ownerId === b.ownerId && a.workspaceId === b.workspaceId &&
    a.seatId === b.seatId && a.projectId === b.projectId && a.threadId === b.threadId &&
    a.engineId === b.engineId && a.deviceId === b.deviceId && a.deviceGeneration === b.deviceGeneration &&
    a.bindingId === b.bindingId && a.epoch === b.epoch && a.role === b.role &&
    a.runtimeCeiling === b.runtimeCeiling && a.provider === b.provider && a.canWrite === b.canWrite &&
    a.keyId === b.keyId;
}

const allowedHttpQueries = new Set([
  "omitIdleSubagents", "omitOlderSettled", "resumeFrom", "compactShell", "compactIds",
  "deferWork", "deferTurns", "compactTurnItems", "dedupeBodies", "compactItemBodies",
  "pruneOffWindowMessages", "cursor", "throughEntryId", "view", "detach",
]);
const deniedProxyHeader = /^(?:proxy-|sec-websocket-|forwarded$|x-forwarded-|connection$|upgrade$|host$|transfer-encoding$|te$|trailer$|origin$|referer$)/i;

export function stockThreadPath(threadId: string): string {
  return "/api/orchestration/threads/" + encodeURIComponent(threadId);
}

export function stockHttpRequest(raw: unknown, scope: StockBinding): {
  route: string; path: string; query: URLSearchParams;
} | null {
  const input = stockRecord(raw);
  if (!input || input.method !== "GET" || input.body !== undefined ||
      !Array.isArray(input.segments) || input.segments.length < 2 || input.segments.length > 5) return null;
  if (!validRendererHeaders(input.headers)) return null;

  const isThread = input.segments[0] === "api" && input.segments[1] === "orchestration" &&
    input.segments[2] === "threads";
  const validSegments = input.segments.every((part, index) => {
    if (typeof part !== "string") return false;
    if (!isThread || index !== 3) return STOCK_ID.test(part) || part === ".well-known";
    // URL.pathname may carry either literal or percent-encoded colons. Never decode other bytes.
    return part.length <= 384 && part.replace(/%3a/gi, ":") === scope.threadId && STOCK_THREAD_ID.test(scope.threadId);
  });
  if (!validSegments || (isThread && input.segments.length < 4)) return null;
  const suffix = input.segments.length === 5 ? "/" + input.segments[4] : "";
  const path = isThread ? stockThreadPath(scope.threadId) + suffix : "/" + input.segments.join("/");
  const route = "GET " + (isThread ?
    "/api/orchestration/threads/:threadId" + suffix : path);
  if (stockDisposition("http", route) !== "scoped_read") return null;

  const query = new URLSearchParams();
  if (input.query !== undefined) {
    if (!Array.isArray(input.query) || input.query.length > 15) return null;
    for (const pair of input.query) {
      if (!Array.isArray(pair) || pair.length !== 2) return null;
      const [key, value] = pair;
      if (typeof key !== "string" || !allowedHttpQueries.has(key) || query.has(key) ||
          typeof value !== "string" || value.length > 1024 || /[\u0000-\u001f\u007f]/.test(value)) return null;
      query.set(key, value);
    }
  }
  return { route, path, query };
}

export function validRendererHeaders(raw: unknown): boolean {
  if (raw === undefined) return true;
  if (!Array.isArray(raw) || raw.length > 24) return false;
  return raw.every((pair) => Array.isArray(pair) && pair.length === 2 &&
    typeof pair[0] === "string" && /^[\w-]{1,64}$/.test(pair[0]) && !deniedProxyHeader.test(pair[0]) &&
    typeof pair[1] === "string" && pair[1].length <= 4096 && !/[\r\n\0]/.test(pair[1]));
}

export function scopedRpcInput(
  method: string, raw: unknown, scope: StockBinding, hasAttachment: (id: string) => boolean,
): StockRecord | null {
  const disposition = stockDisposition("rpc", method);
  const input = stockRecord(raw);
  if (!input || (disposition !== "scoped_read" && disposition !== "scoped_stream")) return null;
  switch (method) {
    case "orchestration.subscribeShell":
    case "subscribeServerConfig":
    case "scheduledTasks.subscribe":
      return {};
    case "orchestration.subscribeThread":
    case "orchestration.getThreadProjection":
      return input.threadId === scope.threadId ? { threadId: scope.threadId } : null;
    case "orchestration.searchThread":
      return input.threadId === scope.threadId && typeof input.query === "string" && input.query.length > 0 &&
        input.query.length <= 200 ? { threadId: scope.threadId, query: input.query,
          index: typeof input.index === "number" && Number.isSafeInteger(input.index) && input.index >= 0 ? input.index : 0 }
        : null;
    case "assets.createUrl": {
      const asset = stockRecord(input.resource);
      return asset?._tag === "attachment" && typeof asset.attachmentId === "string" && hasAttachment(asset.attachmentId)
        ? { resource: { _tag: "attachment", attachmentId: asset.attachmentId } } : null;
    }
    default:
      return null;
  }
}

const sensitive = /^(?:authorization|cookie|set-cookie|password|secret|token|access[_-]?token|refresh[_-]?token|session[_-]?(?:token|secret)|api[_-]?key|credential|clientSecret|signedUrl|bootstrapToken)$/i;
const threadRef = /^(?:(?:parent|root|source|target|child|forkedFrom|owner|linked|sender|spawned|origin|destination|app|engine|anchor|home|remote)?ThreadId|thread_id)$/i;
const projectRef = /^(?:(?:source|target|engine|app|destination)?ProjectId|project_id)$/i;
const unsupportedMetadata = new Set([
  "guestShare", "handoff", "linkOrigin", "historyOrigin", "delegatedFrom", "workflowRun",
  "pullRequests", "linkedPullRequest", "branchPullRequest", "issues", "toolOverrides",
  "repositoryIdentity", "trackedFolders", "pendingBackgroundTasks", "runningSubagentCount", "lastError",
  "worktreePath", "workspaceRoot", "cwd", "filePath", "rawEventId", "idTable", "compactShell",
]);

// Scoping is independent of protocol shape decoding. Explicit object ownership is required at
// each envelope, and cross-thread records inside an owned object are discarded as whole records.
export function cleanStockValue(
  value: unknown, scope: StockBinding, hasSecret: (text: string) => boolean, depth = 0,
): unknown {
  if (depth > 32) return undefined;
  if (typeof value === "string") {
    return hasSecret(value) || /(?:https?|wss?):\/\/(?:localhost|127\.|\[::1\])|[?&](?:wsTicket|access_token|token)=/i.test(value)
      ? undefined : value;
  }
  if (Array.isArray(value)) return value.flatMap((entry) => {
    const result = cleanStockValue(entry, scope, hasSecret, depth + 1);
    return result === undefined ? [] : [result];
  });
  const object = stockRecord(value);
  if (!object) return value;
  for (const [key, field] of Object.entries(object)) {
    if (field === null || field === undefined) continue;
    if ((threadRef.test(key) && field !== scope.threadId) || (projectRef.test(key) && field !== scope.projectId)) return undefined;
    if (/^(?:threadIds|projectIds|workspaceIds|seatIds)$/i.test(key)) return undefined;
    if (/^(?:workspaceId|workspace_id)$/i.test(key) && field !== scope.workspaceId) return undefined;
    if (/^(?:principalId|seatId|principal_id)$/i.test(key) && field !== scope.seatId) return undefined;
  }
  return Object.fromEntries(Object.entries(object).flatMap(([key, field]) => {
    if (sensitive.test(key) || unsupportedMetadata.has(key) || hasSecret(key) ||
        key === "__proto__" || key === "constructor" || key === "prototype") return [];
    const result = cleanStockValue(field, scope, hasSecret, depth + 1);
    return result === undefined ? [] : [[key, result]];
  }));
}

export type StockClean = (value: unknown) => unknown;

function selectFields(row: StockRecord, keys: string): StockRecord {
  return Object.fromEntries(keys.split(" ").filter((key) => Object.hasOwn(row, key)).map((key) => [key, row[key]]));
}

function scopedThread(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || row.id !== scope.threadId || row.projectId !== scope.projectId) return null;
  const fields = selectFields(row, "id projectId title providerInstanceId modelSelection runtimeMode interactionMode branch " +
    "activeProviderThreadId latestRunId activeRunId status latestUserMessageAt hasActionableProposedPlan itemCount " +
    "visibleItemCount createdAt updatedAt archivedAt settledOverride settledAt lastVisitedAt createdBy creationSource deletedAt");
  const result = stockRecord(clean(fields));
  return result ? {
    ...result, worktreePath: null, deletedAt: result.deletedAt ?? null,
    lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: scope.threadId },
    forkedFrom: null, pendingRuntimeRequest: null, latestVisibleMessage: null,
  } : null;
}

function scopedProject(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const project = stockRecord(raw);
  if (!project || project.id !== scope.projectId) return null;
  const sanitized = stockRecord(clean({
    id: project.id, title: project.title, defaultModelSelection: project.defaultModelSelection,
    createdAt: project.createdAt, updatedAt: project.updatedAt, scripts: [],
  }));
  return sanitized ? { ...sanitized, workspaceRoot: "/" } : null;
}

export function scopedShell(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const snapshot = stockRecord(raw);
  if (!snapshot || !Array.isArray(snapshot.projects) || !Array.isArray(snapshot.threads) ||
      !Array.isArray(snapshot.archivedThreads)) return null;
  const threads = snapshot.threads.map((row) => scopedThread(row, scope, clean)).filter(Boolean);
  const archivedThreads = snapshot.archivedThreads.map((row) => scopedThread(row, scope, clean)).filter(Boolean);
  return {
    schemaVersion: 2, snapshotSequence: 0,
    projects: threads.length || archivedThreads.length
      ? snapshot.projects.map((row) => scopedProject(row, scope, clean)).filter(Boolean) : [],
    threads, archivedThreads,
  };
}

const messageFields = "id threadId runId nodeId role text streaming createdAt updatedAt createdBy creationSource";
const itemFields = "id threadId runId nodeId type messageId text streaming updatedAt inputIntent ordinal " +
  "createdBy creationSource status title startedAt completedAt";
const runFields = "id threadId ordinal providerInstanceId modelSelection providerThreadId userMessageId rootNodeId " +
  "activeAttemptId status queuePosition queueHeld explicitQueue requestedAt startedAt completedAt checkpointId contextHandoffId";

function ownedContent(row: StockRecord, scope: StockBinding, clean: StockClean, kind: "message" | "item" | "run"): unknown {
  if (row.threadId !== scope.threadId || (row.senderThreadId != null && row.senderThreadId !== scope.threadId)) return undefined;
  if (kind === "item" && row.type === "system_notice") {
    const signIn = stockRecord(row.mcpSignIn);
    if (stockDisposition("event", "orchestrationV2.ts:system_notice") !== "scoped_stream" ||
        typeof signIn?.server !== "string" || !STOCK_ID.test(signIn.server)) return undefined;
    const item = stockRecord(clean({
      ...selectFields(row, itemFields), message: "Connector needs sign-in.",
      mcpSignIn: { server: signIn.server, requested: true },
    }));
    if (!stockRecord(item?.mcpSignIn)?.server) return undefined;
    return { ...item, providerThreadId: scope.threadId, providerTurnId: null, nativeItemRef: null, parentItemId: null };
  }
  if (kind === "item" && row.type !== "user_message" && row.type !== "assistant_message") return undefined;
  const fields = selectFields(row, kind === "item" ? itemFields : kind === "message" ? messageFields : runFields);
  if (kind !== "run") fields.attachments = Array.isArray(row.attachments) ? row.attachments.flatMap((entry) => {
    const attachment = stockRecord(entry);
    return attachment?.type === "file" || attachment?.type === "image"
      ? [selectFields(attachment, "id type name mimeType sizeBytes")] : [];
  }) : [];
  const sanitized = stockRecord(clean(fields));
  if (!sanitized) return undefined;
  if (kind === "item") Object.assign(sanitized, {
    providerThreadId: null, providerTurnId: null, nativeItemRef: null, parentItemId: null,
  });
  if (kind !== "run" && typeof sanitized.text !== "string") sanitized.text = "";
  return sanitized;
}

export function scopedHistoryItems(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord[] {
  if (!Array.isArray(raw)) return [];
  return raw.flatMap((value) => {
    const row = stockRecord(value);
    const item = stockRecord(row?.item);
    if (!row || !item || row.sourceThreadId !== scope.threadId || row.visibility !== "local") return [];
    const content = ownedContent(item, scope, clean, "item");
    const safe = content ? stockRecord(clean({ ...selectFields(row, "position visibility sourceThreadId sourceItemId"), item: content })) : null;
    return safe ? [safe] : [];
  });
}

export function scopedProjection(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const projection = stockRecord(raw);
  const thread = scopedThread(projection?.thread, scope, clean);
  if (!projection || !thread) return null;
  const result: StockRecord = { thread, updatedAt: clean(projection.updatedAt) };
  for (const key of ["runs", "attempts", "nodes", "subagents", "providerSessions", "providerThreads", "providerTurns",
    "runtimeRequests", "messages", "plans", "turnItems", "checkpointScopes", "checkpoints",
    "contextHandoffs", "contextTransfers", "visibleTurnItems"]) {
    const rows = projection[key];
    if (key === "visibleTurnItems") {
      result[key] = scopedHistoryItems(rows, scope, clean);
      continue;
    }
    const kind = key === "messages" ? "message" : key === "turnItems" ? "item" : key === "runs" ? "run" : null;
    result[key] = kind && Array.isArray(rows) ? rows.flatMap((value) => {
      const row = stockRecord(value);
      const sanitized = row && ownedContent(row, scope, clean, kind);
      return sanitized ? [sanitized] : [];
    }) : [];
  }
  return result;
}

export function scopedStreamItem(
  method: string, raw: unknown, scope: StockBinding, clean: StockClean, sequence: number,
): StockRecord | null {
  const item = stockRecord(raw);
  if (typeof item?.kind !== "string" || stockDisposition("event", `orchestrationV2.ts:${item.kind}`) !== "scoped_stream") return null;
  if (item.kind === "synchronized") return { kind: "synchronized" };
  if (method === "orchestration.subscribeShell") {
    if (item.kind === "snapshot") {
      const snapshot = scopedShell(item.snapshot, scope, clean);
      return snapshot ? { kind: "snapshot", snapshot: { ...snapshot, snapshotSequence: sequence } } : null;
    }
    if (item.kind === "thread.updated") {
      const thread = scopedThread(item.thread, scope, clean);
      return thread ? { kind: item.kind, sequence, location: item.location === "archive" ? "archive" : "active", thread } : null;
    }
    if (item.kind === "thread.patched" && item.threadId === scope.threadId) {
      const patch = stockRecord(item.patch);
      const safe = patch && stockRecord(clean(selectFields(patch,
        "title status activeRunId latestRunId updatedAt archivedAt settledAt settledOverride")));
      return safe ? { kind: item.kind, sequence, threadId: scope.threadId,
        location: item.location === "archive" ? "archive" : "active", patch: safe } : null;
    }
    if (item.kind === "project.updated") {
      const project = scopedProject(item.project, scope, clean);
      return project ? { kind: item.kind, sequence, project } : null;
    }
    if (item.kind === "thread.removed" && item.threadId === scope.threadId) {
      return { kind: item.kind, sequence, threadId: scope.threadId, location: item.location === "archive" ? "archive" : "active" };
    }
    if (item.kind === "project.removed" && item.projectId === scope.projectId) {
      return { kind: item.kind, sequence, projectId: scope.projectId };
    }
    return null;
  }
  if (item.kind === "snapshot") {
    const projection = scopedProjection(item.projection, scope, clean);
    return projection ? { kind: "snapshot", snapshotSequence: sequence, projection, hasMoreHistory: false } : null;
  }
  const event = stockRecord(item.event);
  if (item.kind !== "event" || event?.threadId !== scope.threadId || typeof event.type !== "string" ||
      stockDisposition("event", `orchestrationV2.ts:${event.type}`) !== "scoped_stream") return null;
  const row = stockRecord(event.payload);
  if (!row) return null;
  const kind = event.type === "message.updated" ? "message" : event.type === "turn-item.updated" ? "item" :
    event.type === "run.created" || event.type === "run.updated" ? "run" : null;
  const payload = kind && ownedContent(row, scope, clean, kind);
  if (!payload) return null;
  const sanitized = stockRecord(clean({
    id: event.id, threadId: scope.threadId, runId: event.runId, nodeId: event.nodeId,
    occurredAt: event.occurredAt, type: event.type, payload,
  }));
  return sanitized?.payload ? { kind: "event", sequence, event: sanitized } : null;
}
