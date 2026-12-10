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
  readonly runtimeCeiling?: "approval-required" | "auto-accept-edits" | "auto" | "full-access";
  readonly provider?: string;
  readonly allowedProviders?: readonly string[];
  readonly workspaceRoot?: string;
  readonly allowTerminal?: boolean;
  readonly allowAcceptAlways?: boolean;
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

function sameStringList(a: readonly string[] | undefined, b: readonly string[] | undefined): boolean {
  if (a === b) return true;
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function sameStockBinding(a: StockBinding, b: StockBinding): boolean {
  return a.ownerId === b.ownerId && a.workspaceId === b.workspaceId &&
    a.seatId === b.seatId && a.projectId === b.projectId && a.threadId === b.threadId &&
    a.engineId === b.engineId && a.deviceId === b.deviceId && a.deviceGeneration === b.deviceGeneration &&
    a.bindingId === b.bindingId && a.epoch === b.epoch && a.role === b.role &&
    a.runtimeCeiling === b.runtimeCeiling && a.provider === b.provider && a.canWrite === b.canWrite &&
    a.workspaceRoot === b.workspaceRoot && a.allowTerminal === b.allowTerminal &&
    a.allowAcceptAlways === b.allowAcceptAlways && sameStringList(a.allowedProviders, b.allowedProviders) &&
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

function normalizeRoot(value: string): string {
  const trimmed = value.trim();
  return trimmed.length > 1 ? trimmed.replace(/\/+$/, "") : trimmed;
}

export function scopedWorkspaceCwd(
  raw: unknown, scope: StockBinding, canonicalizePath?: (path: string) => string | null,
): string | null {
  if (typeof raw !== "string" || !scope.workspaceRoot) return null;
  const root = normalizeRoot(scope.workspaceRoot);
  const candidate = normalizeRoot(raw);
  if (!candidate || /[\x00-\x1f\x7f]/.test(candidate)) return null;
  if (candidate === root) return scope.workspaceRoot;
  if (canonicalizePath) {
    try {
      const realRoot = canonicalizePath(root);
      const realCandidate = canonicalizePath(candidate);
      if (realRoot && realCandidate && realCandidate === realRoot) {
        return scope.workspaceRoot;
      }
    } catch {
      return null;
    }
  }
  return null;
}

function safeRelPath(raw: unknown, allowEmpty = false): string | null {
  if (typeof raw !== "string") return null;
  if (raw.length === 0) return allowEmpty ? "" : null;
  if (raw.length > 4096 || /[\x00-\x1f\x7f\\]/.test(raw) || raw.startsWith("/") || /^[A-Za-z]:/.test(raw)) return null;
  if (raw.split("/").some((segment) => segment === "..")) return null;
  return raw;
}

function safeGitRef(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 256 || trimmed.startsWith("-") ||
      /[\x00-\x1f\x7f\s~^:?*[\]\\]/.test(trimmed) || trimmed.includes("..")) return null;
  return trimmed;
}

function safeItemId(raw: unknown): string | null {
  return typeof raw === "string" && /^[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$/.test(raw) ? raw : null;
}

function safeTerminalId(raw: unknown): string | null {
  return typeof raw === "string" && /^[A-Za-z0-9_-][A-Za-z0-9_.:-]{0,127}$/.test(raw) ? raw : null;
}

function safeBoundInt(raw: unknown, min: number, max: number): number | null {
  return typeof raw === "number" && Number.isSafeInteger(raw) && raw >= min && raw <= max ? raw : null;
}

function allowedProvider(raw: unknown, scope: StockBinding): string | null {
  if (typeof raw !== "string" || !safeItemId(raw)) return null;
  if (scope.allowedProviders && scope.allowedProviders.length > 0) {
    return scope.allowedProviders.includes(raw) ? raw : null;
  }
  return scope.provider && raw === scope.provider ? raw : null;
}

function isWritable(scope: StockBinding): boolean {
  return scope.canWrite === true && scope.role !== "viewer";
}

function pinnedTerminalEnv(scope: StockBinding, worktreePath: string | null): Record<string, string> {
  const root = scope.workspaceRoot ?? "/";
  return worktreePath ? { COMMONSWARM_PROJECT_ROOT: root, COMMONSWARM_WORKTREE_PATH: root } : { COMMONSWARM_PROJECT_ROOT: root };
}

const REVIEW_CHANGE_TYPES = new Set(["change", "rename-pure", "rename-changed", "new", "deleted"]);
const REVIEW_SOURCE_KINDS = new Set(["working-tree", "branch-range", "commit"]);
const GIT_STACKED_ACTIONS = new Set(["commit", "push", "create_pr", "commit_push", "commit_push_pr"]);

export function scopedRpcInput(
  method: string,
  raw: unknown,
  scope: StockBinding,
  hasAttachment: (id: string) => boolean,
  canonicalizePath?: (path: string) => string | null,
): StockRecord | null {
  const disposition = stockDisposition("rpc", method);
  const input = stockRecord(raw);
  if (!input || (disposition !== "scoped_read" && disposition !== "scoped_stream" && disposition !== "scoped_write")) {
    return null;
  }
  if (disposition === "scoped_write" && !isWritable(scope)) return null;
  const cwdFor = (rawCwd: unknown) => scopedWorkspaceCwd(rawCwd, scope, canonicalizePath);
  switch (method) {
    case "orchestration.subscribeShell":
      return input.requestCompletionMarker === true ? { requestCompletionMarker: true } : {};
    case "subscribeServerConfig":
    case "scheduledTasks.subscribe":
    case "server.probe":
    case "server.getConfig":
    case "server.getSettings":
      return {};
    case "server.refreshProviders": {
      const out: StockRecord = {};
      if (input.instanceId !== undefined) {
        const provider = allowedProvider(input.instanceId, scope);
        if (!provider) return null;
        out.instanceId = provider;
      }
      if (input.cwd !== undefined) {
        const cwd = cwdFor(input.cwd);
        if (!cwd) return null;
        out.cwd = cwd;
      }
      for (const flag of [
        "fresh", "refreshModels", "modelCatalogOnly", "limitsOnly",
        "workspaceSnapshotsOnDemand", "providerCatalogsOnDemand", "omitProviders", "machineCatalog",
      ]) {
        if (typeof input[flag] === "boolean") out[flag] = input[flag];
      }
      return out;
    }
    case "server.getProviderRuntimeModeLimits": {
      const instanceId = allowedProvider(input.instanceId, scope);
      const cwd = cwdFor(input.cwd);
      return instanceId && cwd ? { instanceId, cwd } : null;
    }
    case "orchestration.subscribeThread":
      return input.threadId === scope.threadId
        ? {
            threadId: scope.threadId,
            ...(input.requestCompletionMarker === true ? { requestCompletionMarker: true } : {}),
            ...(input.acceptTextDeltas === true ? { acceptTextDeltas: true } : {}),
          }
        : null;
    case "orchestration.getThreadProjection":
    case "orchestration.getThreadFamily":
    case "orchestration.subscribePromptSuggestion":
    case "subscribeWorktreeSetup":
      return input.threadId === scope.threadId ? { threadId: scope.threadId } : null;
    case "orchestration.forceStopThread": {
      if (input.threadId !== scope.threadId) return null;
      if (input.runId !== undefined && !safeItemId(input.runId)) return null;
      return { threadId: scope.threadId, ...(typeof input.runId === "string" ? { runId: input.runId } : {}) };
    }
    case "orchestration.getFullThreadDiff": {
      const toTurnCount = safeBoundInt(input.toTurnCount, 0, 100_000);
      if (input.threadId !== scope.threadId || toTurnCount === null) return null;
      return {
        threadId: scope.threadId,
        toTurnCount,
        ...(typeof input.ignoreWhitespace === "boolean" ? { ignoreWhitespace: input.ignoreWhitespace } : {}),
      };
    }
    case "orchestration.getTurnDiff": {
      const fromTurnCount = safeBoundInt(input.fromTurnCount, 0, 100_000);
      const toTurnCount = safeBoundInt(input.toTurnCount, 0, 100_000);
      if (input.threadId !== scope.threadId || fromTurnCount === null || toTurnCount === null || fromTurnCount > toTurnCount) {
        return null;
      }
      return {
        threadId: scope.threadId,
        fromTurnCount,
        toTurnCount,
        ...(typeof input.ignoreWhitespace === "boolean" ? { ignoreWhitespace: input.ignoreWhitespace } : {}),
      };
    }
    case "orchestration.getTurnItem": {
      const itemId = safeItemId(input.itemId);
      if (input.threadId !== scope.threadId || !itemId) return null;
      const revision = typeof input.revision === "string" && input.revision.length <= 128 && !/[\x00-\x1f\x7f]/.test(input.revision)
        ? input.revision : undefined;
      return { threadId: scope.threadId, itemId, ...(revision !== undefined ? { revision } : {}) };
    }
    case "orchestration.subscribeCommandOutput": {
      const itemId = safeItemId(input.itemId);
      return input.threadId === scope.threadId && itemId ? { threadId: scope.threadId, itemId } : null;
    }
    case "orchestration.searchThread":
      return input.threadId === scope.threadId && typeof input.query === "string" && input.query.length > 0 &&
        input.query.length <= 200 ? { threadId: scope.threadId, query: input.query,
          index: typeof input.index === "number" && Number.isSafeInteger(input.index) && input.index >= 0 ? input.index : 0 }
        : null;
    case "agentFeedback.answerRequest": {
      const turnItemId = safeItemId(input.turnItemId);
      if (input.threadId !== scope.threadId || !turnItemId ||
          (input.answer !== "send" && input.answer !== "decline")) return null;
      return {
        threadId: scope.threadId, turnItemId, answer: input.answer,
        ...(typeof input.includeConversation === "boolean" ? { includeConversation: input.includeConversation } : {}),
      };
    }
    case "secrets.answerRequest": {
      const turnItemId = safeItemId(input.turnItemId);
      const answer = stockRecord(input.answer);
      if (input.threadId !== scope.threadId || !turnItemId || !answer) return null;
      if (answer.type === "decline") {
        return { threadId: scope.threadId, turnItemId, answer: { type: "decline" } };
      }
      if (answer.type === "save") {
        if (typeof answer.secret === "string" && answer.secret.trim().length > 0 && answer.secret.length <= 16_384) {
          return { threadId: scope.threadId, turnItemId, answer: { type: "save", secret: answer.secret.trim() } };
        }
        const values = stockRecord(answer.values);
        if (values) {
          const entries = Object.entries(values);
          if (entries.length === 0 || entries.length > 32) return null;
          const safeValues: Record<string, string> = {};
          for (const [k, v] of entries) {
            if (!k || k.length > 128 || k in Object.prototype || typeof v !== "string" ||
                !v.trim() || v.length > 16_384) return null;
            safeValues[k] = v.trim();
          }
          return { threadId: scope.threadId, turnItemId, answer: { type: "save", values: safeValues } };
        }
      }
      return null;
    }
    case "assets.createUrl": {
      const asset = stockRecord(input.resource);
      return asset?._tag === "attachment" && typeof asset.attachmentId === "string" && hasAttachment(asset.attachmentId)
        ? { resource: { _tag: "attachment", attachmentId: asset.attachmentId } } : null;
    }
    case "projects.listEntries": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      if (input.directoryPath === undefined) return { cwd };
      const directoryPath = safeRelPath(input.directoryPath, true);
      return directoryPath !== null ? { cwd, directoryPath } : null;
    }
    case "projects.searchEntries": {
      const cwd = cwdFor(input.cwd);
      const limit = safeBoundInt(input.limit, 1, 200);
      if (!cwd || limit === null || typeof input.query !== "string" || input.query.length > 256 ||
          /[\x00-\x1f\x7f]/.test(input.query)) return null;
      const kind = input.kind === "file" || input.kind === "directory" ? input.kind : undefined;
      if (input.kind !== undefined && !kind) return null;
      return {
        cwd, query: input.query.trim(), limit,
        ...(kind ? { kind } : {}),
        ...(typeof input.imageOnly === "boolean" ? { imageOnly: input.imageOnly } : {}),
      };
    }
    case "projects.readFile": {
      const cwd = cwdFor(input.cwd);
      const relativePath = safeRelPath(input.relativePath, false);
      if (!cwd || !relativePath) return null;
      return {
        cwd, relativePath,
        ...(typeof input.allowMissing === "boolean" ? { allowMissing: input.allowMissing } : {}),
      };
    }
    case "projects.searchContents": {
      const cwd = cwdFor(input.cwd);
      const limit = safeBoundInt(input.limit, 1, 500);
      if (!cwd || limit === null || typeof input.query !== "string" || input.query.length === 0 ||
          input.query.length > 256 || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(input.query) ||
          typeof input.caseSensitive !== "boolean" || typeof input.wholeWord !== "boolean" ||
          typeof input.useRegex !== "boolean") return null;
      return {
        cwd, query: input.query, limit,
        caseSensitive: input.caseSensitive, wholeWord: input.wholeWord, useRegex: input.useRegex,
      };
    }
    case "projects.listIgnoredFiles": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      if (input.query === undefined) return { cwd };
      if (typeof input.query !== "string" || input.query.length > 256 || /[\x00-\x1f\x7f]/.test(input.query)) return null;
      return { cwd, query: input.query.trim() };
    }
    case "review.getBranchCommits": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      if (input.baseRef === undefined) return { cwd };
      const baseRef = safeGitRef(input.baseRef);
      return baseRef ? { cwd, baseRef } : null;
    }
    case "review.getDiffPreview": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      const out: StockRecord = { cwd };
      if (input.baseRef !== undefined) {
        const baseRef = safeGitRef(input.baseRef);
        if (!baseRef) return null;
        out.baseRef = baseRef;
      }
      if (input.mergeBase !== undefined) {
        if (typeof input.mergeBase !== "string" || !/^(?:[0-9a-f]{40}|[0-9a-f]{64}|HEAD)$/.test(input.mergeBase)) return null;
        out.mergeBase = input.mergeBase;
      }
      if (input.commitSha !== undefined) {
        if (typeof input.commitSha !== "string" || !/^[0-9a-f]{7,64}$/.test(input.commitSha)) return null;
        out.commitSha = input.commitSha;
      }
      if (input.sourceKind !== undefined) {
        if (input.sourceKind !== "working-tree" && input.sourceKind !== "branch-range") return null;
        out.sourceKind = input.sourceKind;
      }
      if (input.completionToken !== undefined) {
        if (typeof input.completionToken !== "string" || input.completionToken.length > 1024 ||
            /[\x00-\x1f\x7f]/.test(input.completionToken)) return null;
        out.completionToken = input.completionToken;
      }
      for (const flag of ["ignoreWhitespace", "trackedOnly", "completionDelta", "includeFileFingerprints", "metadataOnly"]) {
        if (typeof input[flag] === "boolean") out[flag] = input[flag];
      }
      if (input.file !== undefined) {
        const file = stockRecord(input.file);
        const path = safeRelPath(file?.path, false);
        const previousPath = file?.previousPath === null ? null : safeRelPath(file?.previousPath, false);
        if (!file || !path || (file.previousPath !== null && !previousPath) ||
            typeof file.sourceKind !== "string" || !REVIEW_SOURCE_KINDS.has(file.sourceKind)) return null;
        if (file.changeType !== undefined && (typeof file.changeType !== "string" || !REVIEW_CHANGE_TYPES.has(file.changeType))) {
          return null;
        }
        out.file = {
          path, previousPath, sourceKind: file.sourceKind,
          ...(typeof file.changeType === "string" ? { changeType: file.changeType } : {}),
        };
      }
      return out;
    }
    case "review.getDiffFileContents": {
      const cwd = cwdFor(input.cwd);
      const oldPath = safeRelPath(input.oldPath, false);
      const newPath = safeRelPath(input.newPath, false);
      const baseRef = input.baseRef === null ? null : safeGitRef(input.baseRef);
      const headRef = input.headRef === null ? null : safeGitRef(input.headRef);
      if (!cwd || !oldPath || !newPath ||
          (input.baseRef !== null && !baseRef) || (input.headRef !== null && !headRef) ||
          typeof input.sourceKind !== "string" || !REVIEW_SOURCE_KINDS.has(input.sourceKind) ||
          typeof input.changeType !== "string" || !REVIEW_CHANGE_TYPES.has(input.changeType)) return null;
      return { cwd, sourceKind: input.sourceKind, changeType: input.changeType, baseRef, headRef, oldPath, newPath };
    }
    case "vcs.listRefs": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      const out: StockRecord = { cwd };
      if (input.query !== undefined) {
        if (typeof input.query !== "string" || input.query.length > 256 || /[\x00-\x1f\x7f]/.test(input.query)) return null;
        out.query = input.query;
      }
      if (input.cursor !== undefined) {
        const cursor = safeBoundInt(input.cursor, 0, 100_000);
        if (cursor === null) return null;
        out.cursor = cursor;
      }
      if (input.limit !== undefined) {
        const limit = safeBoundInt(input.limit, 1, 200);
        if (limit === null) return null;
        out.limit = limit;
      }
      if (input.refKind !== undefined) {
        if (input.refKind !== "all" && input.refKind !== "local" && input.refKind !== "remote") return null;
        out.refKind = input.refKind;
      }
      if (typeof input.includeMatchingRemoteRefs === "boolean") out.includeMatchingRemoteRefs = input.includeMatchingRemoteRefs;
      if (typeof input.refresh === "boolean") out.refresh = input.refresh;
      return out;
    }
    case "vcs.refreshBranch":
    case "vcs.pull":
    case "subscribeVcsBranch": {
      const cwd = cwdFor(input.cwd);
      return cwd ? { cwd } : null;
    }
    case "vcs.refreshStatus": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      return {
        cwd,
        ...(typeof input.localOnly === "boolean" ? { localOnly: input.localOnly } : {}),
        ...(typeof input.omitResult === "boolean" ? { omitResult: input.omitResult } : {}),
      };
    }
    case "subscribeVcsStatus": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      return {
        cwd,
        ...(typeof input.includeRemote === "boolean" ? { includeRemote: input.includeRemote } : {}),
        ...(typeof input.omitWorkingTreeFiles === "boolean" ? { omitWorkingTreeFiles: input.omitWorkingTreeFiles } : {}),
      };
    }
    case "vcs.createRef": {
      const cwd = cwdFor(input.cwd);
      const refName = safeGitRef(input.refName);
      if (!cwd || !refName) return null;
      return { cwd, refName, ...(typeof input.switchRef === "boolean" ? { switchRef: input.switchRef } : {}) };
    }
    case "vcs.switchRef": {
      const cwd = cwdFor(input.cwd);
      const refName = safeGitRef(input.refName);
      return cwd && refName ? { cwd, refName } : null;
    }
    case "vcs.init": {
      const cwd = cwdFor(input.cwd);
      if (!cwd) return null;
      if (input.kind !== undefined && input.kind !== "git" && input.kind !== "jj") return null;
      return { cwd, ...(input.kind ? { kind: input.kind } : {}) };
    }
    case "git.runStackedAction": {
      if (!isWritable(scope)) return null;
      const cwd = cwdFor(input.cwd);
      const actionId = safeItemId(input.actionId);
      if (!cwd || !actionId || typeof input.action !== "string" || !GIT_STACKED_ACTIONS.has(input.action)) return null;
      if (input.threadId !== undefined && input.threadId !== scope.threadId) return null;
      if (input.projectId !== undefined && input.projectId !== scope.projectId) return null;
      const out: StockRecord = { actionId, cwd, action: input.action, threadId: scope.threadId, projectId: scope.projectId };
      if (input.commitMessage !== undefined) {
        if (typeof input.commitMessage !== "string" || !input.commitMessage.trim() || input.commitMessage.length > 10_000) return null;
        out.commitMessage = input.commitMessage.trim();
      }
      if (typeof input.featureBranch === "boolean") out.featureBranch = input.featureBranch;
      if (input.expectedBranch !== undefined) {
        const expectedBranch = safeGitRef(input.expectedBranch);
        if (!expectedBranch) return null;
        out.expectedBranch = expectedBranch;
      }
      if (input.filePaths !== undefined) {
        if (!Array.isArray(input.filePaths) || input.filePaths.length === 0 || input.filePaths.length > 500) return null;
        const safePaths: string[] = [];
        for (const p of input.filePaths) {
          const safe = safeRelPath(p, false);
          if (!safe) return null;
          safePaths.push(safe);
        }
        out.filePaths = safePaths;
      }
      return out;
    }
    case "subscribeTerminalMetadata":
      return scope.allowTerminal === true ? {} : null;
    case "terminal.open": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      const terminalId = safeTerminalId(input.terminalId);
      const cwd = cwdFor(input.cwd);
      const worktreePath = input.worktreePath === undefined || input.worktreePath === null
        ? null : cwdFor(input.worktreePath);
      if (input.threadId !== scope.threadId || !terminalId || !cwd ||
          (input.worktreePath !== undefined && input.worktreePath !== null && !worktreePath)) return null;
      const cols = input.cols === undefined ? undefined : safeBoundInt(input.cols, 1, 1000);
      const rows = input.rows === undefined ? undefined : safeBoundInt(input.rows, 1, 500);
      if ((input.cols !== undefined && cols === null) || (input.rows !== undefined && rows === null)) return null;
      return {
        threadId: scope.threadId, terminalId, cwd, worktreePath,
        env: pinnedTerminalEnv(scope, worktreePath),
        ...(cols !== null && cols !== undefined ? { cols } : {}),
        ...(rows !== null && rows !== undefined ? { rows } : {}),
        ...(typeof input.stopOnSettle === "boolean" ? { stopOnSettle: input.stopOnSettle } : {}),
      };
    }
    case "terminal.attach": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      const terminalId = safeTerminalId(input.terminalId);
      if (input.threadId !== scope.threadId || !terminalId) return null;
      const cwd = input.cwd === undefined ? scope.workspaceRoot ?? null : cwdFor(input.cwd);
      if (!cwd) return null;
      const worktreePath = input.worktreePath === undefined || input.worktreePath === null
        ? null : cwdFor(input.worktreePath);
      if (input.worktreePath !== undefined && input.worktreePath !== null && !worktreePath) return null;
      const cols = input.cols === undefined ? undefined : safeBoundInt(input.cols, 1, 1000);
      const rows = input.rows === undefined ? undefined : safeBoundInt(input.rows, 1, 500);
      const maxHistoryBytes = input.maxHistoryBytes === undefined ? undefined : safeBoundInt(input.maxHistoryBytes, 0, 512 * 1024);
      const afterSequence = input.afterSequence === undefined ? undefined : safeBoundInt(input.afterSequence, 0, Number.MAX_SAFE_INTEGER);
      if ((input.cols !== undefined && cols === null) || (input.rows !== undefined && rows === null) ||
          (input.maxHistoryBytes !== undefined && maxHistoryBytes === null) ||
          (input.afterSequence !== undefined && afterSequence === null)) return null;
      const sessionGeneration = typeof input.sessionGeneration === "string" && safeItemId(input.sessionGeneration)
        ? input.sessionGeneration : undefined;
      return {
        threadId: scope.threadId, terminalId, cwd, worktreePath,
        env: pinnedTerminalEnv(scope, worktreePath),
        ...(cols !== null && cols !== undefined ? { cols } : {}),
        ...(rows !== null && rows !== undefined ? { rows } : {}),
        ...(maxHistoryBytes !== null && maxHistoryBytes !== undefined ? { maxHistoryBytes } : {}),
        ...(afterSequence !== null && afterSequence !== undefined ? { afterSequence } : {}),
        ...(sessionGeneration ? { sessionGeneration } : {}),
        ...(typeof input.supportsSnapshotSequenceState === "boolean" ? { supportsSnapshotSequenceState: input.supportsSnapshotSequenceState } : {}),
        ...(typeof input.stopOnSettle === "boolean" ? { stopOnSettle: input.stopOnSettle } : {}),
        ...(typeof input.restartIfNotRunning === "boolean" ? { restartIfNotRunning: input.restartIfNotRunning } : {}),
        ...(typeof input.resume === "boolean" ? { resume: input.resume } : {}),
      };
    }
    case "terminal.observe": {
      if (scope.allowTerminal !== true) return null;
      const terminalId = safeTerminalId(input.terminalId);
      if (input.threadId !== scope.threadId || !terminalId) return null;
      const maxHistoryBytes = input.maxHistoryBytes === undefined ? undefined : safeBoundInt(input.maxHistoryBytes, 0, 512 * 1024);
      const afterSequence = input.afterSequence === undefined ? undefined : safeBoundInt(input.afterSequence, 0, Number.MAX_SAFE_INTEGER);
      if ((input.maxHistoryBytes !== undefined && maxHistoryBytes === null) ||
          (input.afterSequence !== undefined && afterSequence === null)) return null;
      const sessionGeneration = typeof input.sessionGeneration === "string" && safeItemId(input.sessionGeneration)
        ? input.sessionGeneration : undefined;
      return {
        threadId: scope.threadId, terminalId,
        ...(maxHistoryBytes !== null && maxHistoryBytes !== undefined ? { maxHistoryBytes } : {}),
        ...(afterSequence !== null && afterSequence !== undefined ? { afterSequence } : {}),
        ...(sessionGeneration ? { sessionGeneration } : {}),
        ...(typeof input.supportsSnapshotSequenceState === "boolean" ? { supportsSnapshotSequenceState: input.supportsSnapshotSequenceState } : {}),
      };
    }
    case "terminal.write": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      const terminalId = safeTerminalId(input.terminalId);
      if (input.threadId !== scope.threadId || !terminalId || typeof input.data !== "string" || input.data.length > 65_536) return null;
      const out: StockRecord = { threadId: scope.threadId, terminalId, data: input.data };
      if (input.bracketedPaste === "start" || input.bracketedPaste === "continue" ||
          input.bracketedPaste === "end" || input.bracketedPaste === "abort") out.bracketedPaste = input.bracketedPaste;
      if (input.plainWrite === "start" || input.plainWrite === "continue" ||
          input.plainWrite === "end" || input.plainWrite === "abort") out.plainWrite = input.plainWrite;
      if (typeof input.binary === "boolean") out.binary = input.binary;
      if (typeof input.reply === "boolean") out.reply = input.reply;
      const expectedPid = input.expectedPid === undefined ? undefined : safeBoundInt(input.expectedPid, 1, 2_147_483_647);
      if (input.expectedPid !== undefined && expectedPid === null) return null;
      if (expectedPid !== null && expectedPid !== undefined) out.expectedPid = expectedPid;
      return out;
    }
    case "terminal.resize": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      const terminalId = safeTerminalId(input.terminalId);
      const cols = safeBoundInt(input.cols, 1, 1000);
      const rows = safeBoundInt(input.rows, 1, 500);
      return input.threadId === scope.threadId && terminalId && cols !== null && rows !== null
        ? { threadId: scope.threadId, terminalId, cols, rows } : null;
    }
    case "terminal.clear": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      const terminalId = safeTerminalId(input.terminalId);
      return input.threadId === scope.threadId && terminalId ? { threadId: scope.threadId, terminalId } : null;
    }
    case "terminal.close": {
      if (scope.allowTerminal !== true || !isWritable(scope)) return null;
      if (input.threadId !== scope.threadId) return null;
      const terminalId = input.terminalId === undefined ? undefined : safeTerminalId(input.terminalId);
      if (input.terminalId !== undefined && !terminalId) return null;
      return {
        threadId: scope.threadId,
        ...(terminalId ? { terminalId } : {}),
        ...(typeof input.deleteHistory === "boolean" ? { deleteHistory: input.deleteHistory } : {}),
      };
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
  "repositoryIdentity", "trackedFolders", "pendingBackgroundTasks", "runningSubagentCount",
  "worktreePath", "workspaceRoot", "cwd", "rawEventId", "idTable", "compactShell",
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

export function scopedThread(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || row.id !== scope.threadId || row.projectId !== scope.projectId) return null;
  const fields = selectFields(row, "id projectId title providerInstanceId modelSelection runtimeMode interactionMode branch " +
    "activeProviderThreadId latestRunId latestRunRequestedAt latestRunStartedAt latestRunCompletedAt latestRunStopRequested " +
    "activeRunId activityRunStartedAt activityRunStatus status lastError lastErrorClass lastErrorCode usageLimitResetAt " +
    "latestUserMessageAt hasActionableProposedPlan providerInstanceHistory itemCount visibleItemCount " +
    "createdAt updatedAt archivedAt settledOverride settledAt lastVisitedAt createdBy creationSource deletedAt");
  const result = stockRecord(clean(fields));
  if (!result) return null;
  const rawPending = stockRecord(row.pendingRuntimeRequest);
  const pendingRuntimeRequest = rawPending
    ? stockRecord(clean(selectFields(rawPending, "id kind createdAt blocking userOnly")))
    : null;
  const rawLatest = stockRecord(row.latestVisibleMessage);
  const latestVisibleMessage = rawLatest
    ? stockRecord(clean(selectFields(rawLatest, "id role text updatedAt")))
    : null;
  const worktreePath = typeof scope.workspaceRoot === "string" && row.worktreePath === scope.workspaceRoot
    ? scope.workspaceRoot : null;
  return {
    ...result,
    worktreePath,
    deletedAt: result.deletedAt ?? null,
    lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: scope.threadId },
    forkedFrom: null,
    pendingRuntimeRequest: pendingRuntimeRequest ?? null,
    latestVisibleMessage: latestVisibleMessage ?? null,
  };
}

function scopedProject(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const project = stockRecord(raw);
  if (!project || project.id !== scope.projectId) return null;
  const rawScripts = Array.isArray(project.scripts) ? project.scripts : [];
  const scripts = rawScripts.flatMap((entry) => {
    const script = stockRecord(entry);
    if (!script) return [];
    const safe = stockRecord(clean(selectFields(script,
      "id name command icon runOnWorktreeCreate runOnSettle stopOnSettle async previewUrl autoOpenPreview")));
    return safe ? [safe] : [];
  });
  const sanitized = stockRecord(clean({
    id: project.id, title: project.title, defaultModelSelection: project.defaultModelSelection,
    createdAt: project.createdAt, updatedAt: project.updatedAt, scripts,
  }));
  return sanitized ? { ...sanitized, workspaceRoot: scope.workspaceRoot ?? "/" } : null;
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

const messageFields = "id threadId runId nodeId role text streaming createdAt updatedAt createdBy creationSource context";
const baseItemFields = "id threadId runId nodeId type ordinal status title startedAt completedAt updatedAt " +
  "parentItemId providerThreadId providerTurnId nativeItemRef toolNonExecutionKind toolSurface toolIcon toolSource deferredWork";
const runFields = "id threadId ordinal providerInstanceId modelSelection providerThreadId userMessageId rootNodeId " +
  "activeAttemptId status queuePosition queueHeld explicitQueue freshContext requestedAt startedAt completedAt " +
  "checkpointId contextHandoffId failure error";

const itemExtraFieldsByType: Readonly<Record<string, string>> = {
  user_message: "messageId text textOmitted inputIntent freshContext context modelSwitch createdBy creationSource",
  assistant_message: "messageId text textOmitted phase delivery streaming",
  reasoning: "text textOmitted streaming",
  proposed_plan: "planId markdown streaming",
  todo_list: "planId steps explanation",
  user_input_request: "requestId questions questionAnswer responseMode",
  file_change: "fileName additions deletions diffStr oldStr newStr changes",
  command_execution: "input output outputOmitted outputIndicatesFailure exitCode monitor completionWake",
  file_search: "pattern results",
  web_search: "patterns results",
  approval_request: "requestId requestKind prompt reason fullAccessOverride appName pushHooks options",
  checkpoint: "checkpointId scopeId files filesTotal filesOmitted",
  run_interrupt_request: "message unresponsiveAt",
  run_interrupt_result: "message",
  error: "failure retry",
  compaction: "driver summary beforeTokenCount afterTokenCount",
  handoff: "contextHandoffId fromProviderThreadIds toProviderThreadId fromProviderInstanceIds " +
    "toProviderInstanceId fromModelSelections toModel strategy summary",
  secret_request: "label reason url placeholder delivery fields secretStatus",
  feedback_request: "preview conversationTrace feedbackStatus",
  subagent: "subagentId origin driver providerInstanceId prompt progress result promptOmitted resultOmitted",
  dynamic_tool: "toolName viewedImagePath input output outputOmitted",
};

function sanitizeAttachmentsField(raw: unknown): StockRecord[] {
  return Array.isArray(raw) ? raw.flatMap((entry) => {
    const attachment = stockRecord(entry);
    return attachment?.type === "file" || attachment?.type === "image"
      ? [selectFields(attachment, "id type name mimeType sizeBytes")] : [];
  }) : [];
}

export function scopedTurnItem(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row) return null;
  const item = ownedContent(row, scope, clean, "item");
  return stockRecord(item);
}

function ownedContent(row: StockRecord, scope: StockBinding, clean: StockClean, kind: "message" | "item" | "run"): unknown {
  if (row.threadId !== scope.threadId || (row.senderThreadId != null && row.senderThreadId !== scope.threadId)) return undefined;
  if (kind === "item") {
    const type = typeof row.type === "string" ? row.type : "";
    if (!type || stockDisposition("event", `orchestrationV2.ts:${type}`) !== "scoped_stream") return undefined;
    if (type === "system_notice") {
      const signIn = stockRecord(row.mcpSignIn);
      if (signIn) {
        if (typeof signIn.server !== "string" || !STOCK_ID.test(signIn.server)) return undefined;
        const item = stockRecord(clean({
          ...selectFields(row, baseItemFields), message: "Connector needs sign-in.",
          ...(row.level ? { level: row.level } : {}),
          mcpSignIn: { server: signIn.server, requested: true },
        }));
        if (!stockRecord(item?.mcpSignIn)?.server) return undefined;
        return { ...item, providerThreadId: scope.threadId, providerTurnId: null, nativeItemRef: null, parentItemId: null };
      }
      const item = stockRecord(clean(selectFields(row, baseItemFields + " message level")));
      if (!item || typeof item.message !== "string") return undefined;
      return {
        providerThreadId: null, providerTurnId: null, nativeItemRef: null, parentItemId: null,
        ...item,
      };
    }
    const extraKeys = itemExtraFieldsByType[type];
    if (!extraKeys) return undefined;
    const fields = selectFields(row, baseItemFields + " " + extraKeys);
    if (type === "user_message" || type === "assistant_message") {
      fields.attachments = sanitizeAttachmentsField(row.attachments);
    }
    const sanitized = stockRecord(clean(fields));
    if (!sanitized) return undefined;
    if (type === "subagent") {
      sanitized.childThreadId = null;
    }
    const defaults = {
      providerThreadId: null, providerTurnId: null, nativeItemRef: null, parentItemId: null,
    };
    const merged: StockRecord = { ...defaults, ...sanitized };
    if ((type === "user_message" || type === "assistant_message" || type === "reasoning") &&
        typeof merged.text !== "string") {
      merged.text = "";
    }
    return merged;
  }
  const fields = selectFields(row, kind === "message" ? messageFields : runFields);
  if (kind === "message") fields.attachments = sanitizeAttachmentsField(row.attachments);
  const sanitized = stockRecord(clean(fields));
  if (!sanitized) return undefined;
  if (kind === "message" && typeof sanitized.text !== "string") sanitized.text = "";
  return sanitized;
}

function scopedOwnedRecord(raw: unknown, scope: StockBinding, clean: StockClean, subagent = false): StockRecord | null {
  const row = stockRecord(raw);
  if (!row) return null;
  if (Object.hasOwn(row, "threadId") && row.threadId !== scope.threadId) return null;
  if (subagent) {
    const { childThreadId: _child, remoteChild: _remote, ...rest } = row;
    const safe = stockRecord(clean(rest));
    return safe ? { ...safe, childThreadId: null } : null;
  }
  const source: StockRecord = Object.hasOwn(row, "startupPhaseThreadId") && row.startupPhaseThreadId !== scope.threadId
    ? (() => {
        const { startupPhaseThreadId: _foreignStartupThread, ...rest } = row;
        return rest;
      })()
    : row;
  const safe = stockRecord(clean(source));
  if (!safe) return null;
  if (Object.hasOwn(row, "cwd")) {
    safe.cwd = scope.workspaceRoot ?? "/";
  }
  if (Object.hasOwn(row, "repositoryPath") && typeof scope.workspaceRoot === "string" &&
      row.repositoryPath === scope.workspaceRoot) {
    safe.repositoryPath = scope.workspaceRoot;
  }
  return safe;
}

export function scopedHistoryItems(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord[] {
  if (!Array.isArray(raw)) return [];
  return raw.flatMap((value) => {
    const row = stockRecord(value);
    const item = stockRecord(row?.item);
    if (!row || !item || row.sourceThreadId !== scope.threadId || row.visibility !== "local") return [];
    const content = ownedContent(item, scope, clean, "item");
    const meta = content ? stockRecord(clean(selectFields(row, "position visibility sourceThreadId sourceItemId"))) : null;
    return meta ? [{ ...meta, item: content }] : [];
  });
}

const genericProjectionKeys = new Set([
  "attempts", "nodes", "providerSessions", "providerThreads", "providerTurns",
  "runtimeRequests", "plans", "checkpointScopes", "checkpoints",
  "contextHandoffs", "contextTransfers",
]);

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
    if (!Array.isArray(rows)) {
      result[key] = [];
      continue;
    }
    if (key === "messages" || key === "turnItems" || key === "runs") {
      const kind = key === "messages" ? "message" : key === "turnItems" ? "item" : "run";
      result[key] = rows.flatMap((value) => {
        const row = stockRecord(value);
        const sanitized = row && ownedContent(row, scope, clean, kind);
        return sanitized ? [sanitized] : [];
      });
    } else if (key === "subagents") {
      result[key] = rows.flatMap((value) => {
        const safe = scopedOwnedRecord(value, scope, clean, true);
        return safe ? [safe] : [];
      });
    } else if (genericProjectionKeys.has(key)) {
      result[key] = rows.flatMap((value) => {
        const safe = scopedOwnedRecord(value, scope, clean, false);
        return safe ? [safe] : [];
      });
    } else {
      result[key] = [];
    }
  }
  return result;
}

const threadPatchFields = "title status providerInstanceId modelSelection runtimeMode interactionMode branch " +
  "activeProviderThreadId activeRunId latestRunId latestRunRequestedAt latestRunStartedAt latestRunCompletedAt " +
  "latestRunStopRequested activityRunStartedAt activityRunStatus lastError lastErrorClass lastErrorCode " +
  "usageLimitResetAt pendingRuntimeRequest latestVisibleMessage latestUserMessageAt hasActionableProposedPlan " +
  "providerInstanceHistory itemCount visibleItemCount updatedAt archivedAt settledAt settledOverride lastVisitedAt";

const threadDomainEventTypes = new Set([
  "thread.metadata-updated",
  "thread.runtime-mode-updated",
  "thread.interaction-mode-updated",
  "thread.model-selection-updated",
  "thread.provider-switched",
  "thread.visited",
]);

const ownedRecordDomainEventTypes = new Set([
  "run-attempt.created",
  "run-attempt.updated",
  "node.updated",
  "provider-session.attached",
  "provider-session.updated",
  "provider-session.detached",
  "provider-thread.updated",
  "provider-turn.updated",
  "runtime-request.updated",
  "plan.updated",
  "checkpoint-scope.created",
  "checkpoint.captured",
  "checkpoint.rollback-requested",
  "context-handoff.updated",
  "context-transfer.created",
  "context-transfer.updated",
  "run.background-work-cancelled",
  "thread.visit-recorded",
]);

export function scopedStreamItem(
  method: string, raw: unknown, scope: StockBinding, clean: StockClean, sequence: number,
  makeCursor?: (raw: unknown) => string | null,
): StockRecord | null {
  const item = stockRecord(raw);
  if (typeof item?.kind !== "string" || stockDisposition("event", `orchestrationV2.ts:${item.kind}`) !== "scoped_stream") return null;
  if (item.kind === "synchronized") return { kind: "synchronized" };
  if (method === "orchestration.subscribeShell") {
    if (item.kind === "snapshot") {
      // Enrichment snapshots carry partial repository-identity refreshes (often with empty threads)
      // and must never overwrite the authoritative scoped shell snapshot.
      if (item.resolvedRepositoryIdentityRoots !== undefined) return null;
      const snapshot = scopedShell(item.snapshot, scope, clean);
      return snapshot ? { kind: "snapshot", snapshot: { ...snapshot, snapshotSequence: sequence } } : null;
    }
    if (item.kind === "thread.updated") {
      const thread = scopedThread(item.thread, scope, clean);
      return thread ? { kind: item.kind, sequence, location: item.location === "archive" ? "archive" : "active", thread } : null;
    }
    if (item.kind === "thread.patched" && item.threadId === scope.threadId) {
      const patch = stockRecord(item.patch);
      const safe = patch && stockRecord(clean(selectFields(patch, threadPatchFields)));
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
    if (!projection) return null;
    const historyCursor = makeCursor ? makeCursor(item.historyCursor) : null;
    return {
      kind: "snapshot",
      snapshotSequence: sequence,
      projection,
      ...(historyCursor ? { historyCursor } : {}),
      hasMoreHistory: historyCursor ? item.hasMoreHistory === true : false,
    };
  }
  if (item.kind === "text-delta") {
    if ((item.target !== "message" && item.target !== "turn-item" && item.target !== "plan") ||
        typeof item.id !== "string" || typeof item.offset !== "number" ||
        typeof item.chunk !== "string" || typeof item.occurredAt !== "string") return null;
    const safe = stockRecord(clean(selectFields(item,
      "kind target id mirrorItemId offset chunk occurredAt updatedAt mirrorUpdatedAt done")));
    return safe && typeof safe.chunk === "string" ? { ...safe, sequence } : null;
  }
  const event = stockRecord(item.event);
  if (item.kind !== "event" || event?.threadId !== scope.threadId || typeof event.type !== "string" ||
      stockDisposition("event", `orchestrationV2.ts:${event.type}`) !== "scoped_stream") return null;
  const row = stockRecord(event.payload);
  if (!row) return null;
  let payload: unknown = null;
  if (event.type === "message.updated") payload = ownedContent(row, scope, clean, "message");
  else if (event.type === "turn-item.updated") payload = ownedContent(row, scope, clean, "item");
  else if (event.type === "run.created" || event.type === "run.updated") payload = ownedContent(row, scope, clean, "run");
  else if (threadDomainEventTypes.has(event.type)) payload = scopedThread(row, scope, clean);
  else if (event.type === "subagent.updated") payload = scopedOwnedRecord(row, scope, clean, true);
  else if (ownedRecordDomainEventTypes.has(event.type)) payload = scopedOwnedRecord(row, scope, clean, false);
  if (!payload) return null;
  const sanitized = stockRecord(clean({
    id: event.id, threadId: scope.threadId, runId: event.runId, nodeId: event.nodeId,
    driver: event.driver, providerInstanceId: event.providerInstanceId,
    occurredAt: event.occurredAt, type: event.type,
  }));
  return sanitized ? { kind: "event", sequence, event: { ...sanitized, payload } } : null;
}

export function scopedCommandOutputFrame(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || (row.kind !== "replace" && row.kind !== "append") ||
      stockDisposition("event", `orchestrationV2.ts:${row.kind}`) !== "scoped_stream" ||
      typeof row.text !== "string" || typeof row.truncated !== "boolean" || typeof row.running !== "boolean") {
    return null;
  }
  const text = clean(row.text);
  return typeof text === "string" ? { kind: row.kind, text, truncated: row.truncated, running: row.running } : null;
}

export function scopedPromptSuggestion(raw: unknown, clean: StockClean): StockRecord | null {
  if (raw === null) return null;
  const row = stockRecord(raw);
  if (!row || typeof row.runId !== "string" || typeof row.text !== "string") return null;
  const safe = stockRecord(clean({ runId: row.runId, text: row.text }));
  return safe && typeof safe.runId === "string" && typeof safe.text === "string" ? safe : null;
}

function scopedVcsLocal(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const local = stockRecord(raw);
  if (!local) return null;
  const safe = stockRecord(clean(local));
  if (!safe) return null;
  const wt = stockRecord(safe.workingTree);
  if (wt && scope.workspaceRoot) {
    safe.workingTree = { ...wt, rootPath: scope.workspaceRoot };
  }
  return safe;
}

export function scopedVcsStatusValue(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row) return null;
  if (row.omitted === true) return stockRecord(clean(row));
  return scopedVcsLocal(row, scope, clean);
}

export function scopedVcsStatusStreamEvent(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  const tag = typeof row?._tag === "string" ? row._tag : "";
  if (!row || !tag || stockDisposition("event", `git.ts:${tag}`) !== "scoped_stream") return null;
  if (tag === "snapshot") {
    const local = scopedVcsLocal(row.local, scope, clean);
    const remote = row.remote === null ? null : stockRecord(clean(row.remote));
    return local ? { _tag: "snapshot", local, remote: remote ?? null } : null;
  }
  if (tag === "localUpdated") {
    const local = scopedVcsLocal(row.local, scope, clean);
    return local ? { _tag: "localUpdated", local } : null;
  }
  if (tag === "remoteUpdated") {
    const remote = row.remote === null ? null : stockRecord(clean(row.remote));
    return { _tag: "remoteUpdated", remote: remote ?? null };
  }
  return null;
}

export function scopedVcsListRefs(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || !Array.isArray(row.refs)) return null;
  const refs = row.refs.flatMap((entry) => {
    const ref = stockRecord(entry);
    if (!ref) return [];
    const safe = stockRecord(clean(ref));
    if (!safe) return [];
    const wt = typeof scope.workspaceRoot === "string" && ref.worktreePath === scope.workspaceRoot
      ? scope.workspaceRoot : null;
    return [{ ...safe, worktreePath: wt }];
  });
  const base = stockRecord(clean(selectFields(row, "isAtRepositoryRoot isRepo hasPrimaryRemote nextCursor totalCount")));
  return base ? { ...base, refs } : null;
}

export function scopedGitActionEvent(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  const kind = typeof row?.kind === "string" ? row.kind : "";
  if (!row || !kind || stockDisposition("event", `git.ts:${kind}`) !== "scoped_stream" || !scope.workspaceRoot) return null;
  const safe = stockRecord(clean(row));
  return safe ? { ...safe, cwd: scope.workspaceRoot } : null;
}

export function scopedWorktreeSetupEvent(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  if (raw === null) return null;
  const row = stockRecord(raw);
  if (!row || row.threadId !== scope.threadId) return null;
  const safe = stockRecord(clean(row));
  if (!safe) return null;
  return {
    ...safe,
    worktreePath: typeof scope.workspaceRoot === "string" && row.worktreePath === scope.workspaceRoot
      ? scope.workspaceRoot : null,
  };
}

export function scopedTerminalSnapshot(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const snap = stockRecord(raw);
  if (!snap || snap.threadId !== scope.threadId || !scope.workspaceRoot) return null;
  const safe = stockRecord(clean(snap));
  if (!safe) return null;
  return {
    ...safe,
    cwd: scope.workspaceRoot,
    worktreePath: snap.worktreePath === scope.workspaceRoot ? scope.workspaceRoot : null,
  };
}

export function scopedTerminalSummary(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const summary = stockRecord(raw);
  if (!summary || summary.threadId !== scope.threadId || !scope.workspaceRoot) return null;
  const safe = stockRecord(clean(summary));
  if (!safe) return null;
  return {
    ...safe,
    cwd: scope.workspaceRoot,
    worktreePath: summary.worktreePath === scope.workspaceRoot ? scope.workspaceRoot : null,
  };
}

export function scopedTerminalMetadataEvent(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  const type = typeof row?.type === "string" ? row.type : "";
  if (!row || !type || stockDisposition("event", `terminal.ts:${type}`) !== "scoped_stream") return null;
  if (type === "snapshot") {
    const list = Array.isArray(row.terminals) ? row.terminals : [];
    const terminals = list.map((t) => scopedTerminalSummary(t, scope, clean)).filter(Boolean);
    const managerId = typeof row.managerId === "string" ? clean(row.managerId) : undefined;
    return { type: "snapshot", terminals, ...(typeof managerId === "string" ? { managerId } : {}) };
  }
  if (type === "upsert") {
    const terminal = scopedTerminalSummary(row.terminal, scope, clean);
    return terminal ? { type: "upsert", terminal } : null;
  }
  if (type === "remove") {
    if (row.threadId !== scope.threadId || typeof row.terminalId !== "string") return null;
    const safe = stockRecord(clean({ type: "remove", threadId: scope.threadId, terminalId: row.terminalId }));
    return safe;
  }
  return null;
}

export function scopedTerminalAttachEvent(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  const type = typeof row?.type === "string" ? row.type : "";
  if (!row || !type || stockDisposition("event", `terminal.ts:${type}`) !== "scoped_stream") return null;
  if (type === "snapshot") {
    const snapshot = scopedTerminalSnapshot(row.snapshot, scope, clean);
    return snapshot ? { type: "snapshot", snapshot } : null;
  }
  if (row.threadId !== scope.threadId) return null;
  if (type === "started" || type === "restarted") {
    const snapshot = scopedTerminalSnapshot(row.snapshot, scope, clean);
    if (!snapshot) return null;
    const base = stockRecord(clean(selectFields(row, "type threadId terminalId sequence")));
    return base ? { ...base, snapshot } : null;
  }
  return stockRecord(clean(row));
}
