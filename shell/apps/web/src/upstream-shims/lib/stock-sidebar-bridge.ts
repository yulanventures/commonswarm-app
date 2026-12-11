import type { ContextMenuItem, ScopedThreadRef } from "@stock/contracts";

export type CommonSwarmThreadActionMenuId =
  | "cs-copy-agent-link"
  | "cs-open-dm"
  | "cs-agent-settings"
  | "cs-remove-agent";

const COMMONSWARM_THREAD_ACTION_IDS: ReadonlySet<string> = new Set<CommonSwarmThreadActionMenuId>([
  "cs-copy-agent-link",
  "cs-open-dm",
  "cs-agent-settings",
  "cs-remove-agent",
]);

export function isCommonSwarmThreadActionId(id: string): id is CommonSwarmThreadActionMenuId {
  return COMMONSWARM_THREAD_ACTION_IDS.has(id);
}

/** Captures the active account/workspace/viewGeneration scope and handler identity at menu open time. */
export interface ThreadMenuScopeSnapshot {
  readonly scopeKey: string;
  readonly handlerToken: symbol;
}

export interface ScopedThreadMenuBinding {
  readonly ref: ScopedThreadRef;
  readonly scopeKey: string;
  readonly handlerToken: symbol;
}

export type CommonSwarmThreadMenuHandler = (
  action: CommonSwarmThreadActionMenuId,
  threadRef: ScopedThreadRef,
  openingScopeKey: string,
) => void;

let activeThreadMenuHandler: CommonSwarmThreadMenuHandler | null = null;
let activeContextScopeKey: string | null = null;
let activeHandlerToken: symbol | null = null;
let lastReadThreadBinding: ScopedThreadMenuBinding | null = null;
const menuThreadBindings = new WeakMap<readonly ContextMenuItem<string>[], ScopedThreadMenuBinding>();

export function captureCurrentThreadMenuScope(): ThreadMenuScopeSnapshot | null {
  if (!activeContextScopeKey || !activeHandlerToken) return null;
  return {
    scopeKey: activeContextScopeKey,
    handlerToken: activeHandlerToken,
  };
}

export function isSameThreadMenuScope(
  a: ThreadMenuScopeSnapshot | null,
  b: ThreadMenuScopeSnapshot | null,
): boolean {
  if (a === null || b === null) return a === null && b === null;
  return a.scopeKey === b.scopeKey && a.handlerToken === b.handlerToken;
}

/** Records the thread ref and active scope read right before buildThreadActionMenuItems runs. */
export function recordLastReadThreadRef(ref: ScopedThreadRef | null): void {
  if (ref === null || !activeContextScopeKey || !activeHandlerToken) {
    lastReadThreadBinding = null;
    return;
  }
  lastReadThreadBinding = {
    ref,
    scopeKey: activeContextScopeKey,
    handlerToken: activeHandlerToken,
  };
}

/** Consumes the most recently read scoped thread binding for attaching to a newly built menu array. */
export function consumeLastReadThreadRef(): ScopedThreadMenuBinding | null {
  const current = lastReadThreadBinding;
  lastReadThreadBinding = null;
  if (!current || !activeContextScopeKey || !activeHandlerToken) {
    return null;
  }
  if (current.scopeKey !== activeContextScopeKey || current.handlerToken !== activeHandlerToken) {
    return null;
  }
  return current;
}

export function attachThreadMenuRef(
  items: readonly ContextMenuItem<string>[],
  binding: ScopedThreadMenuBinding,
): void {
  menuThreadBindings.set(items, binding);
}

export function lookupThreadMenuRef(
  items: readonly ContextMenuItem<string>[],
): ScopedThreadMenuBinding | null {
  return menuThreadBindings.get(items) ?? null;
}

export function registerCommonSwarmThreadMenuHandler(
  handler: CommonSwarmThreadMenuHandler | null,
  scopeKey: string,
): () => void {
  lastReadThreadBinding = null;
  if (!handler || !scopeKey) {
    activeThreadMenuHandler = null;
    activeContextScopeKey = null;
    activeHandlerToken = null;
    return () => {
      lastReadThreadBinding = null;
    };
  }
  const token = Symbol("cs-thread-menu-scope");
  activeThreadMenuHandler = handler;
  activeContextScopeKey = scopeKey;
  activeHandlerToken = token;
  return () => {
    lastReadThreadBinding = null;
    if (activeHandlerToken === token) {
      activeThreadMenuHandler = null;
      activeContextScopeKey = null;
      activeHandlerToken = null;
    }
  };
}

export function dispatchCommonSwarmThreadMenuAction(
  action: CommonSwarmThreadActionMenuId,
  threadRef: ScopedThreadRef | null,
  expectedScope: ThreadMenuScopeSnapshot | null,
): boolean {
  if (
    !expectedScope ||
    !activeThreadMenuHandler ||
    !threadRef ||
    !activeContextScopeKey ||
    !activeHandlerToken ||
    activeContextScopeKey !== expectedScope.scopeKey ||
    activeHandlerToken !== expectedScope.handlerToken
  ) {
    return false;
  }
  activeThreadMenuHandler(action, threadRef, expectedScope.scopeKey);
  return true;
}

let activeNewAgentHandler: (() => void) | null = null;

export function registerCommonSwarmNewAgentHandler(handler: (() => void) | null): () => void {
  activeNewAgentHandler = handler;
  return () => {
    if (activeNewAgentHandler === handler) {
      activeNewAgentHandler = null;
    }
  };
}

export function triggerCommonSwarmNewAgent(): boolean {
  if (!activeNewAgentHandler) return false;
  activeNewAgentHandler();
  return true;
}

/**
 * Thrown when account, workspace, or viewGeneration changes while an in-flight cloud rename is awaiting.
 * Callers treat this as interrupted and never dispatch thread.metadata.update into the new scope.
 */
export class StaleRenameScopeError extends Error {
  constructor(message = "The workspace scope changed before rename completed.") {
    super(message);
    this.name = "StaleRenameScopeError";
  }
}

export type CommonSwarmThreadRenameResult =
  | { readonly kind: "accepted"; readonly name: string }
  | { readonly kind: "passthrough_subagent" };

export type CommonSwarmThreadRenameHandler = (
  threadRef: ScopedThreadRef,
  nextName: string,
  openingScopeKey: string,
) => Promise<CommonSwarmThreadRenameResult>;

let activeThreadRenameHandler: CommonSwarmThreadRenameHandler | null = null;
let activeRenameScopeKey: string | null = null;
let activeRenameToken: symbol | null = null;
let hasMountedCommonSwarmRenameBridge = false;

export function captureCurrentThreadRenameScope(): ThreadMenuScopeSnapshot | null {
  if (!activeRenameScopeKey || !activeRenameToken) return null;
  return {
    scopeKey: activeRenameScopeKey,
    handlerToken: activeRenameToken,
  };
}

export function isCommonSwarmThreadRenameRequired(): boolean {
  return hasMountedCommonSwarmRenameBridge || activeRenameToken !== null || activeHandlerToken !== null;
}

export function registerCommonSwarmThreadRenameHandler(
  handler: CommonSwarmThreadRenameHandler | null,
  scopeKey: string,
): () => void {
  hasMountedCommonSwarmRenameBridge = true;
  if (!handler || !scopeKey) {
    activeThreadRenameHandler = null;
    activeRenameScopeKey = null;
    activeRenameToken = null;
    return () => {};
  }
  const token = Symbol("cs-thread-rename-scope");
  activeThreadRenameHandler = handler;
  activeRenameScopeKey = scopeKey;
  activeRenameToken = token;
  return () => {
    if (activeRenameToken === token) {
      activeThreadRenameHandler = null;
      activeRenameScopeKey = null;
      activeRenameToken = null;
    }
  };
}

export async function renameCommonSwarmBoundThread(
  threadRef: ScopedThreadRef,
  nextName: string,
  expectedScope: ThreadMenuScopeSnapshot | null,
): Promise<CommonSwarmThreadRenameResult> {
  if (
    !expectedScope ||
    !activeThreadRenameHandler ||
    !activeRenameScopeKey ||
    !activeRenameToken ||
    activeRenameScopeKey !== expectedScope.scopeKey ||
    activeRenameToken !== expectedScope.handlerToken
  ) {
    throw new StaleRenameScopeError();
  }
  const handler = activeThreadRenameHandler;
  const result = await handler(threadRef, nextName, expectedScope.scopeKey);
  if (
    !activeRenameScopeKey ||
    !activeRenameToken ||
    activeRenameScopeKey !== expectedScope.scopeKey ||
    activeRenameToken !== expectedScope.handlerToken
  ) {
    throw new StaleRenameScopeError();
  }
  if (result.kind === "passthrough_subagent") {
    return result;
  }
  const normalized = typeof result.name === "string" ? result.name.trim() : "";
  if (!normalized) {
    throw new Error("The server did not accept the new agent name.");
  }
  return { kind: "accepted", name: normalized };
}

/** Test-only reset for isolated unit tests that verify unmounted bridge behavior. */
export function resetCommonSwarmRenameBridgeForTests(): void {
  activeThreadRenameHandler = null;
  activeRenameScopeKey = null;
  activeRenameToken = null;
  hasMountedCommonSwarmRenameBridge = false;
}
