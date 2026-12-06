import type {
  LocalExecutionPort,
  LocalTerminalSessionSummary,
  PinnedAccountContext,
} from "../../../../packages/contracts/src/index.ts";
import {
  EnvironmentId,
  ThreadId,
} from "../../../../packages/upstream-orchestration/src/generated/contracts/baseSchemas.ts";
import { scopeThreadRef } from "../../../../packages/upstream-orchestration/src/client-runtime.ts";
import {
  closingTerminalIds,
  holdTerminalIdWhileClosing,
} from "../upstream-generated/components/terminal/closingTerminals.ts";
import { createTerminalInputWriter } from "../upstream-generated/components/terminal/terminalInputWriter.ts";

export const MAX_TERMINAL_OUTPUT_CHARS = 262_144;
export const MAX_TERMINAL_DRAWER_TABS = 4;

export interface LocalTerminalEligibilityInput {
  readonly supportsTerminal: boolean;
  readonly workspaceId: string | null | undefined;
  readonly localHostDeviceId: string | null | undefined;
  readonly threadHostDeviceId: string | null | undefined;
}

/**
 * Fail-closed eligibility gate for attaching a thread's terminal drawer to the local Desktop
 * execution port. Both host device IDs must be non-empty and match case-insensitively so a
 * remote host thread that shares the same filesystem path can never execute commands locally.
 */
export function canUseLocalThreadTerminal(input: LocalTerminalEligibilityInput): boolean {
  if (!input.supportsTerminal) return false;
  const workspaceId = input.workspaceId?.trim() ?? "";
  const localId = input.localHostDeviceId?.trim().toLowerCase() ?? "";
  const threadId = input.threadHostDeviceId?.trim().toLowerCase() ?? "";
  if (!workspaceId || !localId || !threadId) return false;
  return localId === threadId;
}

export function appendBoundedTerminalOutput(existing: string, delta: string): string {
  if (!delta) return existing;
  const combined = existing + delta;
  if (combined.length <= MAX_TERMINAL_OUTPUT_CHARS) return combined;
  return combined.slice(combined.length - MAX_TERMINAL_OUTPUT_CHARS);
}

export function pickNextTerminalTabId(
  existingTabIds: readonly string[],
  closingIds: readonly string[],
): string {
  const taken = new Set([...existingTabIds, ...closingIds]);
  for (let index = 1; index <= 32; index += 1) {
    const candidate = `terminal-${index}`;
    if (!taken.has(candidate)) return candidate;
  }
  return `terminal-${Date.now()}`;
}

export interface TerminalTabRecord {
  readonly tabId: string;
  readonly session: LocalTerminalSessionSummary;
  readonly cursor: number;
  readonly output: string;
}

export interface ThreadTerminalScope {
  readonly workspaceId: string;
  readonly threadId: string;
  readonly localHostDeviceId: string | null;
  readonly threadHostDeviceId: string | null;
}

export interface ThreadTerminalSnapshot {
  readonly tabs: readonly TerminalTabRecord[];
  readonly activeTabId: string | null;
  readonly busy: boolean;
  readonly polling: boolean;
  readonly error: string | null;
}

interface OwnedTerminalTab extends TerminalTabRecord {
  readonly workspaceId: string;
  readonly pinned: PinnedAccountContext;
  readonly writer: ReturnType<typeof createTerminalInputWriter>;
}

function scopeKeyFor(scope: ThreadTerminalScope): string {
  return [
    scope.workspaceId.trim(),
    scope.localHostDeviceId?.trim().toLowerCase() ?? "",
    scope.threadHostDeviceId?.trim().toLowerCase() ?? "",
    scope.threadId.trim(),
  ].join("::");
}

/**
 * Scope-fenced controller owning local Desktop terminal sessions for one thread scope.
 *
 * Invariants:
 * 1. Refuses all opens/writes/polls unless `canUseLocalThreadTerminal` passes (matching local
 *    host device ID and thread host device ID).
 * 2. Explicitly closes every opened terminal session (including any in-flight `openTerminal`
 *    resolving late) on scope change or `dispose()`.
 * 3. Binds every queued write strictly to the original entry-time `(generation, scopeKey,
 *    pinned, workspaceId, tabId, sessionId)` so stale chunks drop immediately if scope changes.
 */
export class ThreadTerminalSessionController {
  private scope: ThreadTerminalScope;
  private scopeKey: string;
  private generation = 0;
  private disposed = false;
  private tabs: OwnedTerminalTab[] = [];
  private activeTabId: string | null = null;
  private busy = false;
  private polling = false;
  private error: string | null = null;
  private readonly listeners = new Set<() => void>();
  private snapshot: ThreadTerminalSnapshot;

  constructor(
    private readonly localExecution: LocalExecutionPort,
    private readonly pinContext: () => PinnedAccountContext | null,
    initialScope: ThreadTerminalScope,
    private readonly sanitizeError: (message: string) => string = (msg) => msg,
  ) {
    this.scope = initialScope;
    this.scopeKey = scopeKeyFor(initialScope);
    this.snapshot = this.buildSnapshot();
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  getSnapshot = (): ThreadTerminalSnapshot => this.snapshot;

  private buildSnapshot(): ThreadTerminalSnapshot {
    return {
      tabs: this.tabs.map(({ tabId, session, cursor, output }) => ({ tabId, session, cursor, output })),
      activeTabId: this.activeTabId,
      busy: this.busy,
      polling: this.polling,
      error: this.error,
    };
  }

  private emit(): void {
    this.snapshot = this.buildSnapshot();
    for (const listener of this.listeners) {
      listener();
    }
  }

  private isEligibleScope(scope: ThreadTerminalScope = this.scope): boolean {
    return canUseLocalThreadTerminal({
      supportsTerminal: this.localExecution.getCapabilities().supportsTerminal,
      workspaceId: scope.workspaceId,
      localHostDeviceId: scope.localHostDeviceId,
      threadHostDeviceId: scope.threadHostDeviceId,
    });
  }

  private scopedThreadRefFor(scope: ThreadTerminalScope) {
    const envId = scope.threadHostDeviceId?.trim() || "local";
    return scopeThreadRef(EnvironmentId.make(envId), ThreadId.make(scope.threadId));
  }

  private isCapturedCurrent(generation: number, scopeKey: string, pinned: PinnedAccountContext, workspaceId: string): boolean {
    return (
      !this.disposed &&
      this.generation === generation &&
      this.scopeKey === scopeKey &&
      this.isEligibleScope() &&
      pinned.isCurrent(workspaceId)
    );
  }

  private async terminateSession(
    session: LocalTerminalSessionSummary,
    pinned: PinnedAccountContext,
    workspaceId: string,
  ): Promise<void> {
    if (session.closed) return;
    if (typeof session.closeSession === "function") {
      await session.closeSession();
      return;
    }
    await this.localExecution.closeTerminal(pinned, {
      workspaceId,
      sessionId: session.sessionId,
    });
  }

  private closeAllOwnedTabs(owned: readonly OwnedTerminalTab[], prevScope: ThreadTerminalScope): Promise<void> {
    if (owned.length === 0) return Promise.resolve();
    const prevRef = this.scopedThreadRefFor(prevScope);
    return Promise.all(
      owned.map((tab) => {
        if (tab.session.closed) return Promise.resolve();
        return holdTerminalIdWhileClosing(prevRef, tab.tabId, async () => {
          try {
            await this.terminateSession(tab.session, tab.pinned, tab.workspaceId);
          } catch {
            // Best-effort teardown when scope/unmount already invalidated the view.
          }
        });
      }),
    ).then(() => undefined);
  }

  setActiveTab(tabId: string): void {
    if (this.disposed) return;
    if (!this.tabs.some((tab) => tab.tabId === tabId)) return;
    this.activeTabId = tabId;
    this.emit();
  }

  /**
   * Switches active scope; synchronously invalidates queued writes and closes every opened
   * terminal session belonging to the previous scope.
   */
  updateScope(nextScope: ThreadTerminalScope): Promise<void> {
    const nextKey = scopeKeyFor(nextScope);
    if (nextKey === this.scopeKey) return Promise.resolve();
    const prevScope = this.scope;
    const prevTabs = this.tabs;
    this.generation += 1;
    this.scope = nextScope;
    this.scopeKey = nextKey;
    this.tabs = [];
    this.activeTabId = null;
    this.busy = false;
    this.polling = false;
    this.error = null;
    this.emit();
    return this.closeAllOwnedTabs(prevTabs, prevScope);
  }

  /**
   * Unmount teardown: synchronously invalidates queued writes and closes every opened session.
   */
  dispose(): Promise<void> {
    if (this.disposed) return Promise.resolve();
    const prevScope = this.scope;
    const prevTabs = this.tabs;
    this.disposed = true;
    this.generation += 1;
    this.tabs = [];
    this.activeTabId = null;
    this.busy = false;
    this.polling = false;
    this.error = null;
    this.listeners.clear();
    return this.closeAllOwnedTabs(prevTabs, prevScope);
  }

  async openTab(cwd: string | null): Promise<boolean> {
    const targetCwd = cwd?.trim() ?? "";
    if (!targetCwd || this.busy || this.disposed || this.tabs.length >= MAX_TERMINAL_DRAWER_TABS) {
      return false;
    }
    if (!this.isEligibleScope()) {
      return false;
    }
    const capturedGen = this.generation;
    const capturedScope = this.scope;
    const capturedScopeKey = this.scopeKey;
    const capturedPinned = this.pinContext();
    if (!capturedPinned || !this.isCapturedCurrent(capturedGen, capturedScopeKey, capturedPinned, capturedScope.workspaceId)) {
      return false;
    }

    this.busy = true;
    this.error = null;
    this.emit();

    const ref = this.scopedThreadRefFor(capturedScope);
    const nextTabId = pickNextTerminalTabId(
      this.tabs.map((tab) => tab.tabId),
      closingTerminalIds(ref),
    );
    try {
      const session = await this.localExecution.openTerminal(capturedPinned, {
        workspaceId: capturedScope.workspaceId,
        cwd: targetCwd,
      });
      if (!this.isCapturedCurrent(capturedGen, capturedScopeKey, capturedPinned, capturedScope.workspaceId)) {
        // Scope changed or controller disposed while openTerminal was in flight: close immediately.
        await holdTerminalIdWhileClosing(ref, nextTabId, async () => {
          try {
            await this.terminateSession(session, capturedPinned, capturedScope.workspaceId);
          } catch {
            // Best-effort cleanup of orphaned session.
          }
        });
        return false;
      }
      const ownedTab: OwnedTerminalTab = {
        tabId: nextTabId,
        session,
        cursor: 0,
        output: "",
        workspaceId: capturedScope.workspaceId,
        pinned: capturedPinned,
        writer: createTerminalInputWriter(),
      };
      this.tabs = [...this.tabs, ownedTab];
      this.activeTabId = nextTabId;
      this.busy = false;
      this.emit();
      return true;
    } catch (err) {
      if (this.isCapturedCurrent(capturedGen, capturedScopeKey, capturedPinned, capturedScope.workspaceId)) {
        this.error = this.sanitizeError(err instanceof Error ? err.message : String(err));
        this.busy = false;
        this.emit();
      }
      return false;
    }
  }

  async pollTab(tabId: string): Promise<void> {
    const target = this.tabs.find((tab) => tab.tabId === tabId);
    if (!target || target.session.closed) return;
    const capturedGen = this.generation;
    const capturedScopeKey = this.scopeKey;
    const capturedPinned = target.pinned;
    const capturedWorkspaceId = target.workspaceId;
    const capturedSessionId = target.session.sessionId;
    if (!this.isCapturedCurrent(capturedGen, capturedScopeKey, capturedPinned, capturedWorkspaceId)) return;

    this.polling = true;
    this.emit();
    try {
      const polled = await this.localExecution.pollTerminal(capturedPinned, {
        workspaceId: capturedWorkspaceId,
        sessionId: capturedSessionId,
        afterCursor: target.cursor,
      });
      if (!this.isCapturedCurrent(capturedGen, capturedScopeKey, capturedPinned, capturedWorkspaceId)) return;
      const delta = polled.chunks.map((chunk) => chunk.text).join("");
      this.tabs = this.tabs.map((tab) =>
        tab.tabId !== tabId || tab.session.sessionId !== capturedSessionId
          ? tab
          : {
              ...tab,
              cursor: polled.cursor,
              output: appendBoundedTerminalOutput(tab.output, delta),
              session: polled.closed
                ? { ...tab.session, closed: true, exitCode: polled.exitCode }
                : tab.session,
            },
      );
    } catch (err) {
      if (this.isCapturedCurrent(capturedGen, capturedScopeKey, capturedPinned, capturedWorkspaceId)) {
        this.error = this.sanitizeError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (!this.disposed && this.generation === capturedGen && this.scopeKey === capturedScopeKey) {
        this.polling = false;
        this.emit();
      }
    }
  }

  async closeTab(tabId: string): Promise<void> {
    const target = this.tabs.find((tab) => tab.tabId === tabId);
    if (!target) return;
    const capturedGen = this.generation;
    const capturedScope = this.scope;
    const capturedScopeKey = this.scopeKey;
    const capturedPinned = target.pinned;
    const capturedWorkspaceId = target.workspaceId;
    const capturedSessionId = target.session.sessionId;
    const ref = this.scopedThreadRefFor(capturedScope);

    this.error = null;
    // Remove tab handle first so no further queued writes target this session while closing.
    this.tabs = this.tabs.filter((tab) => tab.tabId !== tabId);
    if (this.activeTabId === tabId) {
      this.activeTabId = this.tabs[this.tabs.length - 1]?.tabId ?? null;
    }
    this.emit();

    try {
      await holdTerminalIdWhileClosing(ref, tabId, async () => {
        await this.terminateSession(target.session, capturedPinned, capturedWorkspaceId);
      });
    } catch (err) {
      if (this.isCapturedCurrent(capturedGen, capturedScopeKey, capturedPinned, capturedWorkspaceId)) {
        this.error = this.sanitizeError(err instanceof Error ? err.message : String(err));
        this.emit();
      }
    }
  }

  /**
   * Queues terminal input bound strictly to the entry-time `(generation, scopeKey, pinned,
   * workspaceId, tabId, sessionId)` handle. If scope changes, the tab closes, or `pinned`
   * ceases to be current while earlier chunks are awaiting, remaining chunks are dropped.
   */
  sendData(rawData: string, targetTabId?: string | null): Promise<void> {
    if (!rawData || this.disposed) return Promise.resolve();
    const resolvedTabId = targetTabId ?? this.activeTabId;
    const target = this.tabs.find((tab) => tab.tabId === resolvedTabId) ?? this.tabs[0];
    if (!target || target.session.closed) return Promise.resolve();

    const capturedGen = this.generation;
    const capturedScopeKey = this.scopeKey;
    const capturedPinned = target.pinned;
    const capturedWorkspaceId = target.workspaceId;
    const capturedTabId = target.tabId;
    const capturedSessionId = target.session.sessionId;
    if (!this.isCapturedCurrent(capturedGen, capturedScopeKey, capturedPinned, capturedWorkspaceId)) {
      return Promise.resolve();
    }

    this.error = null;
    this.emit();

    const isStillTargetSession = (): boolean => {
      if (!this.isCapturedCurrent(capturedGen, capturedScopeKey, capturedPinned, capturedWorkspaceId)) {
        return false;
      }
      const liveTab = this.tabs.find((tab) => tab.tabId === capturedTabId);
      return Boolean(liveTab && !liveTab.session.closed && liveTab.session.sessionId === capturedSessionId);
    };

    return target
      .writer(
        rawData,
        async (chunk, _framing, cancelled) => {
          if (cancelled?.() || !isStillTargetSession()) return false;
          try {
            await this.localExecution.writeTerminal(capturedPinned, {
              workspaceId: capturedWorkspaceId,
              sessionId: capturedSessionId,
              data: chunk,
            });
            return isStillTargetSession();
          } catch (err) {
            if (isStillTargetSession()) {
              this.error = this.sanitizeError(err instanceof Error ? err.message : String(err));
              this.emit();
            }
            return false;
          }
        },
        async () => isStillTargetSession(),
        () => {},
      )
      .then(() => {
        if (isStillTargetSession()) {
          void this.pollTab(capturedTabId);
        }
      });
  }
}
