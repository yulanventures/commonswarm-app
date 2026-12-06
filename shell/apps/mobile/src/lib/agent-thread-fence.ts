/**
 * Pure security-hardened view-fencing & scoped draft helpers for CommonSwarm Mobile Slice 2
 * interactive sheets (Launch Host Thread, VCS ref lookup, model switching, diff inspection,
 * and context-fenced composer drafts).
 *
 * Zero `react-native`, zero `node:*`, zero `Buffer`.
 */
import {
  clearScopedComposerDraft,
  createEmptyHostComposerDraftMap,
  getScopedComposerDraft,
  setScopedComposerDraftText,
  type HostComposerDraftMap,
  type RuntimeMode,
} from "../../../../packages/session-client/src/index.ts";

export interface AgentSheetViewAnchor {
  readonly contextFenceKey: string;
  readonly deviceId: string | null;
  readonly threadKey: string | null;
}

export interface AgentSheetFenceToken {
  readonly anchor: AgentSheetViewAnchor;
  readonly requestSeq: number;
}

export type AgentSheetFencedResult<T> =
  | { readonly status: "commit"; readonly value: T }
  | { readonly status: "stale" };

export type AgentSheetFencedSafeResult<T> =
  | { readonly status: "commit"; readonly value: T }
  | { readonly status: "error"; readonly error: unknown }
  | { readonly status: "stale" };

/**
 * Pure monotonic view-fence controller for async sheet operations (`listVcsRefs`,
 * `launchThread`, `switchProvider`, `loadFullHistory`, `fetchTurnItemBody`).
 * Any account/workspace switch (`contextFenceKey`), host device change, thread change,
 * or newer request invalidates all earlier in-flight completions.
 */
export class AgentSheetFenceController {
  private anchor: AgentSheetViewAnchor;
  private seq = 0;

  constructor(initial: AgentSheetViewAnchor) {
    this.anchor = Object.freeze({ ...initial });
  }

  getAnchor(): AgentSheetViewAnchor {
    return this.anchor;
  }

  updateAnchor(next: AgentSheetViewAnchor): boolean {
    const changed =
      this.anchor.contextFenceKey !== next.contextFenceKey ||
      this.anchor.deviceId !== next.deviceId ||
      this.anchor.threadKey !== next.threadKey;
    if (changed) {
      this.anchor = Object.freeze({ ...next });
      this.seq += 1;
    }
    return changed;
  }

  invalidate(): void {
    this.seq += 1;
  }

  begin(): AgentSheetFenceToken {
    this.seq += 1;
    return Object.freeze({
      anchor: this.anchor,
      requestSeq: this.seq,
    });
  }

  isCurrent(token: AgentSheetFenceToken): boolean {
    return (
      token.requestSeq === this.seq &&
      token.anchor.contextFenceKey === this.anchor.contextFenceKey &&
      token.anchor.deviceId === this.anchor.deviceId &&
      token.anchor.threadKey === this.anchor.threadKey
    );
  }

  async run<T>(
    operation: () => Promise<T>,
  ): Promise<AgentSheetFencedResult<T>> {
    const token = this.begin();
    const value = await operation();
    if (!this.isCurrent(token)) {
      return Object.freeze({ status: "stale" });
    }
    return Object.freeze({ status: "commit", value });
  }

  /**
   * Like `run`, but catches errors and also drops stale rejections so an error from a previous
   * account, workspace, or host never leaks into the newly active screen.
   */
  async runSafe<T>(
    operation: () => Promise<T>,
  ): Promise<AgentSheetFencedSafeResult<T>> {
    const token = this.begin();
    try {
      const value = await operation();
      if (!this.isCurrent(token)) {
        return Object.freeze({ status: "stale" });
      }
      return Object.freeze({ status: "commit", value });
    } catch (error) {
      if (!this.isCurrent(token)) {
        return Object.freeze({ status: "stale" });
      }
      return Object.freeze({ status: "error", error });
    }
  }
}

export interface ContextFencedComposerDraftState {
  readonly contextFenceKey: string;
  readonly drafts: HostComposerDraftMap;
}

export function createContextFencedDraftState(
  contextFenceKey: string,
): ContextFencedComposerDraftState {
  return Object.freeze({
    contextFenceKey,
    drafts: createEmptyHostComposerDraftMap(),
  });
}

export function reconcileContextFencedDrafts(
  state: ContextFencedComposerDraftState,
  currentContextFenceKey: string,
): ContextFencedComposerDraftState {
  if (state.contextFenceKey === currentContextFenceKey) {
    return state;
  }
  return createContextFencedDraftState(currentContextFenceKey);
}

export function readContextFencedDraftText(
  state: ContextFencedComposerDraftState,
  currentContextFenceKey: string,
  destinationKey: string,
): string {
  if (state.contextFenceKey !== currentContextFenceKey) {
    return "";
  }
  return getScopedComposerDraft(state.drafts, destinationKey).text;
}

export function writeContextFencedDraftText(
  state: ContextFencedComposerDraftState,
  currentContextFenceKey: string,
  destinationKey: string,
  text: string,
): ContextFencedComposerDraftState {
  const aligned = reconcileContextFencedDrafts(state, currentContextFenceKey);
  return Object.freeze({
    contextFenceKey: aligned.contextFenceKey,
    drafts: setScopedComposerDraftText(aligned.drafts, destinationKey, text),
  });
}

export function clearContextFencedDraft(
  state: ContextFencedComposerDraftState,
  currentContextFenceKey: string,
  destinationKey: string,
): ContextFencedComposerDraftState {
  const aligned = reconcileContextFencedDrafts(state, currentContextFenceKey);
  return Object.freeze({
    contextFenceKey: aligned.contextFenceKey,
    drafts: clearScopedComposerDraft(aligned.drafts, destinationKey),
  });
}

export interface HostThreadLaunchDraft {
  readonly projectId: string | null;
  readonly useWorktree: boolean;
  readonly branch: string;
  readonly baseRef: string;
  readonly defaultBranch: string | null;
  readonly provider: string | null;
  readonly model: string | null;
  readonly runtimeMode: RuntimeMode;
  readonly prompt: string;
  readonly selectedRepoPaths: readonly string[];
}

export interface HostThreadLaunchValidation {
  readonly valid: boolean;
  readonly error: string | null;
  readonly resolvedBaseRef: string | null;
  readonly resolvedBranch: string | null;
}

const INVALID_BRANCH_CHARS_RE = /[\s~^:?*[\]\\]|\.\.|^\/|\/$|\/\/|@\{/;

export function validateHostThreadLaunchDraft(
  draft: HostThreadLaunchDraft,
): HostThreadLaunchValidation {
  if (!draft.projectId || !draft.projectId.trim()) {
    return Object.freeze({
      valid: false,
      error: "Select a project.",
      resolvedBaseRef: null,
      resolvedBranch: null,
    });
  }

  if (!draft.useWorktree) {
    return Object.freeze({
      valid: true,
      error: null,
      resolvedBaseRef: null,
      resolvedBranch: null,
    });
  }

  const resolvedBaseRef = draft.baseRef.trim() || draft.defaultBranch?.trim() || "";
  if (!resolvedBaseRef) {
    return Object.freeze({
      valid: false,
      error: "Base branch is required for a worktree.",
      resolvedBaseRef: null,
      resolvedBranch: null,
    });
  }

  const resolvedBranch = draft.branch.trim();
  if (resolvedBranch.length > 0 && INVALID_BRANCH_CHARS_RE.test(resolvedBranch)) {
    return Object.freeze({
      valid: false,
      error: "Branch name contains invalid git characters.",
      resolvedBaseRef,
      resolvedBranch: null,
    });
  }

  return Object.freeze({
    valid: true,
    error: null,
    resolvedBaseRef,
    resolvedBranch: resolvedBranch.length > 0 ? resolvedBranch : null,
  });
}
