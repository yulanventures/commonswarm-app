import type {
  AtomCommand,
  AtomCommandOptions,
  AtomCommandResult,
} from "@stock/client-runtime/state/runtime";
import {
  AuthOrchestrationOperateScope,
  EnvironmentAuthorizationError,
  type EnvironmentId,
  type ThreadId,
} from "@stock/contracts";
import * as Cause from "effect/Cause";
import { AsyncResult } from "effect/reactivity";

import {
  threadTriagePermitted,
  useOrchestrationCommand as stockUseOrchestrationCommand,
} from "~upstream/state/use-orchestration-command";
import { readEnvironmentScope } from "~upstream/state/session";
import { threadEnvironment } from "~upstream/state/threads";
import {
  captureCurrentThreadRenameScope,
  isCommonSwarmThreadRenameRequired,
  isSameThreadMenuScope,
  renameCommonSwarmBoundThread,
  StaleRenameScopeError,
  type CommonSwarmThreadRenameResult,
} from "../lib/stock-sidebar-bridge";

export * from "~upstream/state/use-orchestration-command";
export { threadTriagePermitted };

function hasLiveOperateGrant(environmentId: EnvironmentId): boolean {
  return readEnvironmentScope(environmentId, AuthOrchestrationOperateScope);
}

interface ThreadMetadataTitleInput {
  readonly threadId?: ThreadId;
  readonly title?: unknown;
}

/**
 * Wraps upstream `useOrchestrationCommand` so title updates on bound primary agent threads
 * rename the cloud agent principal first (`rename_agent`). A cloud refusal fails closed and
 * never dispatches `thread.metadata.update` to the engine; a mid-flight scope change interrupts
 * before touching the engine.
 */
export function useOrchestrationCommand<W extends { readonly environmentId: EnvironmentId }, A, E>(
  command: AtomCommand<W, A, E>,
  options?: string | AtomCommandOptions,
  permitted: (environmentId: EnvironmentId) => boolean = hasLiveOperateGrant,
): (value: W) => Promise<AtomCommandResult<A, E | EnvironmentAuthorizationError>> {
  const stockRun = stockUseOrchestrationCommand(command, options, permitted);
  if ((command as unknown) !== (threadEnvironment.updateMetadata as unknown)) {
    return stockRun;
  }

  return async (value: W): Promise<AtomCommandResult<A, E | EnvironmentAuthorizationError>> => {
    const rawInput = (value as { readonly input?: ThreadMetadataTitleInput }).input;
    if (!rawInput || typeof rawInput.title !== "string" || typeof rawInput.threadId !== "string") {
      return stockRun(value);
    }

    // Check engine operate permission before touching cloud identity.
    if (!permitted(value.environmentId)) {
      return stockRun(value);
    }

    const threadRef = {
      environmentId: value.environmentId,
      threadId: rawInput.threadId,
    };

    const trimmed = rawInput.title.trim();
    if (!trimmed) {
      return AsyncResult.failure(Cause.die(new Error("Agent name cannot be empty.")));
    }

    const openingScope = captureCurrentThreadRenameScope();
    if (openingScope === null) {
      if (isCommonSwarmThreadRenameRequired()) {
        return AsyncResult.failure(
          Cause.die(new Error("Sign in to rename this agent.")),
        );
      }
      return stockRun(value);
    }

    let renameResult: CommonSwarmThreadRenameResult;
    try {
      renameResult = await renameCommonSwarmBoundThread(threadRef, trimmed, openingScope);
    } catch (error) {
      if (error instanceof StaleRenameScopeError) {
        return AsyncResult.failure(Cause.interrupt());
      }
      const err = error instanceof Error ? error : new Error(String(error));
      return AsyncResult.failure(Cause.die(err));
    }

    // Re-check opening scope and live operate permission after cloud rename resolves.
    if (!isSameThreadMenuScope(openingScope, captureCurrentThreadRenameScope())) {
      return AsyncResult.failure(Cause.interrupt());
    }
    if (!permitted(value.environmentId)) {
      return stockRun(value);
    }

    if (renameResult.kind === "passthrough_subagent") {
      return stockRun(value);
    }

    const nextValue = {
      ...value,
      input: {
        ...rawInput,
        title: renameResult.name,
      },
    } as W;
    return stockRun(nextValue);
  };
}
