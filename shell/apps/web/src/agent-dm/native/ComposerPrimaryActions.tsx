import { cn, isMacPlatform, Spinner, SharedTooltipTrigger, Tooltip, TooltipTrigger, TooltipPopup } from "../../kit/index.ts";
import { memo, useEffect, useState, type MouseEventHandler, type PointerEventHandler } from "react";
import { CornerUpRightIcon, ListPlusIcon } from "lucide-react";
import { useGT } from "gt-react";
import { useShortcutModifierState } from "./shortcutModifierState.ts";
import { resolveComposerDispatchMode } from "./composer-dispatch.ts";

const STOP_PENDING_MAX_MS = 10_000;
// The action that takes Stop's place ignores clicks this long, so repeat Stop clicks can't resume.
const STOP_LANDED_CLICK_GUARD_MS = 500;

const preventPointerFocus: PointerEventHandler<HTMLElement> = (event) => {
  event.preventDefault();
};

type StopPhase = "pending" | "timedOut" | "landed" | null;

function useStopPhase(input: {
  runId: string | null;
  canInterrupt: boolean;
  canOperateThread: boolean;
}) {
  const { runId, canInterrupt, canOperateThread } = input;
  const [stopPhase, setStopPhase] = useState<StopPhase>(null);
  const [stopRunId, setStopRunId] = useState(runId);
  if (runId !== null && stopRunId !== runId) {
    setStopRunId(runId);
    setStopPhase(null);
  } else if (canOperateThread) {
    // Losing permission also clears canInterrupt; it does not acknowledge the stop.
    if ((stopPhase === "pending" || stopPhase === "timedOut") && !canInterrupt)
      setStopPhase("landed");
    else if (stopPhase === "landed" && canInterrupt) setStopPhase(null);
  }
  useEffect(() => {
    if (stopPhase === "pending") {
      const timeout = setTimeout(() => setStopPhase("timedOut"), STOP_PENDING_MAX_MS);
      return () => clearTimeout(timeout);
    }
    if (stopPhase === "landed") {
      const timeout = setTimeout(() => setStopPhase(null), STOP_LANDED_CLICK_GUARD_MS);
      return () => clearTimeout(timeout);
    }
  }, [stopPhase]);
  return [stopPhase, setStopPhase] as const;
}

function StopGenerationButton({
  stopPhase,
  canOperateThread,
  insidePendingAction,
  preserveComposerFocusOnPointerDown,
  onStopRequested,
  onInterrupt,
}: {
  stopPhase: StopPhase;
  canOperateThread: boolean;
  insidePendingAction: boolean;
  preserveComposerFocusOnPointerDown: boolean;
  onStopRequested: () => void;
  onInterrupt: () => void;
}) {
  const gt = useGT();
  const isStopDisabled = stopPhase === "pending";
  return (
    <SharedTooltipTrigger
      render={
        <button
          type="button"
          className={cn(
            "flex shrink-0 cursor-pointer items-center justify-center rounded-full bg-destructive/90 text-white shadow-xs shadow-destructive/24 inset-shadow-control-highlight transition-colors duration-150 hover:bg-destructive active:inset-shadow-control-pressed active:shadow-none disabled:cursor-default disabled:opacity-64 disabled:hover:bg-destructive/90 [&_svg]:pointer-events-none",
            insidePendingAction ? "size-8 sm:size-7" : "size-8 sm:h-8 sm:w-8",
          )}
          onPointerDown={preserveComposerFocusOnPointerDown ? preventPointerFocus : undefined}
          disabled={!canOperateThread || isStopDisabled}
          onClick={() => {
            if (!canOperateThread || isStopDisabled) return;
            onStopRequested();
            onInterrupt();
          }}
          aria-label={stopPhase === "pending" ? gt`Stopping` : gt`Stop generation`}
        />
      }
      label={
        stopPhase === "pending"
          ? gt`Stopping…`
          : gt({ context: "verb, stops the running agent" })`Interrupt`
      }
    >
      <svg width="12" height="12" viewBox="0 0 12 12" fill="currentColor" aria-hidden="true">
        <rect x="2" y="2" width="8" height="8" rx="1.5" />
      </svg>
    </SharedTooltipTrigger>
  );
}

export const ComposerPrimaryActions = memo(function ComposerPrimaryActions({
  canOperateThread, canInterrupt, canSteer, isRunning, runId, isSendBusy, hasSendableContent, offline,
  onSubmitMessage, onInterrupt,
}: {
  canOperateThread: boolean;
  canInterrupt: boolean;
  canSteer: boolean;
  isRunning: boolean;
  runId: string | null;
  isSendBusy: boolean;
  hasSendableContent: boolean;
  offline: boolean;
  onSubmitMessage: MouseEventHandler<HTMLButtonElement>;
  onInterrupt(): void;
}) {
  const gt = useGT();
  const [stopPhase, setStopPhase] = useStopPhase({ runId, canInterrupt, canOperateThread });
  const modifiers = useShortcutModifierState();
  const mac = isMacPlatform(navigator.platform);
  const isQueuing = resolveComposerDispatchMode({ running: isRunning, activeTurnDefault: "queue",
    alternateModifier: mac ? modifiers.metaKey : modifiers.ctrlKey, canSteer }) === "queue";
  const showStop = canInterrupt || stopPhase === "pending" || stopPhase === "timedOut";
  const stop = <StopGenerationButton stopPhase={stopPhase} canOperateThread={canOperateThread}
    insidePendingAction={false} preserveComposerFocusOnPointerDown onStopRequested={() => setStopPhase("pending")} onInterrupt={onInterrupt} />;
  if (showStop && !hasSendableContent) return stop;
  const submitLabel = offline || isQueuing ? gt`Queue message` : isRunning ? gt`Steer message` : gt`Submit message`;
  const submitTooltip = isRunning && canSteer ? `Click to queue, ${mac ? "⌘" : "Ctrl"}-click to steer` : submitLabel;
  const sendButton = (
    <button
      type="button"
      data-agent-send=""
      className={cn(
        "relative isolate flex h-9 w-9 items-center justify-center overflow-hidden rounded-full shadow-xs transition-all duration-150 enabled:cursor-pointer enabled:inset-shadow-control-highlight hover:scale-105 active:inset-shadow-control-pressed active:shadow-none disabled:pointer-events-none disabled:shadow-none disabled:hover:scale-100 sm:h-8 sm:w-8 [&_svg]:pointer-events-none",
        "bg-primary text-primary-foreground hover:bg-primary/90 disabled:bg-foreground/12 disabled:text-muted-foreground",
      )}
      onPointerDown={preventPointerFocus}
      onClick={(event) => {
        if (stopPhase === "landed") {
          event.preventDefault();
          return;
        }
        onSubmitMessage(event);
      }}
      disabled={isSendBusy || !canOperateThread || !hasSendableContent}
      aria-label={submitLabel}
      aria-busy={isSendBusy || undefined}
    >
      {isSendBusy ? (
        <Spinner size="sm" aria-hidden="true" />
      ) : isRunning && isQueuing ? (
        <ListPlusIcon className="size-4" aria-hidden="true" />
      ) : isRunning ? (
        <CornerUpRightIcon className="size-4" aria-hidden="true" />
      ) : (
        <svg width="14" height="14" viewBox="0 0 14 14" fill="none" aria-hidden="true">
          <path
            d="M7 11.5V2.5M7 2.5L3 6.5M7 2.5L11 6.5"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      )}
    </button>
  );

  const submit = (
    <Tooltip key="submit">
      <TooltipTrigger render={<span className="inline-flex" />}>{sendButton}</TooltipTrigger>
      <TooltipPopup>{submitTooltip}</TooltipPopup>
    </Tooltip>
  );
  return <>{submit}{stopPhase === "pending" || stopPhase === "timedOut" ? stop : null}</>;
});
