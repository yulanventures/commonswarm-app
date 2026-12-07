import { AlertTriangleIcon, ArrowUpRightIcon, Loader2Icon, MonitorUpIcon, XIcon } from "lucide-react";
import type { ThreadHandoffClientState } from "../../../../packages/upstream-orchestration/src/index.ts";
import { Button } from "../kit/index.ts";
import { sanitizeDisplayText } from "./model.ts";

export interface ThreadHandoffBannerProps {
  readonly handoff: ThreadHandoffClientState;
  readonly warning?: string | null;
  readonly onOpenTarget?: ((target: { readonly deviceId: string; readonly threadId: string }) => void | Promise<void>) | null;
  readonly onRetry?: (() => void) | null;
  readonly onDismiss?: (() => void) | null;
}

function stageLabel(stage: "packing" | "transferring" | "applying"): string {
  switch (stage) {
    case "packing":
      return "Packing branch and uncommitted changes…";
    case "transferring":
      return "Encrypting and transferring over relay…";
    case "applying":
      return "Restoring worktree on target machine…";
  }
}

export function ThreadHandoffBanner({
  handoff,
  warning = null,
  onOpenTarget = null,
  onRetry = null,
  onDismiss = null,
}: ThreadHandoffBannerProps) {
  if (handoff.state === "idle") return null;

  if (handoff.state === "departing") {
    return (
      <div role="status" data-slot="agent-handoff-banner" data-handoff-state="departing">
        <div data-slot="agent-handoff-banner-main">
          <Loader2Icon className="size-3.5 shrink-0 animate-spin text-working" aria-hidden="true" />
          <span data-slot="agent-handoff-banner-title">
            Moving to {sanitizeDisplayText(handoff.targetLabel)}…
          </span>
          <span data-slot="agent-handoff-banner-detail">{stageLabel(handoff.stage)}</span>
        </div>
      </div>
    );
  }

  if (handoff.state === "departed") {
    return (
      <div role="status" data-slot="agent-handoff-banner" data-handoff-state="departed">
        <div data-slot="agent-handoff-banner-main">
          <MonitorUpIcon className="size-3.5 shrink-0 text-working" aria-hidden="true" />
          <span data-slot="agent-handoff-banner-title">
            Continues on {sanitizeDisplayText(handoff.targetLabel)}
          </span>
          <span data-slot="agent-handoff-banner-detail">
            {warning ? sanitizeDisplayText(warning) : "Read-only here."}
          </span>
        </div>
        {onOpenTarget ? (
          <div data-slot="agent-handoff-banner-actions">
            <Button
              tone="secondary"
              size="xs"
              type="button"
              data-handoff-open-target=""
              onClick={() =>
                void onOpenTarget({
                  deviceId: handoff.targetDeviceId,
                  threadId: handoff.targetThreadId,
                })
              }
            >
              <span>Open on {sanitizeDisplayText(handoff.targetLabel)}</span>
              <ArrowUpRightIcon className="size-3" aria-hidden="true" />
            </Button>
          </div>
        ) : null}
      </div>
    );
  }

  return (
    <div role="alert" data-slot="agent-handoff-banner" data-handoff-state="failed">
      <div data-slot="agent-handoff-banner-main">
        <AlertTriangleIcon className="size-3.5 shrink-0 text-needs-you" aria-hidden="true" />
        <span data-slot="agent-handoff-banner-title">
          Could not move to {sanitizeDisplayText(handoff.targetLabel)}
        </span>
        <span data-slot="agent-handoff-banner-detail">
          {sanitizeDisplayText(handoff.lastError)}
        </span>
      </div>
      <div data-slot="agent-handoff-banner-actions">
        {onRetry ? (
          <Button
            tone="secondary"
            size="xs"
            type="button"
            data-handoff-retry=""
            onClick={onRetry}
          >
            Try again
          </Button>
        ) : null}
        {onDismiss ? (
          <Button
            tone="quiet"
            size="xs"
            iconOnly
            type="button"
            aria-label="Dismiss move error"
            data-handoff-dismiss=""
            onClick={onDismiss}
          >
            <XIcon className="size-3.5" aria-hidden="true" />
          </Button>
        ) : null}
      </div>
    </div>
  );
}
