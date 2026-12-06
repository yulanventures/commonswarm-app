import { MonitorUpIcon } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { defaultHandoffTarget } from "../../../../packages/upstream-orchestration/src/index.ts";
import {
  Button,
  Dialog,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  Radio,
  RadioGroup,
  Spinner,
  StatusPill,
} from "../kit/index.ts";
import type { HandoffTargetHostOption } from "./thread-handoff-model.ts";

export interface ThreadHandoffDialogProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly options: readonly HandoffTargetHostOption[];
  readonly loading?: boolean;
  readonly submitting?: boolean;
  readonly error?: string | null;
  readonly onOpenPairing?: (() => void) | null;
  readonly onConfirm: (selection: {
    readonly option: HandoffTargetHostOption;
    readonly projectId: string | null;
  }) => void | Promise<void>;
}

export function ThreadHandoffDialog({
  open,
  onOpenChange,
  options,
  loading = false,
  submitting = false,
  error = null,
  onOpenPairing = null,
  onConfirm,
}: ThreadHandoffDialogProps) {
  const [pickedDeviceId, setPickedDeviceId] = useState<string | null>(null);
  const [pickedProjectId, setPickedProjectId] = useState<string>("");

  useEffect(() => {
    if (!open) return;
    setPickedDeviceId(null);
    setPickedProjectId("");
  }, [open]);

  const chosen = useMemo(
    () => defaultHandoffTarget(options, pickedDeviceId),
    [options, pickedDeviceId],
  );

  useEffect(() => {
    if (!chosen) {
      setPickedProjectId("");
      return;
    }
    if (chosen.projectId) {
      setPickedProjectId(chosen.projectId);
      return;
    }
    if (chosen.projectChoices.length > 0) {
      setPickedProjectId((prev) =>
        chosen.projectChoices.some((choice) => choice.projectId === prev)
          ? prev
          : (chosen.projectChoices[0]?.projectId ?? ""),
      );
    } else {
      setPickedProjectId("");
    }
  }, [chosen]);

  const effectiveProjectId = chosen?.projectId ?? (pickedProjectId || null);
  const canSubmit =
    !submitting &&
    !loading &&
    chosen !== undefined &&
    chosen.eligible &&
    (!chosen.projectSelectionRequired || Boolean(effectiveProjectId));

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogPopup className="max-w-lg" data-thread-handoff-dialog="">
        <DialogHeader>
          <DialogTitle>Continue on another machine</DialogTitle>
          <DialogDescription>
            Moves conversation, unpushed commits, and uncommitted changes over E2EE relay.
          </DialogDescription>
        </DialogHeader>

        <DialogPanel>
          {loading ? (
            <p className="flex items-center gap-2 text-ink-muted text-sm">
              <Spinner size="sm" />
              <span>Checking paired machines…</span>
            </p>
          ) : options.length === 0 ? (
            <div data-slot="agent-handoff-empty">
              <p className="text-ink-muted text-sm">No other paired machines in this workspace.</p>
              {onOpenPairing ? (
                <Button
                  tone="secondary"
                  size="xs"
                  type="button"
                  onClick={() => {
                    onOpenChange(false);
                    onOpenPairing();
                  }}
                >
                  Pair a machine
                </Button>
              ) : null}
            </div>
          ) : (
            <RadioGroup
              aria-label="Destination machine"
              value={chosen?.deviceId ?? ""}
              onValueChange={(value) => setPickedDeviceId(String(value))}
            >
              {options.map((option) => (
                <label
                  key={option.deviceId}
                  data-slot="agent-handoff-option"
                  data-handoff-device-id={option.deviceId}
                  data-disabled={!option.eligible ? "" : undefined}
                >
                  <Radio
                    className="mt-0.5"
                    value={option.deviceId}
                    disabled={!option.eligible || submitting}
                  />
                  <span data-slot="agent-handoff-option-body">
                    <span data-slot="agent-handoff-option-head">
                      <MonitorUpIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
                      <span data-slot="agent-handoff-option-label">{option.label}</span>
                      <StatusPill tone={option.online ? "working" : "idle"}>
                        {option.online ? "Online" : "Offline"}
                      </StatusPill>
                    </span>
                    {option.sasFingerprint ? (
                      <span data-slot="agent-handoff-option-meta">{option.sasFingerprint}</span>
                    ) : null}
                    {option.reason ? (
                      <span data-slot="agent-handoff-option-reason">{option.reason}</span>
                    ) : null}
                  </span>
                </label>
              ))}
            </RadioGroup>
          )}

          {chosen && chosen.projectSelectionRequired && chosen.projectChoices.length > 0 ? (
            <div data-slot="agent-handoff-project-picker">
              <label htmlFor="cs-handoff-project-select" data-slot="agent-handoff-project-label">
                Project on {chosen.label}
              </label>
              <select
                id="cs-handoff-project-select"
                data-slot="agent-handoff-project-select"
                value={pickedProjectId}
                disabled={submitting}
                onChange={(event) => setPickedProjectId(event.currentTarget.value)}
              >
                {chosen.projectChoices.map((choice) => (
                  <option key={choice.projectId} value={choice.projectId}>
                    {choice.workspaceRoot ? `${choice.title} (${choice.workspaceRoot})` : choice.title}
                  </option>
                ))}
              </select>
            </div>
          ) : null}

          {error ? (
            <p role="alert" data-slot="agent-request-error">
              {error}
            </p>
          ) : null}
        </DialogPanel>

        <DialogFooter>
          <Button
            tone="quiet"
            size="sm"
            type="button"
            disabled={submitting}
            onClick={() => onOpenChange(false)}
          >
            Cancel
          </Button>
          <Button
            tone="primary"
            size="sm"
            type="button"
            disabled={!canSubmit}
            data-thread-handoff-confirm=""
            onClick={() => {
              if (!chosen || !canSubmit) return;
              void onConfirm({ option: chosen, projectId: effectiveProjectId });
            }}
          >
            {submitting
              ? "Moving…"
              : chosen
                ? `Continue on ${chosen.label}`
                : "Continue on machine"}
          </Button>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
