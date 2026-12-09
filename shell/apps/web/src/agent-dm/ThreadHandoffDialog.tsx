import { MonitorUpIcon } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { defaultHandoffTarget } from "../../../../packages/upstream-orchestration/src/index.ts";
import {
  Button,
  Dialog,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  MiddleTruncate,
  PickerRowContent,
  Radio,
  RadioGroup,
  Select,
  SelectItem,
  SelectPopup,
  SelectTrigger,
  SelectValue,
  Spinner,
  StatusPill,
} from "../kit/index.ts";
import type { HandoffTargetHostOption } from "./thread-handoff-model.ts";

export interface ThreadHandoffDialogProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly options: readonly HandoffTargetHostOption[];
  readonly mode?: "agent" | "thread";
  readonly loading?: boolean;
  readonly submitting?: boolean;
  readonly error?: string | null;
  /** Opens Settings; receives the host's device ID when opened from a row's Verify action. */
  readonly onOpenPairing?: ((deviceId?: string) => void) | null;
  readonly onConfirm: (selection: {
    readonly option: HandoffTargetHostOption;
    readonly projectId: string | null;
  }) => void | Promise<void>;
}

export function ThreadHandoffDialog({
  open,
  onOpenChange,
  options,
  mode = "thread",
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

  const eligibleOptions = useMemo(() => options.filter((option) => option.eligible), [options]);
  const unavailableOptions = useMemo(() => options.filter((option) => !option.eligible), [options]);

  const effectiveProjectId = chosen?.projectId ?? (pickedProjectId || null);
  const selectedProjectChoice =
    chosen?.projectChoices.find((choice) => choice.projectId === pickedProjectId) ?? null;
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
          <DialogTitle>
            {mode === "agent" ? "Move agent to another computer" : "Continue on another machine"}
          </DialogTitle>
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
            <>
              {eligibleOptions.length > 0 ? (
                <RadioGroup
                  aria-label="Destination machine"
                  value={chosen?.deviceId ?? ""}
                  onValueChange={(value) => setPickedDeviceId(String(value))}
                >
                  {eligibleOptions.map((option) => (
                    <label
                      key={option.deviceId}
                      data-slot="agent-handoff-option"
                      data-handoff-device-id={option.deviceId}
                    >
                      <Radio className="mt-0.5" value={option.deviceId} disabled={submitting} />
                      <HandoffOptionBody option={option} />
                    </label>
                  ))}
                </RadioGroup>
              ) : null}
              {unavailableOptions.length > 0 ? (
                <details
                  data-slot="agent-handoff-unavailable"
                  open={eligibleOptions.length === 0 ? true : undefined}
                >
                  <summary data-slot="agent-handoff-unavailable-summary">
                    {unavailableOptions.length} unavailable
                  </summary>
                  <ul data-slot="agent-handoff-unavailable-list">
                    {unavailableOptions.map((option) => (
                      <li
                        key={option.deviceId}
                        data-slot="agent-handoff-option"
                        data-handoff-device-id={option.deviceId}
                        data-unavailable=""
                      >
                        <HandoffOptionBody option={option} />
                        {option.presence.action === "verify" && onOpenPairing ? (
                          <Button
                            tone="secondary"
                            size="xs"
                            type="button"
                            data-handoff-verify={option.deviceId}
                            onClick={() => {
                              onOpenChange(false);
                              onOpenPairing(option.deviceId);
                            }}
                          >
                            Verify
                          </Button>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                </details>
              ) : null}
            </>
          )}

          {chosen && chosen.projectSelectionRequired && chosen.projectChoices.length > 0 ? (
            <div data-slot="agent-handoff-project-picker">
              <span data-slot="agent-handoff-project-label">
                Project on {chosen.label}
              </span>
              <Select
                value={pickedProjectId}
                disabled={submitting}
                onValueChange={(next) => {
                  if (next) setPickedProjectId(next);
                }}
              >
                <SelectTrigger
                  aria-label={`Project on ${chosen.label}`}
                  size="sm"
                  data-slot="agent-handoff-project-select"
                >
                  <SelectValue>
                    {selectedProjectChoice
                      ? selectedProjectChoice.workspaceRoot
                        ? `${selectedProjectChoice.title} (${selectedProjectChoice.workspaceRoot})`
                        : selectedProjectChoice.title
                      : "Select project…"}
                  </SelectValue>
                </SelectTrigger>
                <SelectPopup>
                  {chosen.projectChoices.map((choice) => (
                    <SelectItem key={choice.projectId} value={choice.projectId}>
                      <PickerRowContent
                        title={choice.title}
                        description={
                          choice.workspaceRoot ? (
                            <span className="text-xs text-muted-foreground">
                              <MiddleTruncate value={choice.workspaceRoot} />
                            </span>
                          ) : undefined
                        }
                      />
                    </SelectItem>
                  ))}
                </SelectPopup>
              </Select>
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
                ? mode === "agent"
                  ? `Move to ${chosen.label}`
                  : `Continue on ${chosen.label}`
                : mode === "agent"
                  ? "Move agent"
                  : "Continue on machine"}
          </Button>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}

function HandoffOptionBody({ option }: { readonly option: HandoffTargetHostOption }) {
  const stateWord = option.eligible ? option.presence.label : (option.reason ?? option.presence.label);
  return (
    <span data-slot="agent-handoff-option-body">
      <span data-slot="agent-handoff-option-head">
        <MonitorUpIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
        <span data-slot="agent-handoff-option-label" className="min-w-0 flex-1">
          <MiddleTruncate value={option.label} />
        </span>
        <StatusPill tone={option.eligible ? option.presence.tone : "idle"} data-host-presence={option.presence.kind}>
          {option.reason === "Host offline" ? option.presence.label : stateWord}
        </StatusPill>
      </span>
      {option.meta ? <span data-slot="agent-handoff-option-meta">{option.meta}</span> : null}
    </span>
  );
}
