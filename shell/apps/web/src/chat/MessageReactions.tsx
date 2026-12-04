import { SmilePlusIcon } from "lucide-react";
import { useEffect, useRef, type KeyboardEvent, type ReactElement } from "react";
import type { SignalReactionActor, SignalReactionGroup } from "../../../../packages/contracts/src/index.ts";
import {
  REACTION_PICKER_EMOJIS,
  formatReactionActors,
  hasViewerReacted,
  reactionEmojiLabel,
  reactionPickerMove,
  reactionPillAriaLabel,
  type ReactionToggleResult,
} from "../../../../packages/runtime/src/index.ts";
import {
  Button,
  Popover,
  PopoverPopup,
  PopoverTrigger,
  Tooltip,
  TooltipPopup,
  TooltipTrigger,
} from "../kit/index.ts";

export type ToggleReactionHandler = (signalId: string, emoji: string) => Promise<ReactionToggleResult>;

export interface ReactionPickerProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly align?: "start" | "end";
  readonly reactedEmojis: ReadonlySet<string>;
  readonly onSelect: (emoji: string) => void;
  readonly trigger: ReactElement;
  readonly tooltipLabel?: string;
}

/**
 * Compact popover grid of the curated protocol reactions, keyboard-navigable with arrow keys,
 * Home/End, Enter/Space, and Escape (returning focus to the opener).
 */
export function ReactionPickerPopover({
  open,
  onOpenChange,
  align = "end",
  reactedEmojis,
  onSelect,
  trigger,
  tooltipLabel = "Add reaction",
}: ReactionPickerProps) {
  const gridRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const id = window.requestAnimationFrame(() => {
      const first = gridRef.current?.querySelector<HTMLButtonElement>('[data-slot="reaction-option"]');
      first?.focus();
    });
    return () => window.cancelAnimationFrame(id);
  }, [open]);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const grid = gridRef.current;
    if (!grid) return;
    const buttons = [...grid.querySelectorAll<HTMLButtonElement>('[data-slot="reaction-option"]')];
    const current = buttons.indexOf(document.activeElement as HTMLButtonElement);
    if (current < 0) return;
    const columns = window.matchMedia?.("(pointer: coarse)").matches ? 4 : 6;
    const next = reactionPickerMove(event.key, current, buttons.length, columns);
    if (next === null) return;
    event.preventDefault();
    buttons[next]?.focus();
  };

  return (
    <Popover open={open} onOpenChange={onOpenChange}>
      <Tooltip disabled={open}>
        <TooltipTrigger render={<PopoverTrigger render={trigger} />} />
        <TooltipPopup>{tooltipLabel}</TooltipPopup>
      </Tooltip>
      <PopoverPopup
        padding="none"
        side="top"
        align={align}
        sideOffset={6}
        touchBackdrop
        aria-label="Choose a reaction"
      >
        <div
          ref={gridRef}
          role="group"
          aria-label="Choose a reaction"
          data-slot="reaction-picker"
          onKeyDown={onKeyDown}
        >
          {REACTION_PICKER_EMOJIS.map((emoji) => {
            const reacted = reactedEmojis.has(emoji);
            const label = reactionEmojiLabel(emoji);
            return (
              <button
                key={emoji}
                type="button"
                data-slot="reaction-option"
                aria-pressed={reacted}
                aria-label={`${emoji} ${label}${reacted ? " (remove)" : ""}`}
                onClick={() => {
                  onOpenChange(false);
                  onSelect(emoji);
                }}
              >
                <span aria-hidden="true">{emoji}</span>
              </button>
            );
          })}
        </div>
      </PopoverPopup>
    </Popover>
  );
}

export interface MessageReactionBarProps {
  readonly reactions: readonly SignalReactionGroup[];
  readonly viewerUserId: string | null;
  readonly nameOf: (actor: SignalReactionActor) => string;
  readonly onToggle: (emoji: string) => void;
  readonly pickerOpen: boolean;
  readonly onPickerOpenChange: (open: boolean) => void;
  readonly reactedEmojis: ReadonlySet<string>;
  readonly error: string | null;
}

/**
 * Quiet inline reaction strip below a message body/attachments and above its thread line.
 * Renders only when a message has reactions or an inline reaction refusal to show.
 */
export function MessageReactionBar({
  reactions,
  viewerUserId,
  nameOf,
  onToggle,
  pickerOpen,
  onPickerOpenChange,
  reactedEmojis,
  error,
}: MessageReactionBarProps) {
  if (reactions.length === 0 && !error) return null;

  return (
    <div data-slot="reaction-area">
      {reactions.length > 0 ? (
        <div data-slot="reaction-bar" role="group" aria-label="Reactions">
          {reactions.map((group) => {
            const mine = hasViewerReacted(group, viewerUserId);
            const actors = formatReactionActors(group, viewerUserId, nameOf);
            const ariaLabel = reactionPillAriaLabel(group, actors, mine);
            return (
              <Tooltip key={group.emoji}>
                <TooltipTrigger
                  render={
                    <button
                      type="button"
                      data-slot="reaction-pill"
                      data-reacted={mine ? "" : undefined}
                      aria-pressed={mine}
                      aria-label={ariaLabel}
                      onClick={() => onToggle(group.emoji)}
                    />
                  }
                >
                  <span data-slot="reaction-emoji" aria-hidden="true">
                    {group.emoji}
                  </span>
                  <span data-slot="reaction-count" aria-hidden="true">
                    {group.count}
                  </span>
                </TooltipTrigger>
                <TooltipPopup>{actors || `${group.count}`}</TooltipPopup>
              </Tooltip>
            );
          })}
          <ReactionPickerPopover
            open={pickerOpen}
            onOpenChange={onPickerOpenChange}
            align="start"
            reactedEmojis={reactedEmojis}
            onSelect={onToggle}
            trigger={
              <button
                type="button"
                data-slot="reaction-add"
                aria-label="Add reaction"
              >
                <SmilePlusIcon className="size-3.5" aria-hidden="true" />
              </button>
            }
          />
        </div>
      ) : null}
      {error ? (
        <p role="alert" data-slot="reaction-error">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export interface ActionReactionButtonProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly reactedEmojis: ReadonlySet<string>;
  readonly onSelect: (emoji: string) => void;
}

/** Hover/focus action-bar trigger inside `[data-slot="message-actions"]`. */
export function ActionReactionButton({
  open,
  onOpenChange,
  reactedEmojis,
  onSelect,
}: ActionReactionButtonProps) {
  return (
    <ReactionPickerPopover
      open={open}
      onOpenChange={onOpenChange}
      align="end"
      reactedEmojis={reactedEmojis}
      onSelect={onSelect}
      trigger={
        <Button tone="quiet" size="xs" iconOnly aria-label="Add reaction">
          <SmilePlusIcon />
        </Button>
      }
    />
  );
}
