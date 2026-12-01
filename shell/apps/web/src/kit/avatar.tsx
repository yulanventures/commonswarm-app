import { formatGraphemeMonogram, splitGraphemes } from "../../../../packages/contracts/src/index.ts";
import { cn } from "~/lib/utils";

/** style.md semantic avatar palette. */
export const AVATAR_HUES = ["purple", "green", "blue", "amber", "slate-blue", "plum"] as const;
export type AvatarHue = (typeof AVATAR_HUES)[number];

/** Stable hue for an id, so a person or agent keeps one colour everywhere. */
export function avatarHueFor(id: string): AvatarHue {
  let hash = 0;
  for (let i = 0; i < id.length; i += 1) hash = (hash * 31 + id.charCodeAt(i)) >>> 0;
  return AVATAR_HUES[hash % AVATAR_HUES.length]!;
}

export type AvatarSize = "xs" | "sm" | "md" | "lg";
export type AvatarStatus = "working" | "needs-you" | "offline";

const SIZE: Record<AvatarSize, string> = {
  xs: "size-[18px] text-3xs",
  sm: "size-6 text-2xs",
  md: "size-7 text-2xs",
  lg: "size-9 text-xs",
};

export interface AvatarProps {
  /** Stable identity used for the colour. */
  readonly id: string;
  readonly name: string;
  readonly size?: AvatarSize;
  /** People are round. Agents and workspaces are tiles, so the two never read as the same kind. */
  readonly shape?: "round" | "tile";
  readonly status?: AvatarStatus;
  readonly className?: string;
}

export function Avatar({ id, name, size = "sm", shape = "round", status, className }: AvatarProps) {
  return (
    <span
      data-slot="avatar"
      data-hue={avatarHueFor(id)}
      data-shape={shape}
      aria-hidden="true"
      className={cn(
        "relative inline-flex shrink-0 select-none items-center justify-center font-semibold",
        shape === "round" ? "rounded-full" : size === "lg" ? "rounded-panel" : "rounded-tag",
        SIZE[size],
        className,
      )}
    >
      {size === "xs" ? (splitGraphemes(formatGraphemeMonogram(name))[0] ?? "?") : formatGraphemeMonogram(name)}
      {status ? <span data-slot="presence" data-status={status} /> : null}
    </span>
  );
}
