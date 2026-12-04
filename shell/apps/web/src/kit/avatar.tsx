import { formatGraphemeMonogram, splitGraphemes } from "../../../../packages/contracts/src/index.ts";
import type { AgentStatusIndicator, AgentStatusTone } from "../../../../packages/runtime/src/index.ts";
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
export type AvatarStatus = AgentStatusTone;
export type AvatarCutout = "sidebar" | "ground" | "raised";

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
  /** Live status indicator (or simple status tone) carried on the corner of the avatar. */
  readonly status?: AvatarStatus | AgentStatusIndicator | null;
  /** Surface behind this avatar so the presence cutout blends seamlessly. */
  readonly cutout?: AvatarCutout;
  readonly className?: string;
}

export function Avatar({ id, name, size = "sm", shape = "round", status, cutout = "sidebar", className }: AvatarProps) {
  const presence =
    status == null
      ? null
      : typeof status === "string"
        ? { tone: status, shape: status === "offline" ? ("ring" as const) : ("dot" as const), pulse: false }
        : { tone: status.tone, shape: status.shape, pulse: status.pulse };
  return (
    <span
      data-slot="avatar"
      data-hue={avatarHueFor(id)}
      data-shape={shape}
      data-size={size}
      aria-hidden="true"
      className={cn(
        "relative inline-flex shrink-0 select-none items-center justify-center font-semibold",
        shape === "round" ? "rounded-full" : size === "lg" ? "rounded-panel" : "rounded-tag",
        SIZE[size],
        className,
      )}
    >
      {size === "xs" ? (splitGraphemes(formatGraphemeMonogram(name))[0] ?? "?") : formatGraphemesFallback(name)}
      {presence ? (
        <span
          data-slot="presence"
          data-status={presence.tone}
          data-shape={presence.shape}
          data-cutout={cutout}
          data-pulse={presence.pulse ? "" : undefined}
        />
      ) : null}
    </span>
  );
}

function formatGraphemesFallback(name: string): string {
  return formatGraphemeMonogram(name);
}
