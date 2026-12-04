import { HashIcon, LockIcon } from "lucide-react";
import type { ArtifactScope } from "../../../../packages/contracts/src/index.ts";

export interface ScopeBadgeProps {
  readonly scope: ArtifactScope;
  readonly channelSlug: string | null;
  readonly isPrivate?: boolean;
}

/** Minimal provenance pill (`Workspace` vs `#channel`) using style.md tag tokens. */
export function ScopeBadge({ scope, channelSlug, isPrivate = false }: ScopeBadgeProps) {
  if (scope === "channel") {
    const slug = channelSlug ?? "channel";
    const Glyph = isPrivate ? LockIcon : HashIcon;
    return (
      <span
        data-slot="scope-badge"
        data-scope="channel"
        data-private={isPrivate ? "" : undefined}
      >
        <Glyph data-slot="scope-badge-icon" aria-hidden="true" />
        <span>{slug}</span>
      </span>
    );
  }
  return (
    <span data-slot="scope-badge" data-scope="workspace">
      Workspace
    </span>
  );
}
