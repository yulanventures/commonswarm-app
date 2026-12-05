// Adapted from the pinned MIT source at 31d0c2fb. See THIRD_PARTY_NOTICES.md.
import type { ReactNode } from "react";

export function DiffPanelShell({ header, children }: { header: ReactNode; children: ReactNode }) {
  return (
    <div className="flex h-full min-w-0 w-full flex-col bg-background">
      <div className="@container/diff-header flex h-10 min-h-10 shrink-0 items-center justify-between gap-2 border-b border-border/60 px-2" data-surface-subheader>
        {header}
      </div>
      {children}
    </div>
  );
}
