import { lazy, Suspense, useRef, type ReactNode } from "react";

import { PaletteThreadDirectory } from "../lib/stock-sidebar-slots";
import type { SidebarThreadDirectory } from "../../shell/agent-threads.ts";
import { useCommandPaletteMount, useCommandPaletteStore } from "~/commandPaletteStore";
import { ComposerHandleContext, type ChatComposerHandle } from "~/composerHandleContext";

const FullCommandPalette = lazy(() =>
  import("~/components/CommandPalette").then((m) => ({ default: m.CommandPalette })),
);

/** Only the dialog loads on first use. The sidebar, composer and their
 * subscriptions stay mounted for the full lifetime of the workspace. */
export function LazyCommandPalette({ children, threads }: {
  readonly children: ReactNode;
  readonly threads: SidebarThreadDirectory;
}) {
  useCommandPaletteMount();
  const open = useCommandPaletteStore((state) => state.open);
  const composerHandleRef = useRef<ChatComposerHandle | null>(null);
  const activated = useRef(false);
  if (open) activated.current = true;
  return (
    <ComposerHandleContext value={composerHandleRef}>
      <div className="contents" inert={open}>{children}</div>
      {activated.current && (
        <Suspense fallback={null}>
          <PaletteThreadDirectory value={threads}>
            <FullCommandPalette>{null}</FullCommandPalette>
          </PaletteThreadDirectory>
        </Suspense>
      )}
    </ComposerHandleContext>
  );
}
