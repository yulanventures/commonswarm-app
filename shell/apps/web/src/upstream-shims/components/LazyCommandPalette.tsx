import { lazy, Suspense, useRef, type ReactNode } from "react";

import { useCommandPaletteMount, useCommandPaletteStore } from "~/commandPaletteStore";
import { ComposerHandleContext, type ChatComposerHandle } from "~/composerHandleContext";

const FullCommandPalette = lazy(() =>
  import("~/components/CommandPalette").then((m) => ({ default: m.CommandPalette })),
);

/**
 * Defers downloading the heavy CommandPalette graph (including content search / syntax /
 * issue & PR pickers) until the user actually opens the palette for the first time.
 */
export function LazyCommandPalette({ children }: { readonly children: ReactNode }) {
  useCommandPaletteMount();
  const open = useCommandPaletteStore((state) => state.open);
  const activatedRef = useRef(false);
  if (open) activatedRef.current = true;
  const composerHandleRef = useRef<ChatComposerHandle | null>(null);

  if (activatedRef.current) {
    return (
      <Suspense
        fallback={
          <ComposerHandleContext value={composerHandleRef}>
            <div className="contents">{children}</div>
          </ComposerHandleContext>
        }
      >
        <FullCommandPalette>{children}</FullCommandPalette>
      </Suspense>
    );
  }

  return (
    <ComposerHandleContext value={composerHandleRef}>
      <div className="contents">{children}</div>
    </ComposerHandleContext>
  );
}
