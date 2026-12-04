import {
  type CSSProperties,
  type KeyboardEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useResizeDrag } from "../../upstream/src/hooks/useResizeDrag.ts";
import {
  DETAIL_PANE_DESKTOP_BREAKPOINT,
  clampDetailPaneWidth,
  clearDetailPaneWidth,
  detailPaneBounds,
  keyedDetailPaneWidth,
  readDetailPaneWidth,
  resolveDetailPaneConfig,
  storeDetailPaneWidth,
  type DetailPaneBounds,
} from "./detail-pane-width.ts";

export type DetailPaneMobileMode = "overlay" | "hide" | "stack";

export interface DetailPaneProps {
  /** Account-independent localStorage key for persisting the dragged width. */
  readonly storageKey: string;
  /** Accessible name for the right-hand `<aside>` landmark. */
  readonly "aria-label": string;
  /** Accessible name for the vertical `role="separator"` resize handle. */
  readonly resizeLabel: string;
  /** Default desktop width in CSS pixels (resets to this on double-click). Defaults to 300. */
  readonly defaultWidth?: number;
  /** Minimum desktop width in CSS pixels. Defaults to 300. */
  readonly minWidth?: number;
  /** Maximum desktop width in CSS pixels. Defaults to 720. */
  readonly maxWidth?: number;
  /** Minimum width preserved for the center-stage sibling. Defaults to 360. */
  readonly siblingMinWidth?: number;
  /** Width delta per ArrowLeft/ArrowRight press. Defaults to 16. */
  readonly step?: number;
  /** View-specific `data-slot` attribute on the `<aside>` element. Defaults to `"detail-pane"`. */
  readonly slot?: string;
  /** View-specific `data-slot` attribute on the resize handle. Defaults to `"detail-pane-resize"`. */
  readonly resizeSlot?: string;
  /** Behavior below 900px: `"overlay"` (full-stage phone sheet), `"hide"`, or `"stack"`. */
  readonly mobileMode?: DetailPaneMobileMode;
  readonly className?: string;
  readonly children: ReactNode;
}

function isNarrowViewport(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
  return window.matchMedia(`(max-width: ${DETAIL_PANE_DESKTOP_BREAKPOINT - 1}px)`).matches;
}

/**
 * Shared style.md-aligned resizable 3rd-column detail/inspector pane.
 *
 * On desktop (>= 900px), its left hairline drags smoothly via pointer capture, steps via
 * `ArrowLeft`/`ArrowRight`/`Home`/`End`, clamps responsively so the center stage never crushes,
 * persists validated widths to `localStorage`, and resets to `defaultWidth` on double-click.
 * On narrow phone viewports (< 900px), dragging is disabled and the pane adapts per `mobileMode`.
 */
export function DetailPane({
  storageKey,
  "aria-label": ariaLabel,
  resizeLabel,
  defaultWidth,
  minWidth,
  maxWidth,
  siblingMinWidth,
  step,
  slot = "detail-pane",
  resizeSlot = "detail-pane-resize",
  mobileMode = "overlay",
  className,
  children,
}: DetailPaneProps) {
  const cfg = useMemo(
    () =>
      resolveDetailPaneConfig({
        ...(defaultWidth !== undefined ? { defaultWidth } : {}),
        ...(minWidth !== undefined ? { minWidth } : {}),
        ...(maxWidth !== undefined ? { maxWidth } : {}),
        ...(siblingMinWidth !== undefined ? { siblingMinWidth } : {}),
        ...(step !== undefined ? { step } : {}),
      }),
    [defaultWidth, minWidth, maxWidth, siblingMinWidth, step],
  );

  const panelRef = useRef<HTMLElement>(null);
  const handleNodeRef = useRef<HTMLDivElement | null>(null);

  const [chosenWidth, setChosenWidth] = useState<number | null>(() =>
    readDetailPaneWidth(storageKey, cfg),
  );
  // Synchronous mirror of the last chosen width so rapid/held keyboard presses in one tick each count.
  const chosenRef = useRef<number | null>(chosenWidth);

  const [liveBounds, setLiveBounds] = useState<DetailPaneBounds>(() => ({
    min: cfg.minWidth,
    max: cfg.maxWidth,
  }));

  // Reload stored width if storageKey or static min/max bounds change.
  const prevStorageKeyRef = useRef(storageKey);
  useEffect(() => {
    if (prevStorageKeyRef.current === storageKey) return;
    prevStorageKeyRef.current = storageKey;
    const restored = readDetailPaneWidth(storageKey, cfg);
    chosenRef.current = restored;
    setChosenWidth(restored);
  }, [storageKey, cfg]);

  const measureBounds = useCallback((): DetailPaneBounds => {
    const parentWidth = panelRef.current?.parentElement?.getBoundingClientRect().width ?? Number.NaN;
    return detailPaneBounds(parentWidth, cfg);
  }, [cfg]);

  const commitWidth = useCallback(
    (next: number | null) => {
      if (next === null) {
        chosenRef.current = null;
        setChosenWidth(null);
        clearDetailPaneWidth(storageKey);
        return;
      }
      const persisted = storeDetailPaneWidth(storageKey, next, cfg);
      if (persisted === null) return;
      chosenRef.current = persisted;
      setChosenWidth(persisted);
    },
    [storageKey, cfg],
  );

  const resize = useResizeDrag<HTMLDivElement>(() => {
    const panel = panelRef.current;
    const handle = handleNodeRef.current;
    if (!panel || isNarrowViewport()) return null;
    if (handle && typeof window !== "undefined" && window.getComputedStyle(handle).display === "none") {
      return null;
    }
    const limits = measureBounds();
    const initial = clampDetailPaneWidth(panel.getBoundingClientRect().width, limits);
    panel.dataset.resizing = "";
    return {
      width: initial,
      edge: "left",
      bounds: limits,
      resize(next) {
        const whole = Math.round(next);
        panel.style.setProperty("width", `${whole}px`);
        handle?.setAttribute("aria-valuenow", String(whole));
        return whole;
      },
      cleanup() {
        panel.style.removeProperty("width");
        delete panel.dataset.resizing;
      },
      finish(final, moved) {
        if (!moved) {
          const fallback = clampDetailPaneWidth(chosenRef.current ?? cfg.defaultWidth, measureBounds());
          handle?.setAttribute("aria-valuenow", String(fallback));
          return;
        }
        const next = clampDetailPaneWidth(final, measureBounds());
        // Apply CSS var synchronously before React commits so pointer release never flickers.
        panel.style.setProperty("--cs-detail-pane-width", `${next}px`);
        handle?.setAttribute("aria-valuenow", String(next));
        commitWidth(next);
      },
    };
  });

  const { ref: resizeRef, cancel: cancelResize, refresh: refreshResize } = resize;

  // Track parent width changes so ARIA bounds & active drags stay clamped when the window resizes.
  useLayoutEffect(() => {
    const panel = panelRef.current;
    const parent = panel?.parentElement;
    if (!parent) return;

    const syncBounds = () => {
      if (isNarrowViewport()) {
        cancelResize();
        return;
      }
      const next = detailPaneBounds(parent.getBoundingClientRect().width, cfg);
      setLiveBounds((prev) => (prev.min === next.min && prev.max === next.max ? prev : next));
      refreshResize(next);
    };

    syncBounds();

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver === "function") {
      observer = new ResizeObserver(syncBounds);
      observer.observe(parent);
    }
    window.addEventListener("resize", syncBounds);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", syncBounds);
    };
  }, [cfg, cancelResize, refreshResize]);

  const setHandleRef = useCallback(
    (node: HTMLDivElement | null) => {
      handleNodeRef.current = node;
      const cleanup = resizeRef(node);
      if (!cleanup) return undefined;
      return () => {
        handleNodeRef.current = null;
        cleanup();
      };
    },
    [resizeRef],
  );

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (isNarrowViewport()) return;
    const limits = measureBounds();
    setLiveBounds((prev) => (prev.min === limits.min && prev.max === limits.max ? prev : limits));
    const current = clampDetailPaneWidth(chosenRef.current ?? cfg.defaultWidth, limits);
    const next = keyedDetailPaneWidth(event.key, current, limits, cfg.step);
    if (next === null) return;
    event.preventDefault();
    commitWidth(next);
  };

  const resetToDefault = () => {
    if (isNarrowViewport()) return;
    panelRef.current?.style.removeProperty("--cs-detail-pane-width");
    commitWidth(null);
  };

  const displayedWidth = clampDetailPaneWidth(chosenWidth ?? cfg.defaultWidth, liveBounds);

  const paneStyle = {
    "--cs-detail-pane-default": `${cfg.defaultWidth}px`,
    "--cs-detail-pane-min": `${cfg.minWidth}px`,
    "--cs-detail-pane-sibling-min": `${cfg.siblingMinWidth}px`,
    ...(chosenWidth !== null ? { "--cs-detail-pane-width": `${chosenWidth}px` } : {}),
  } as CSSProperties;

  return (
    <aside
      ref={panelRef}
      data-slot={slot}
      data-detail-pane=""
      data-mobile-mode={mobileMode}
      aria-label={ariaLabel}
      className={className}
      style={paneStyle}
    >
      <div
        ref={setHandleRef}
        role="separator"
        aria-orientation="vertical"
        aria-label={resizeLabel}
        aria-valuemin={liveBounds.min}
        aria-valuemax={liveBounds.max}
        aria-valuenow={displayedWidth}
        tabIndex={0}
        data-slot={resizeSlot}
        data-detail-pane-resize=""
        onPointerDown={resize.onPointerDown}
        onPointerMove={resize.onPointerMove}
        onPointerUp={resize.onPointerUp}
        onPointerCancel={resize.onPointerCancel}
        onLostPointerCapture={resize.onLostPointerCapture}
        onKeyDown={onKeyDown}
        onDoubleClick={resetToDefault}
      />
      {children}
    </aside>
  );
}
