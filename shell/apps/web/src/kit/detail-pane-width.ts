/**
 * Shared width math, clamping, keyboard stepping, and validated storage helpers
 * for resizable right-hand 3rd-column detail/inspector panes.
 *
 * Intentionally zero imports so Node unit tests can load this module directly.
 */

/** style.md `--spacing-details`: standard minimum and baseline width for detail rails. */
export const DETAIL_PANE_MIN_WIDTH = 300;
/** Default width when a caller does not override it. */
export const DETAIL_PANE_DEFAULT_WIDTH = 300;
/** Readable upper ceiling (`--spacing-message-max` + chrome) on wide desktop viewports. */
export const DETAIL_PANE_MAX_WIDTH = 720;
/** Minimum width reserved for the center-stage sibling so it never crushes or overflows. */
export const DETAIL_PANE_SIBLING_MIN_WIDTH = 360;
/** One ArrowLeft / ArrowRight step in CSS pixels. */
export const DETAIL_PANE_WIDTH_STEP = 16;
/** Breakpoint (in CSS pixels) below which detail panes switch out of desktop split mode. */
export const DETAIL_PANE_DESKTOP_BREAKPOINT = 900;

export interface DetailPaneWidthConfig {
  readonly minWidth?: number;
  readonly maxWidth?: number;
  readonly defaultWidth?: number;
  readonly siblingMinWidth?: number;
  readonly step?: number;
}

export interface ResolvedDetailPaneConfig {
  readonly minWidth: number;
  readonly maxWidth: number;
  readonly defaultWidth: number;
  readonly siblingMinWidth: number;
  readonly step: number;
}

export interface DetailPaneBounds {
  readonly min: number;
  readonly max: number;
}

export function resolveDetailPaneConfig(config: DetailPaneWidthConfig = {}): ResolvedDetailPaneConfig {
  const rawMin = config.minWidth;
  const minWidth =
    typeof rawMin === "number" && Number.isFinite(rawMin) && rawMin >= 1
      ? Math.round(rawMin)
      : DETAIL_PANE_MIN_WIDTH;

  const rawMax = config.maxWidth;
  const maxWidth =
    typeof rawMax === "number" && Number.isFinite(rawMax) && rawMax >= minWidth
      ? Math.round(rawMax)
      : Math.max(minWidth, DETAIL_PANE_MAX_WIDTH);

  const rawDefault = config.defaultWidth;
  const defaultCandidate =
    typeof rawDefault === "number" && Number.isFinite(rawDefault)
      ? Math.round(rawDefault)
      : DETAIL_PANE_DEFAULT_WIDTH;
  const defaultWidth = Math.max(minWidth, Math.min(maxWidth, defaultCandidate));

  const rawSibling = config.siblingMinWidth;
  const siblingMinWidth =
    typeof rawSibling === "number" && Number.isFinite(rawSibling) && rawSibling >= 0
      ? Math.round(rawSibling)
      : DETAIL_PANE_SIBLING_MIN_WIDTH;

  const rawStep = config.step;
  const step =
    typeof rawStep === "number" && Number.isFinite(rawStep) && rawStep >= 1
      ? Math.round(rawStep)
      : DETAIL_PANE_WIDTH_STEP;

  return { minWidth, maxWidth, defaultWidth, siblingMinWidth, step };
}

/**
 * Live `[min, max]` width bounds for a detail pane given the shared width of its parent row.
 * Never allows the center-stage sibling to shrink below `siblingMinWidth`, and never drops `max`
 * below `min`.
 */
export function detailPaneBounds(
  sharedWidth: number,
  config: DetailPaneWidthConfig = {},
): DetailPaneBounds {
  const cfg = resolveDetailPaneConfig(config);
  const room =
    typeof sharedWidth === "number" && Number.isFinite(sharedWidth)
      ? Math.floor(sharedWidth - cfg.siblingMinWidth)
      : cfg.maxWidth;
  return {
    min: cfg.minWidth,
    max: Math.max(cfg.minWidth, Math.min(cfg.maxWidth, room)),
  };
}

/** Clamps a candidate width to whole CSS pixels inside `bounds`. Non-finite inputs fall back to `bounds.min`. */
export function clampDetailPaneWidth(width: number, bounds: DetailPaneBounds): number {
  if (typeof width !== "number" || !Number.isFinite(width)) return Math.round(bounds.min);
  return Math.round(Math.max(bounds.min, Math.min(bounds.max, width)));
}

/**
 * Computes the next width for a keyboard event on a left-edge vertical separator, or `null` for
 * unrelated keys. Because the handle sits on the pane's left edge, `ArrowLeft` widens and
 * `ArrowRight` narrows.
 */
export function keyedDetailPaneWidth(
  key: string,
  width: number,
  bounds: DetailPaneBounds,
  step: number = DETAIL_PANE_WIDTH_STEP,
): number | null {
  const safeStep = typeof step === "number" && Number.isFinite(step) && step >= 1 ? Math.round(step) : DETAIL_PANE_WIDTH_STEP;
  if (key === "ArrowLeft") return clampDetailPaneWidth(width + safeStep, bounds);
  if (key === "ArrowRight") return clampDetailPaneWidth(width - safeStep, bounds);
  if (key === "Home") return Math.round(bounds.min);
  if (key === "End") return Math.round(bounds.max);
  return null;
}

/**
 * Validates and clamps a raw serialized localStorage value. Rejects malformed JSON, non-numbers,
 * NaN, Infinity, zero, and negative values (returning `null` so the caller uses `defaultWidth`).
 */
export function parseStoredDetailPaneWidth(
  raw: string | null | undefined,
  bounds: { readonly minWidth: number; readonly maxWidth: number },
): number | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed === "") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (typeof parsed !== "number" || !Number.isFinite(parsed) || parsed <= 0) return null;
  const min = Math.round(bounds.minWidth);
  const max = Math.max(min, Math.round(bounds.maxWidth));
  return Math.round(Math.max(min, Math.min(max, parsed)));
}

function defaultStorage(): Storage | null {
  try {
    return typeof window !== "undefined" ? window.localStorage : null;
  } catch {
    return null;
  }
}

/** Reads and clamps a persisted detail-pane width from localStorage, or returns `null`. */
export function readDetailPaneWidth(
  storageKey: string,
  bounds: { readonly minWidth: number; readonly maxWidth: number },
  storage: Pick<Storage, "getItem"> | null = defaultStorage(),
): number | null {
  if (!storage || !storageKey) return null;
  try {
    return parseStoredDetailPaneWidth(storage.getItem(storageKey), bounds);
  } catch {
    return null;
  }
}

/** Persists a validated, clamped whole-pixel detail-pane width to localStorage. */
export function storeDetailPaneWidth(
  storageKey: string,
  width: number,
  bounds: { readonly minWidth: number; readonly maxWidth: number },
  storage: Pick<Storage, "setItem"> | null = defaultStorage(),
): number | null {
  if (typeof width !== "number" || !Number.isFinite(width)) return null;
  const min = Math.round(bounds.minWidth);
  const max = Math.max(min, Math.round(bounds.maxWidth));
  const clamped = Math.round(Math.max(min, Math.min(max, width)));
  if (storage && storageKey) {
    try {
      storage.setItem(storageKey, JSON.stringify(clamped));
    } catch {
      // Storage full or restricted: the resized width still applies for this visit.
    }
  }
  return clamped;
}

/** Clears a stored detail-pane width so the pane returns to its default width across reloads. */
export function clearDetailPaneWidth(
  storageKey: string,
  storage: Pick<Storage, "removeItem"> | null = defaultStorage(),
): void {
  if (!storage || !storageKey) return;
  try {
    storage.removeItem(storageKey);
  } catch {
    // Storage restricted: nothing else to clear.
  }
}
