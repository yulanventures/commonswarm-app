/**
 * The thread panel's width rules, backed by the shared kit detail-pane math.
 * Zero browser/DOM imports so Node unit tests can load this file directly.
 */
import {
  DETAIL_PANE_MAX_WIDTH,
  DETAIL_PANE_MIN_WIDTH,
  DETAIL_PANE_SIBLING_MIN_WIDTH,
  DETAIL_PANE_WIDTH_STEP,
  clampDetailPaneWidth,
  detailPaneBounds,
  keyedDetailPaneWidth,
  type DetailPaneBounds,
} from "../kit/detail-pane-width.ts";

/** Where the thread panel's width is kept, beside the sidebar's. */
export const THREAD_WIDTH_KEY = "commonswarm:shell:v1:thread-width";
/** style.md `--spacing-details`: the thread's default width, and the narrowest it goes. */
export const THREAD_MIN_WIDTH = DETAIL_PANE_MIN_WIDTH;
/** A message at its readable measure (style.md `--spacing-message-max`) with its avatar and padding. */
export const THREAD_MAX_WIDTH = DETAIL_PANE_MAX_WIDTH;
/** The messages beside the thread never get narrower than this. */
export const FEED_MIN_WIDTH = DETAIL_PANE_SIBLING_MIN_WIDTH;
/** One arrow-key press. */
export const THREAD_WIDTH_STEP = DETAIL_PANE_WIDTH_STEP;

const THREAD_CONFIG = {
  minWidth: THREAD_MIN_WIDTH,
  maxWidth: THREAD_MAX_WIDTH,
  defaultWidth: THREAD_MIN_WIDTH,
  siblingMinWidth: FEED_MIN_WIDTH,
  step: THREAD_WIDTH_STEP,
} as const;

/** How wide the thread can be now, given the width of the area it shares with the messages. */
export function threadBounds(shared: number): DetailPaneBounds {
  return detailPaneBounds(shared, THREAD_CONFIG);
}

export function clampThreadWidth(width: number, bounds: DetailPaneBounds): number {
  return clampDetailPaneWidth(width, bounds);
}

/** What an arrow, Home or End key does to the width, or null for any other key. */
export function keyedThreadWidth(key: string, width: number, bounds: DetailPaneBounds): number | null {
  return keyedDetailPaneWidth(key, width, bounds, THREAD_WIDTH_STEP);
}
