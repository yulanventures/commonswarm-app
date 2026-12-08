/**
 * Default floating collision behavior for all CommonSwarm popovers and menus:
 * flip across the primary side when space runs out, and shift smoothly along the
 * cross axis so anchored panels near window edges (e.g. bottom-left rail controls)
 * stay completely inside the viewport instead of flipping off-screen.
 */
export const VIEWPORT_COLLISION_AVOIDANCE = Object.freeze({
  side: "flip",
  align: "shift",
  fallbackAxisSide: "end",
} as const);
