/** Where each scoped place was last left: its offset, or that it was following the end. */
export const rememberedTimelineScroll = new Map<string, { readonly top: number; readonly atEnd: boolean }>();

/** Purge remembered scroll positions for signed-out or removed accounts. */
export function pruneRememberedTimelineScroll(ownedLoginIds: ReadonlySet<string>): void {
  if (ownedLoginIds.size === 0) {
    rememberedTimelineScroll.clear();
    return;
  }
  for (const key of [...rememberedTimelineScroll.keys()]) {
    const colon = key.indexOf(":");
    const loginId = colon > 0 ? key.slice(0, colon) : "";
    if (!loginId || !ownedLoginIds.has(loginId)) {
      rememberedTimelineScroll.delete(key);
    }
  }
}
