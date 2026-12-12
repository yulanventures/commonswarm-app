import type { ActiveFeedTarget } from "../../../../packages/contracts/src/index.ts";

export type MobileComposerDrafts = Readonly<Record<string, string>>;

export function mobileDraftScope(loginId: string | null, workspaceId: string | null, viewGeneration: number) {
  return JSON.stringify([loginId, workspaceId, viewGeneration]);
}

export function mobileDraftKey(scope: string, feed: ActiveFeedTarget | null, threadRootId: string | null) {
  if (!feed) return null;
  const id = feed.kind === "channel" ? feed.channelId : feed.conversationId;
  return scope + JSON.stringify([feed.kind, id, threadRootId]);
}

export function getMobileDraft(drafts: MobileComposerDrafts, key: string | null): string {
  return key === null ? "" : drafts[key] ?? "";
}

export function clearMobileDraft(drafts: MobileComposerDrafts, key: string): MobileComposerDrafts {
  const next = { ...drafts };
  delete next[key];
  return next;
}

export function setMobileDraft(drafts: MobileComposerDrafts, key: string, text: string): MobileComposerDrafts {
  return text ? { ...drafts, [key]: text } : clearMobileDraft(drafts, key);
}

export function retainMobileDraftScope(drafts: MobileComposerDrafts, scope: string): MobileComposerDrafts {
  return Object.fromEntries(Object.entries(drafts).filter(([key]) => key.startsWith(scope)));
}
