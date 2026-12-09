import { flushSync } from "react-dom";
import { SEED_STATE, SEED_DM_SIGNALS } from "../../src/capture/seed.ts";
import { ComposerDraftStore, type WorkspaceControllerState } from "../../../../packages/runtime/src/index.ts";
import type { ActiveFeedTarget, SignalAttachmentRecord } from "../../../../packages/contracts/src/index.ts";

let state: WorkspaceControllerState = {
  ...SEED_STATE,
  members: SEED_STATE.members.map((member) => member.userId === "u-priya"
    ? { ...member, displayName: "Workspace member" }
    : member),
  conversations: SEED_STATE.conversations.map((conversation) => conversation.kind === "group_dm"
    ? { ...conversation, title: "Operations group" }
    : conversation),
};
const listeners = new Set<() => void>();
function patch(next: Partial<WorkspaceControllerState>) {
  state = { ...state, ...next };
  for (const notify of listeners) notify();
}

export function setChannelMessage(body: string, scope: "current" | "foreign", privateChannel = false) {
  const seed = SEED_STATE.signals[0]!;
  flushSync(() => patch({
    signals: [{
      ...seed,
      id: "channel-witness",
      body,
      workspaceId: scope === "current" ? state.activeWorkspaceId! : "other-workspace",
      channelId: privateChannel ? "ch-hiring" : "ch-launch",
      mentions: [
        { kind: "agent", id: "a-builder", source: "author" },
        { kind: "agent", id: "a-reviewer", source: "author" },
        { kind: "user", id: "foreign-person", source: "author" },
      ],
    }],
  }));
}

const launches: string[] = [];
const attachmentReads: Array<{ fileId: string; purpose?: string; forceFresh?: boolean }> = [];
const imageBytes = Uint8Array.from(atob("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j6u8AAAAASUVORK5CYII="), (character) => character.charCodeAt(0));
function showAttachments() {
  setChannelMessage("Attachment fixture", "current");
  const seed = state.signals[0]!;
  flushSync(() => patch({ signals: [{
    ...seed,
    attachments: [
      { fileId: "fixture-png", versionN: 1, name: "pixel.png", contentType: "image/png", sizeBytes: imageBytes.length },
      { fileId: "fixture-svg", versionN: 1, name: "source.svg", contentType: "image/svg+xml", sizeBytes: 96 },
    ],
  }] }));
}
Object.assign(window, {
  setChannelMessage,
  showAttachments,
  attachmentReads,
  fixtureLaunches: launches,
  installExternalBridge: () => {
    Object.assign(window, { commonswarmDesktop: { openExternal: (url: string) => launches.push(url) } });
  },
});

export const resolveWebOAuthCallbackUrl = () => location.href;

export async function bootstrapWebShell() {
  return {
    status: "ready",
    runtime: {
      accounts: { switchAccount: async () => {} },
      drafts: new ComposerDraftStore({ originHash: "company-fixture" }),
      signOutAccount: async () => patch({ activeAccount: null, accounts: [] }),
      controller: {
        getState: () => state,
        subscribe: (notify: () => void) => {
          listeners.add(notify);
          return () => listeners.delete(notify);
        },
        setSection: (section: WorkspaceControllerState["section"]) => patch({ section }),
        selectWorkspace: (activeWorkspaceId: string) =>
          patch({
            activeWorkspaceId,
            channels: activeWorkspaceId === SEED_STATE.activeWorkspaceId ? SEED_STATE.channels : [
              { channelId: "harbor-channel", conversationId: "harbor-channel", name: "Harbor channel",
                slug: "harbor-channel", isGeneral: true, isPrivate: false, unreadCount: 0, archivedAt: null },
            ],
            activeFeed: null,
            files: SEED_STATE.files.map((file) => ({ ...file, name: "Other workspace file" })),
          }),
        selectFeed: (activeFeed: ActiveFeedTarget) =>
          patch({
            activeFeed,
            signals: activeFeed.kind === "channel" ? SEED_STATE.signals : SEED_DM_SIGNALS,
          }),
        refreshFiles: async () => {
          document.body.dataset.filesRefreshed = "true";
        },
        refreshBrainMemories: async () => {
          document.body.dataset.memoriesRefreshed = "true";
        },
        refreshWaiting: async () => {},
        refreshOverview: async () => {},
        markActiveRead: async () => {},
        postSignal: async () => { throw new Error("Fixture send refused."); },
        loadAttachmentMedia: async (input: SignalAttachmentRecord & { purpose?: string; forceFresh?: boolean }) => {
          attachmentReads.push({ fileId: input.fileId, purpose: input.purpose, forceFresh: input.forceFresh });
          if (input.fileId !== "fixture-png") throw new Error("Fixture preview unavailable.");
          return { blob: new Blob([imageBytes], { type: "image/png" }) };
        },
      },
    },
  };
}
