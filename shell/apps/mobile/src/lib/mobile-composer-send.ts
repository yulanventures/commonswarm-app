import type {
  ActiveFeedTarget,
  AgentSeatRecord,
  ConversationRecord,
  PinnedAccountContext,
  WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";
import type { WorkspaceControllerState } from "../../../../packages/runtime/src/index.ts";

export type MobileComposerSendPolicy =
  | { readonly kind: "allowed" }
  | {
      readonly kind: "owner_only";
      readonly agentId: string;
      readonly agentName: string | null;
      readonly ownerName: string | null;
    }
  | { readonly kind: "unresolved" };

function normalizedId(id: string | null | undefined): string {
  return id?.trim().toLowerCase() ?? "";
}

export function resolveMobileComposerSendPolicy(input: {
  readonly viewerUserId: string | null | undefined;
  readonly activeFeed: ActiveFeedTarget | null;
  readonly conversations: readonly ConversationRecord[];
  readonly roster: readonly AgentSeatRecord[];
  readonly members: readonly WorkspaceMemberRecord[];
}): MobileComposerSendPolicy {
  const viewerId = normalizedId(input.viewerUserId);
  const { activeFeed } = input;
  if (!viewerId || !activeFeed) return { kind: "unresolved" };
  if (activeFeed.kind === "channel") return { kind: "allowed" };

  const conversationId = normalizedId(activeFeed.conversationId);
  const conversation = input.conversations.find(
    (item) => normalizedId(item.conversationId) === conversationId,
  );
  if (!conversation) return { kind: "unresolved" };

  const agentId = normalizedId(conversation.peerAgentId) || normalizedId(conversation.soleActiveAgentId);
  if (conversation.kind === "dm" && !agentId && !normalizedId(conversation.peerUserId)) {
    return { kind: "unresolved" };
  }
  if (!agentId) return { kind: "allowed" };
  const agent = input.roster.find((seat) => normalizedId(seat.principalId) === agentId);
  if (!agent) return { kind: "unresolved" };

  const ownerId = normalizedId(agent.ownerUserId);
  if (ownerId === viewerId) return { kind: "allowed" };
  const owner = input.members.find((member) => normalizedId(member.userId) === ownerId);
  return {
    kind: "owner_only",
    agentId,
    agentName: agent.name.trim() || null,
    ownerName: owner?.displayName.trim() || null,
  };
}

export interface MobileComposerSendDeps {
  readonly accounts: { pinContext(): PinnedAccountContext | null };
  readonly controller: {
    getState(): Pick<
      WorkspaceControllerState,
      "activeWorkspaceId" | "activeFeed" | "activeThreadRootId" | "conversations" | "roster" | "members"
    >;
    postSignal(input: { body: string; parentSignalId?: string }): Promise<boolean>;
  };
}

export type MobileComposerSendResult =
  | { readonly status: "sent" }
  | { readonly status: "not_sent" }
  | {
      readonly status: "blocked";
      readonly reason: "stale_context" | "owner_only" | "unresolved" | "empty";
    };

export async function submitMobileChannelComposer(
  deps: MobileComposerSendDeps,
  rawBody: string,
): Promise<MobileComposerSendResult> {
  const body = rawBody.trim();
  if (!body) return { status: "blocked", reason: "empty" };

  const pinned = deps.accounts.pinContext();
  const state = deps.controller.getState();
  if (!pinned?.isCurrent(state.activeWorkspaceId)) {
    return { status: "blocked", reason: "stale_context" };
  }

  // postSignal targets the controller's active feed. Keep this check synchronous through dispatch.
  const policy = resolveMobileComposerSendPolicy({
    viewerUserId: pinned.userId,
    activeFeed: state.activeFeed,
    conversations: state.conversations,
    roster: state.roster,
    members: state.members,
  });
  if (policy.kind !== "allowed") return { status: "blocked", reason: policy.kind };

  const sent = await deps.controller.postSignal({
    body,
    ...(state.activeThreadRootId ? { parentSignalId: state.activeThreadRootId } : {}),
  });
  return { status: sent ? "sent" : "not_sent" };
}

export type MobileComposerPresentation =
  | { readonly mode: "compose" }
  | { readonly mode: "read_only"; readonly text: string };

export function presentMobileComposer(policy: MobileComposerSendPolicy): MobileComposerPresentation {
  if (policy.kind === "allowed") return { mode: "compose" };
  if (policy.kind === "unresolved") return { mode: "read_only", text: "You can't send messages here" };
  return {
    mode: "read_only",
    text: `Only ${policy.ownerName ?? "its owner"} can message ${policy.agentName ?? "this agent"}`,
  };
}
