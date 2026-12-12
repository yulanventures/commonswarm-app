import { mentionProse } from "./mention-prose.ts";
import { bodyMayMention, mentionSpans } from "../../../../src/protocol/mention-address.ts";
import { IDENTITY_LABEL_SEPARATOR } from "../../../../src/protocol/identity-label.ts";
import type {
  AgentSeatRecord,
  ChannelMemberRecord,
  ChannelRecord,
  WorkspaceMemberRecord,
} from "../../contracts/src/index.ts";
import { canManageChannelForViewer, channelAccessPermissions } from "./channel-access.ts";
import { mentionsForBody, workspaceMentionTargets, type MentionOutcome } from "./chat-wire.ts";

export interface MentionAdmission {
  readonly name: string;
  readonly isPrivate: boolean;
  readonly isCurrent: () => boolean;
}

export interface ChannelMentionInput {
  readonly channel: ChannelRecord;
  readonly members: readonly WorkspaceMemberRecord[];
  readonly agents: readonly AgentSeatRecord[];
  readonly channelMembers: readonly ChannelMemberRecord[];
  readonly viewerUserId: string | null;
}

export const MENTION_UNAVAILABLE = "A mention is no longer available here. Pick a channel member or remove the tag.";

export function ownedAgentIdsForViewer(agents: readonly AgentSeatRecord[], viewerUserId: string | null) {
  return new Set(agents.filter((agent) => agent.ownerUserId &&
    agent.ownerUserId.toLowerCase() === viewerUserId?.toLowerCase()).map((agent) => agent.principalId.toLowerCase()));
}

/** Derive labels after filtering. Admission choices never participate in addressing. */
export function channelMentions(input: ChannelMentionInput) {
  const { channel, members, agents, viewerUserId } = input;
  const channelMembers = input.channelMembers.filter((row) => row.channelId.toLowerCase() === channel.channelId.toLowerCase());
  const admitted = new Set(channelMembers.map((row) => `${row.kind}:${row.id.toLowerCase()}`));
  const live = members.filter((member) => member.revokedAt === null);
  const humans = channel.isPrivate ? live.filter((member) => admitted.has(`user:${member.userId.toLowerCase()}`)) : live;
  const owned = ownedAgentIdsForViewer(agents, viewerUserId);
  const canRequest = (id: string) => owned.has(id.toLowerCase());
  const reachable = (id: string) => channel.isGeneral || admitted.has(`agent:${id.toLowerCase()}`);
  const targets = workspaceMentionTargets(humans, agents.filter((agent) => reachable(agent.principalId)));
  const viewer = live.find((member) => member.userId.toLowerCase() === viewerUserId?.toLowerCase());
  const canManage = canManageChannelForViewer({
    channel, channelMembers, viewerUserId: viewer?.userId ?? null, viewerRole: viewer?.role, roster: agents,
  });
  const canAdd = channelAccessPermissions({ channel, canManage }).canManageAgents;
  const outside = channel.isGeneral ? [] : workspaceMentionTargets(humans, agents)
    .filter((target) => target.entity.kind === "agent" && !reachable(target.entity.id));

  function resolve(text: string): MentionOutcome {
    const prose = mentionProse(text);
    // Match full names before excluding anyone. Otherwise a longer name can
    // become a request to a shorter namesake. Only mask the parser's copy.
    const spans = mentionSpans(prose, targets);
    const outsideSpans = mentionSpans(prose, outside);
    const literals = spans.filter((span) => span.entity.kind === "agent" && !canRequest(span.entity.id));
    for (const other of outsideSpans) {
      if (!canRequest(other.entity.id) && !spans.some((span) => span.start === other.start && span.end >= other.end)) {
        literals.push(other);
      }
    }
    let body = prose;
    for (const { start, end } of literals) {
      body = body.slice(0, start) + " ".repeat(end - start) + body.slice(end);
    }
    const recipients = targets.filter(({ entity }) => entity.kind === "person" || canRequest(entity.id));
    const outcome = mentionsForBody(body, recipients);
    if (!outcome.ok || !bodyMayMention(body)) return outcome;
    // An unresolved tag must never become an untagged lead post.
    // Use the protocol's boundaries and longest matches, including for mixed lists.
    let end = 0;
    for (const span of spans) {
      if (bodyMayMention(body.slice(end, span.start)) || body.startsWith(IDENTITY_LABEL_SEPARATOR, span.end)) {
        return { ok: false, reason: MENTION_UNAVAILABLE };
      }
      end = span.end;
    }
    if (bodyMayMention(body.slice(end))) return { ok: false, reason: MENTION_UNAVAILABLE };
    // An outside agent's longer name must not silently address a shorter member name.
    if (outsideSpans.some((other) => canRequest(other.entity.id) &&
      spans.some((span) => span.start === other.start && span.end < other.end))) {
      return { ok: false, reason: MENTION_UNAVAILABLE };
    }
    return outcome;
  }

  return { targets, outside, canAdd, canRequest, resolve };
}
