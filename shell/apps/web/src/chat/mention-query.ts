import { BRAIN_SLUG_SEPARATORS } from "../../../../packages/contracts/src/index.ts";
import { mentionProse } from "../../../../packages/runtime/src/mention-prose.ts";
import { channelMentions, MENTION_UNAVAILABLE, type ChannelMentionInput, type MentionAdmission } from "../../../../packages/runtime/src/channel-mentions.ts";
import type { ChannelAccessActionResult, ChannelMemberTarget } from "../../../../packages/runtime/src/channel-access.ts";
import { ChatSendRefusedError } from "../../../../packages/runtime/src/chat-wire.ts";
import { bodyMayMention, foldMentionName, mentionSpans, type MentionTarget } from "../../../../../src/protocol/mention-address.ts";

/** Someone the picker can offer. `name` is what is written after the at sign. */
export interface MentionCandidate {
  readonly id: string;
  readonly kind: "person" | "agent";
  readonly name: string;
  readonly hostLabel?: string;
  readonly owned?: boolean;
  readonly admission?: "unavailable" | {
    readonly question: string;
    readonly confirm: (isCurrent: () => boolean) => Promise<MentionCandidate>;
  };
}

export function channelMentionPicker(
  input: ChannelMentionInput,
  hostFor?: (id: string) => string | undefined,
  admit?: (channelId: string, members: readonly ChannelMemberTarget[], mention: MentionAdmission) => Promise<ChannelAccessActionResult>,
) {
  const scope = channelMentions(input);
  const { channel, viewerUserId } = input;
  const isViewer = (entity: MentionTarget["entity"]) => entity.kind === "person"
    ? entity.id.toLowerCase() === viewerUserId?.toLowerCase() : scope.canRequest(entity.id);
  function candidate(target: MentionTarget): MentionCandidate {
    const { id, kind } = target.entity;
    const hostLabel = kind === "agent" ? hostFor?.(id) : undefined;
    return {
      id, kind, name: target.label ?? target.name, owned: isViewer(target.entity),
      ...(hostLabel ? { hostLabel } : {}),
    };
  }
  const candidates = scope.targets.map(candidate);
  for (const target of scope.outside) {
    if (!scope.canRequest(target.entity.id)) continue;
    const choice = candidate(target);
    const agent = `@${choice.name}${choice.hostLabel ? ` on ${choice.hostLabel}` : ""}`;
    candidates.push({
      ...choice,
      admission: !scope.canAdd || !admit ? "unavailable" : {
        question: channel.isPrivate
          ? `Give ${agent} access to private channel #${channel.name}, including its message history?`
          : `Add ${agent} as a member of #${channel.name}?`,
        confirm: async (isCurrent) => {
          const result = await admit(channel.channelId, [{ kind: "agent", id: choice.id }], {
            name: choice.name, isPrivate: channel.isPrivate, isCurrent,
          });
          if (!result.ok) throw new ChatSendRefusedError(result.message);
          // A newly admitted namesake can change the label inserted into the draft.
          const member = channelMentions({ ...input, channelMembers: result.members }).targets
            .find((row) => row.entity.kind === "agent" && row.entity.id === choice.id);
          if (!member) throw new ChatSendRefusedError("Could not verify channel membership. Try again.");
          return candidate(member);
        },
      },
    });
  }
  return { people: { targets: scope.targets, isViewer }, candidates };
}

const asTarget = ({ name, kind, id }: MentionCandidate) => ({ name, entity: { kind, id } });

/** Bind typed tags on edit as well as explicit picks. Retain their identities until the tags are deleted. */
export function draftMentionPicks(body: string, previous: readonly MentionCandidate[], current: readonly MentionCandidate[]) {
  if (!body.includes("@")) return [];
  const text = mentionProse(body);
  const picks = new Map<string, MentionCandidate>();
  const bound = new Set<number>();
  for (const candidates of [previous, current.filter((row) => !row.admission)]) {
    for (const { start, end, entity } of mentionSpans(text, candidates.map(asTarget))) {
      // A newly visible longer name must not replace an already bound tag on an unrelated edit.
      if (bound.has(start)) continue;
      bound.add(start);
      const name = text.slice(start + 1, end);
      const key = foldMentionName(name);
      if (!picks.has(key)) picks.set(key, { name, kind: entity.kind, id: entity.id });
    }
  }
  return [...picks.values()];
}

/** Keep the identity chosen in a draft even if another member takes its name. */
export function checkMentionPicks(body: string, picks: readonly MentionCandidate[], current: readonly MentionCandidate[]) {
  if (!picks.length) return;
  const text = mentionProse(body);
  const resolved = mentionSpans(text, current.filter((row) => !row.admission).map(asTarget));
  for (const pick of mentionSpans(text, picks.map(asTarget))) {
    if (!resolved.some((row) => row.start === pick.start && row.end === pick.end &&
      row.entity.kind === pick.entity.kind && row.entity.id === pick.entity.id)) {
      throw new ChatSendRefusedError(MENTION_UNAVAILABLE);
    }
  }
}

export const MENTION_MENU_LIMIT = 6;

/** The `@query` being typed at the caret, if any. `start` is the position of the at sign. */
export function mentionQueryAt(text: string, caret: number): { readonly start: number; readonly query: string } | null {
  const before = text.slice(0, caret);
  const at = before.lastIndexOf("@");
  if (at < 0 || mentionProse(text)[at] !== "@") return null;
  // The parser opens a tag only at the start of a word, so the picker opens only there too.
  if (before[at - 1] === "@" || !bodyMayMention(before.slice(Math.max(0, at - 1)))) return null;
  const query = before.slice(at + 1);
  if (query.length > 128 || /\n/.test(query) || query.startsWith(" ")) return null;
  return { start: at, query };
}

/**
 * Who to offer for a query: names that begin with it first, then names that contain it, at most
 * six. Compared the way the parser compares names, so an accent or a capital does not hide anyone.
 */
export function mentionMatches(people: readonly MentionCandidate[], query: string): MentionCandidate[] {
  const needle = foldMentionName(query);
  // Keep all channel identities for draft validation, including a previously
  // picked agent whose ownership changed. Only offer the viewer's agents.
  return people
    .filter((person) => person.kind !== "agent" || person.owned)
    .map((person) => ({ person, name: foldMentionName(person.name) }))
    .filter(({ person, name }) => (!person.admission || needle.trim()) &&
      (name.includes(needle) || (person.hostLabel && foldMentionName(person.hostLabel).includes(needle))))
    .sort((a, b) => Number(b.name.startsWith(needle)) - Number(a.name.startsWith(needle)) || a.name.localeCompare(b.name))
    .slice(0, MENTION_MENU_LIMIT)
    .map((row) => row.person);
}

/** The text and caret after a pick: the at sign and what was typed after it become `@Name ` . */
export function applyMention(text: string, caret: number, start: number, name: string): { readonly text: string; readonly caret: number } {
  const inserted = `@${name} `;
  return { text: text.slice(0, start) + inserted + text.slice(caret), caret: start + inserted.length };
}


const brainSlugCharacter = new Set<string>(BRAIN_SLUG_SEPARATORS);

export function brainQueryAt(text: string, caret: number): { readonly start: number; readonly query: string; readonly wiki: boolean } | null {
  const before = text.slice(Math.max(0, caret - 66), caret);
  const wikiStart = before.lastIndexOf("[[");
  const hashStart = before.lastIndexOf("#");
  const wiki = wikiStart > hashStart;
  const start = wiki ? wikiStart : hashStart;
  if (start < 0) return null;
  const absoluteStart = caret - before.length + start;
  if (absoluteStart > 0 && !/[\s([]/u.test(text[absoluteStart - 1]!)) return null;
  const query = before.slice(start + (wiki ? 2 : 1));
  if (query.length > 64 || [...query].some((character) => !/[a-z0-9]/i.test(character) && !brainSlugCharacter.has(character))) return null;
  return { start: absoluteStart, query, wiki };
}
