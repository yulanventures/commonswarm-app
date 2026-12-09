import { BRAIN_SLUG_SEPARATORS } from "../../../../packages/contracts/src/index.ts";
import { foldMentionName } from "../../../../../src/protocol/mention-address.ts";

/** Someone the picker can offer. `name` is what is written after the at sign. */
export interface MentionCandidate {
  readonly id: string;
  readonly kind: "person" | "agent";
  readonly name: string;
}

export const MENTION_MENU_LIMIT = 6;

/** The `@query` being typed at the caret, if any. `start` is the position of the at sign. */
export function mentionQueryAt(text: string, caret: number): { readonly start: number; readonly query: string } | null {
  const before = text.slice(0, caret);
  const at = before.lastIndexOf("@");
  if (at < 0) return null;
  // The parser opens a tag only at the start of a word, so the picker opens only there too.
  if (at > 0 && !/[\s([]/u.test(before[at - 1]!)) return null;
  const query = before.slice(at + 1);
  // A name can hold a space ("Dana Rivera"); past two words, or on a new line, the person has moved on.
  if (query.length > 40 || /\n/.test(query) || query.startsWith(" ") || query.split(" ").length > 2) return null;
  return { start: at, query };
}

/**
 * Who to offer for a query: names that begin with it first, then names that contain it, at most
 * six. Compared the way the parser compares names, so an accent or a capital does not hide anyone.
 */
export function mentionMatches(people: readonly MentionCandidate[], query: string): MentionCandidate[] {
  const needle = foldMentionName(query);
  return people
    .map((person) => ({ person, name: foldMentionName(person.name) }))
    .filter((row) => row.name.includes(needle))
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
