/**
 * Message reactions on the wire and in the UI: curated picker emojis, exact command payloads,
 * fail-closed parsers for `conversation_history` (`include_reactions: true`) and
 * `swarm_read.signal_reactions`, optimistic toggle helpers, and accessible label formatters.
 *
 * Uses the shared emoji rule from `src/protocol/signal-reactions.ts` (included in both the
 * monorepo and the standalone MIT `commonswarm-app` export). Never imports from `site/`.
 */
import type { SignalReactionActor, SignalReactionGroup } from "../../contracts/src/index.ts";
import {
  SIGNAL_REACTION_MAX_PER_ACTOR,
  SIGNAL_REACTION_SHORTCODES,
  normalizeReactionEmoji,
} from "../../../../src/protocol/signal-reactions.ts";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Batch size for `swarm_read.signal_reactions` refreshes (matches site/ and ask_choices). */
export const SIGNAL_REACTIONS_BATCH = 50;

/** Curated quick-reaction emojis, once each, in the shared protocol shortcode order. */
export const REACTION_PICKER_EMOJIS: readonly string[] = Object.freeze([
  ...new Set(Object.values(SIGNAL_REACTION_SHORTCODES)),
]);

/** Plain-language names for the curated picker emojis, used for accessible button labels. */
export const REACTION_EMOJI_LABELS: Readonly<Record<string, string>> = Object.freeze({
  "\u{1F440}": "Eyes",
  "\u{1F44D}": "Thumbs up",
  "\u{1F44E}": "Thumbs down",
  "\u2705": "Check mark",
  "\u{1F6E0}\uFE0F": "Wrench",
  "\u{1F680}": "Rocket",
  "\u2764\uFE0F": "Heart",
  "\u{1F389}": "Party popper",
  "\u{1F914}": "Thinking",
  "\u{1F525}": "Fire",
  "\u2753": "Question",
  "\u{1F4AF}": "Hundred",
});

export function isReactionSignalUuid(value: unknown): value is string {
  return typeof value === "string" && UUID_RE.test(value);
}

export function reactionEmojiLabel(emoji: string): string {
  return Object.hasOwn(REACTION_EMOJI_LABELS, emoji) ? REACTION_EMOJI_LABELS[emoji]! : emoji;
}

/**
 * Exact `add_reaction` command for `/functions/v1/command`.
 * Human reactions omit `source` so the edge defaults to `"manual"`.
 */
export function addReactionCommand(signalId: string, emoji: string): Record<string, unknown> {
  if (!UUID_RE.test(signalId)) {
    throw new Error("add_reaction requires a valid signal_id UUID.");
  }
  const normalized = normalizeReactionEmoji(emoji);
  if (normalized === null) {
    throw new Error("add_reaction requires one valid emoji.");
  }
  return {
    kind: "add_reaction",
    signal_id: signalId.toLowerCase(),
    emoji: normalized,
  };
}

/** Exact `remove_reaction` command for `/functions/v1/command`. */
export function removeReactionCommand(signalId: string, emoji: string): Record<string, unknown> {
  if (!UUID_RE.test(signalId)) {
    throw new Error("remove_reaction requires a valid signal_id UUID.");
  }
  const normalized = normalizeReactionEmoji(emoji);
  if (normalized === null) {
    throw new Error("remove_reaction requires one valid emoji.");
  }
  return {
    kind: "remove_reaction",
    signal_id: signalId.toLowerCase(),
    emoji: normalized,
  };
}

function parseActor(raw: unknown): SignalReactionActor | null {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const kind = obj.kind === "user" || obj.kind === "agent" ? obj.kind : null;
  const id = typeof obj.id === "string" && obj.id.length > 0 ? obj.id : null;
  if (!kind || !id) return null;
  return { kind, id };
}

/**
 * Parse the grouped `reactions` array returned on a message by `conversation_history`
 * when `include_reactions: true`. Fails closed on malformed entries while preserving
 * server emoji and actor ordering.
 */
export function parseSignalReactions(raw: unknown): SignalReactionGroup[] {
  if (!Array.isArray(raw)) return [];
  const groups: SignalReactionGroup[] = [];
  const byEmoji = new Map<string, { actors: SignalReactionActor[]; seen: Set<string>; count: number }>();

  for (const item of raw) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    const emoji = normalizeReactionEmoji(obj.emoji);
    if (emoji === null) continue;
    const rawActors = Array.isArray(obj.actors) ? obj.actors : [];
    const parsedActors: SignalReactionActor[] = [];
    for (const rawActor of rawActors) {
      const actor = parseActor(rawActor);
      if (actor) parsedActors.push(actor);
    }
    if (parsedActors.length === 0) continue;

    let entry = byEmoji.get(emoji);
    if (!entry) {
      entry = { actors: [], seen: new Set<string>(), count: 0 };
      byEmoji.set(emoji, entry);
      groups.push({ emoji, count: 0, actors: entry.actors });
    }
    for (const actor of parsedActors) {
      const key = `${actor.kind}:${actor.id.toLowerCase()}`;
      if (entry.seen.has(key)) continue;
      entry.seen.add(key);
      entry.actors.push(actor);
    }
    const declaredCount =
      typeof obj.count === "number" && Number.isSafeInteger(obj.count) && obj.count > 0 ? obj.count : 0;
    entry.count = Math.max(entry.count, declaredCount, entry.actors.length);
  }

  return groups.map((group) => {
    const entry = byEmoji.get(group.emoji)!;
    return {
      emoji: group.emoji,
      count: Math.max(entry.count, entry.actors.length),
      actors: entry.actors,
    };
  });
}

function parseTimestampMicros(iso: string): bigint | null {
  const ms = Date.parse(iso.replace(/(\.\d{3})\d+/, "$1"));
  if (Number.isNaN(ms)) return null;
  const fracMatch = /\.(\d+)/.exec(iso);
  const frac = fracMatch ? fracMatch[1]!.padEnd(6, "0").slice(0, 6) : "000000";
  const subMsMicros = Number.parseInt(frac.slice(3, 6), 10);
  return BigInt(ms) * 1000n + BigInt(Number.isNaN(subMsMicros) ? 0 : subMsMicros);
}

/**
 * Group flat rows from `swarm_read.signal_reactions` into per-signal `SignalReactionGroup[]`
 * keyed by lowercased `signal_id`. Preserves Postgres ordering (`created_at, reaction_id`) so
 * emoji groups appear in first-added order and actors appear oldest first. Malformed rows are
 * dropped cleanly.
 */
export function groupSignalReactionRows(rows: unknown): Map<string, SignalReactionGroup[]> {
  const result = new Map<string, SignalReactionGroup[]>();
  if (!Array.isArray(rows)) return result;

  interface ParsedRow {
    readonly signalId: string;
    readonly actor: SignalReactionActor;
    readonly emoji: string;
    readonly at: bigint;
    readonly reactionId: string;
  }

  const parsed: ParsedRow[] = [];
  for (const raw of rows) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) continue;
    const row = raw as Record<string, unknown>;
    if (typeof row.signal_id !== "string" || row.signal_id.length === 0) continue;
    if (row.kind !== "user" && row.kind !== "agent") continue;
    if (typeof row.id !== "string" || row.id.length === 0) continue;
    const emoji = normalizeReactionEmoji(row.emoji);
    if (emoji === null) continue;
    if (typeof row.created_at !== "string") continue;
    const at = parseTimestampMicros(row.created_at);
    if (at === null) continue;
    parsed.push({
      signalId: row.signal_id.toLowerCase(),
      actor: { kind: row.kind, id: row.id },
      emoji,
      at,
      reactionId: typeof row.reaction_id === "string" ? row.reaction_id : "",
    });
  }

  parsed.sort((left, right) => {
    if (left.at < right.at) return -1;
    if (left.at > right.at) return 1;
    return left.reactionId < right.reactionId ? -1 : left.reactionId > right.reactionId ? 1 : 0;
  });

  const seenPerSignal = new Map<string, Map<string, { actors: SignalReactionActor[]; actorKeys: Set<string> }>>();
  for (const row of parsed) {
    let byEmoji = seenPerSignal.get(row.signalId);
    if (!byEmoji) {
      byEmoji = new Map();
      seenPerSignal.set(row.signalId, byEmoji);
    }
    let group = byEmoji.get(row.emoji);
    if (!group) {
      group = { actors: [], actorKeys: new Set<string>() };
      byEmoji.set(row.emoji, group);
    }
    const actorKey = `${row.actor.kind}:${row.actor.id.toLowerCase()}`;
    if (group.actorKeys.has(actorKey)) continue;
    group.actorKeys.add(actorKey);
    group.actors.push(row.actor);
  }

  for (const [signalId, byEmoji] of seenPerSignal) {
    const groups: SignalReactionGroup[] = [];
    for (const [emoji, group] of byEmoji) {
      groups.push({ emoji, count: group.actors.length, actors: group.actors });
    }
    result.set(signalId, groups);
  }
  return result;
}

/** True when the signed-in user is among this reaction group's reactors. */
export function hasViewerReacted(group: SignalReactionGroup, viewerUserId: string | null): boolean {
  if (!viewerUserId) return false;
  const viewerLower = viewerUserId.toLowerCase();
  return group.actors.some((actor) => actor.kind === "user" && actor.id.toLowerCase() === viewerLower);
}

/**
 * Pure optimistic / rollback toggle for one `(emoji, viewerUserId)` pair on a message's
 * reaction groups. Leaves all other emojis and actors untouched so concurrent toggles on
 * distinct emojis compose without clobbering each other.
 */
export function applyReactionToggle(
  groups: readonly SignalReactionGroup[] | undefined,
  input: {
    readonly emoji: string;
    readonly viewerUserId: string;
    readonly mode: "add" | "remove";
  },
): SignalReactionGroup[] {
  const emoji = normalizeReactionEmoji(input.emoji);
  const current = groups ? [...groups] : [];
  if (emoji === null || !input.viewerUserId) return current;
  const viewerLower = input.viewerUserId.toLowerCase();
  const idx = current.findIndex((group) => group.emoji === emoji);

  if (input.mode === "add") {
    if (idx === -1) {
      return [
        ...current,
        {
          emoji,
          count: 1,
          actors: [{ kind: "user", id: input.viewerUserId }],
        },
      ];
    }
    const existing = current[idx]!;
    if (hasViewerReacted(existing, input.viewerUserId)) return current;
    const nextActors: SignalReactionActor[] = [...existing.actors, { kind: "user", id: input.viewerUserId }];
    const nextGroup: SignalReactionGroup = {
      emoji: existing.emoji,
      count: Math.max(existing.count + 1, nextActors.length),
      actors: nextActors,
    };
    return [...current.slice(0, idx), nextGroup, ...current.slice(idx + 1)];
  }

  // mode === "remove"
  if (idx === -1) return current;
  const existing = current[idx]!;
  if (!hasViewerReacted(existing, input.viewerUserId)) return current;
  const nextActors = existing.actors.filter(
    (actor) => !(actor.kind === "user" && actor.id.toLowerCase() === viewerLower),
  );
  const nextCount = Math.max(0, existing.count - 1);
  if (nextActors.length === 0 || nextCount === 0) {
    return [...current.slice(0, idx), ...current.slice(idx + 1)];
  }
  const nextGroup: SignalReactionGroup = {
    emoji: existing.emoji,
    count: Math.max(nextCount, nextActors.length),
    actors: nextActors,
  };
  return [...current.slice(0, idx), nextGroup, ...current.slice(idx + 1)];
}

/** Human-readable refusal copy for a failed `add_reaction` / `remove_reaction` command. */
export function reactionErrorMessage(error: unknown): string {
  const code = typeof (error as { code?: unknown } | null)?.code === "string"
    ? (error as { code: string }).code
    : "";
  const detail = typeof (error as { detail?: unknown } | null)?.detail === "string"
    ? (error as { detail: string }).detail
    : null;
  if (code === "reaction_limit_reached") {
    return detail && detail.trim().length > 0
      ? detail.trim()
      : `You already have ${SIGNAL_REACTION_MAX_PER_ACTOR} reactions on this message. Remove one to add another.`;
  }
  if (code === "signal_not_found") {
    return "That message is no longer available.";
  }
  return "Could not save that reaction.";
}

/** Join names naturally ("A", "A and B", "A, B and C"), capping long lists cleanly. */
export function joinReactionNames(names: readonly string[], maxShown = 5): string {
  if (names.length === 0) return "";
  if (names.length === 1) return names[0]!;
  if (names.length <= maxShown) {
    return `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
  }
  const shown = names.slice(0, maxShown);
  const remaining = names.length - maxShown;
  return `${shown.join(", ")} and ${remaining} ${remaining === 1 ? "other" : "others"}`;
}

/** Who reacted, putting "you" first when the viewer is among them. */
export function formatReactionActors(
  group: SignalReactionGroup,
  viewerUserId: string | null,
  nameOf: (actor: SignalReactionActor) => string,
): string {
  const viewerLower = viewerUserId ? viewerUserId.toLowerCase() : null;
  const mine = viewerLower !== null && group.actors.some((actor) => actor.kind === "user" && actor.id.toLowerCase() === viewerLower);
  const others = group.actors
    .filter((actor) => !(viewerLower !== null && actor.kind === "user" && actor.id.toLowerCase() === viewerLower))
    .map(nameOf);
  return joinReactionNames([...(mine ? ["you"] : []), ...others]);
}

/** Accessible name for a reaction pill button. */
export function reactionPillAriaLabel(
  group: SignalReactionGroup,
  actorsLabel: string,
  reactedByViewer: boolean,
): string {
  const who = actorsLabel ? `, ${actorsLabel}` : "";
  return `${group.emoji} ${group.count}${who}; ${reactedByViewer ? "remove yours" : "add yours"}`;
}

/** Next focused emoji index for arrow / Home / End navigation inside the reaction grid. */
export function reactionPickerMove(key: string, index: number, total: number, columns: number): number | null {
  if (total < 1 || columns < 1) return null;
  switch (key) {
    case "ArrowRight":
      return (index + 1) % total;
    case "ArrowLeft":
      return (index - 1 + total) % total;
    case "ArrowDown":
      return Math.min(index + columns, total - 1);
    case "ArrowUp":
      return Math.max(index - columns, 0);
    case "Home":
      return 0;
    case "End":
      return total - 1;
    default:
      return null;
  }
}
