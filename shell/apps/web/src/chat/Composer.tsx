import { ArrowUpIcon, AtSignIcon } from "lucide-react";
import { useId, useMemo, useRef, useState } from "react";
import { isBlankWhitespace } from "../../../../packages/contracts/src/index.ts";
import { Avatar, Button, ComposerSurface, Kbd, cn } from "../kit/index.ts";
import { applyMention, mentionMatches, mentionQueryAt, type MentionCandidate } from "./mention-query.ts";

export interface ComposerProps {
  /** Accessible name and placeholder, for example "Message #launch-plan". */
  readonly label: string;
  /** Where this composer writes. A draft is kept per place while the app is open. */
  readonly draftKey: string;
  /** Rejects when the message was not sent; the text then stays in the field. */
  readonly onSend: (body: string) => Promise<void>;
  /** Who can be mentioned here. Omitted where a message carries no mentions (a direct message). */
  readonly people?: readonly MentionCandidate[];
  /** Tighter chrome for the thread panel. */
  readonly compact?: boolean;
}

const drafts = new Map<string, string>();
const coarsePointer = () => typeof window !== "undefined" && window.matchMedia("(pointer: coarse)").matches;
const NOT_SENT = "Not sent. Your message is still here.";

/**
 * Message composer on the upstream composer surface.
 * Return sends, Shift+Return adds a line; on touch Return adds a line and the button sends.
 * Cmd or Ctrl+Return sends everywhere. While the mention list is open, Return picks from it.
 */
export function Composer({ label, draftKey, onSend, people, compact = false }: ComposerProps) {
  const fieldRef = useRef<HTMLTextAreaElement>(null);
  const listId = useId();
  const [draft, setDraft] = useState(() => drafts.get(draftKey) ?? "");
  const [caret, setCaret] = useState(() => (drafts.get(draftKey) ?? "").length);
  /** The at sign whose list was closed with Escape; it stays closed until another is typed. */
  const [dismissedAt, setDismissedAt] = useState<number | null>(null);
  const [activeIndex, setActiveIndex] = useState(0);
  const [sending, setSending] = useState(false);
  /** Why the last send did not go, or null. */
  const [failed, setFailed] = useState<string | null>(null);
  /** The list belongs to typing: it is open only while the field has focus. */
  const [focused, setFocused] = useState(false);
  const blank = isBlankWhitespace(draft);

  const query = useMemo(() => (people ? mentionQueryAt(draft, caret) : null), [people, draft, caret]);
  const matches = useMemo(
    () => (people && query && query.start !== dismissedAt ? mentionMatches(people, query.query) : []),
    [people, query, dismissedAt],
  );
  // Without this a saved draft ending in "@bu" would greet the reader with an open list, and a
  // list would stay up after the reader had moved on to something else.
  const menuOpen = focused && matches.length > 0;
  const active = Math.min(activeIndex, Math.max(0, matches.length - 1));

  const write = (value: string) => {
    setDraft(value);
    if (value) drafts.set(draftKey, value);
    else drafts.delete(draftKey);
  };

  /** Set the text and put the caret somewhere in it, keeping focus in the field. */
  const place = (value: string, position: number) => {
    write(value);
    setCaret(position);
    requestAnimationFrame(() => {
      fieldRef.current?.focus();
      fieldRef.current?.setSelectionRange(position, position);
    });
  };

  const pick = (person: MentionCandidate) => {
    if (!query) return;
    const next = applyMention(draft, caret, query.start, person.name);
    place(next.text, next.caret);
    setActiveIndex(0);
    if (failed) setFailed(null);
  };

  const send = async () => {
    if (blank || sending) return;
    setSending(true);
    setFailed(null);
    try {
      await onSend(draft.trim());
      write("");
      setCaret(0);
      setDismissedAt(null);
    } catch (error) {
      // Not sent: the text stays so nothing typed is lost. A send stopped before it left says why.
      setFailed(error instanceof Error && error.name === "ChatSendRefusedError" ? error.message : NOT_SENT);
    } finally {
      setSending(false);
      fieldRef.current?.focus();
    }
  };

  return (
    <ComposerSurface.Shell data-compact={compact || undefined} className={cn("max-w-none", compact ? "px-3 pb-3" : "px-3 pb-4 md:px-pad-header")}>
      <form
        data-slot="composer"
        className="relative w-full max-w-[calc(var(--spacing-message-max)+48px)]"
        onSubmit={(event) => {
          event.preventDefault();
          void send();
        }}
      >
        {menuOpen ? (
          <ul id={listId} role="listbox" aria-label="People and agents" data-slot="mention-menu">
            {matches.map((person, index) => (
              <li
                key={`${person.kind}-${person.id}`}
                id={`${listId}-${index}`}
                role="option"
                aria-selected={index === active}
                data-active={index === active || undefined}
                // Keep focus in the text area: pick on pointer down, before blur.
                onPointerDown={(event) => {
                  event.preventDefault();
                  pick(person);
                }}
                onPointerEnter={() => setActiveIndex(index)}
              >
                <Avatar id={person.id} name={person.name} size="xs" shape={person.kind === "agent" ? "tile" : "round"} />
                <span className="min-w-0 flex-1 truncate">{person.name}</span>
                {person.kind === "agent" ? <span data-slot="mention-kind">agent</span> : null}
              </li>
            ))}
          </ul>
        ) : null}

        <ComposerSurface.Host>
          <ComposerSurface.Main className="flex flex-col">
            <textarea
              ref={fieldRef}
              data-slot="composer-input"
              rows={1}
              aria-label={label}
              placeholder={label}
              role={people ? "combobox" : undefined}
              aria-autocomplete={people ? "list" : undefined}
              aria-expanded={people ? menuOpen : undefined}
              aria-controls={menuOpen ? listId : undefined}
              aria-activedescendant={menuOpen ? `${listId}-${active}` : undefined}
              value={draft}
              onChange={(event) => {
                const value = event.currentTarget.value;
                const at = event.currentTarget.selectionStart ?? value.length;
                write(value);
                setCaret(at);
                setActiveIndex(0);
                // A list closed with Escape stays closed only for that at sign. Once it is gone, or
                // another is being typed, the next one opens the list again.
                if (dismissedAt !== null && mentionQueryAt(value, at)?.start !== dismissedAt) setDismissedAt(null);
                if (failed) setFailed(null);
              }}
              onSelect={(event) => setCaret(event.currentTarget.selectionStart ?? 0)}
              onFocus={(event) => {
                setFocused(true);
                setCaret(event.currentTarget.selectionStart ?? event.currentTarget.value.length);
              }}
              onBlur={() => setFocused(false)}
              onKeyDown={(event) => {
                // An input method commits its text with Return; Safari reports that as keyCode 229.
                if (event.nativeEvent.isComposing || event.keyCode === 229) return;
                if (menuOpen) {
                  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
                    event.preventDefault();
                    const step = event.key === "ArrowDown" ? 1 : -1;
                    setActiveIndex((active + step + matches.length) % matches.length);
                    return;
                  }
                  // While the list is open Return picks. It never sends: a half-typed name would go out untagged.
                  if (event.key === "Enter" || event.key === "Tab") {
                    event.preventDefault();
                    pick(matches[active]!);
                    return;
                  }
                  if (event.key === "Escape") {
                    event.preventDefault();
                    setDismissedAt(query?.start ?? null);
                    return;
                  }
                }
                if (event.key !== "Enter" || event.shiftKey) return;
                // On touch keyboards Return is the only way to add a line; the button sends.
                if (coarsePointer() && !(event.metaKey || event.ctrlKey)) return;
                event.preventDefault();
                void send();
              }}
            />
            <div data-slot="composer-bar" className={cn("flex items-center justify-between gap-2 pr-1.5 pb-1.5", people ? "pl-1.5" : "pl-3.5")}>
              <div className="flex min-w-0 items-center gap-1.5">
                {people ? (
                  <Button
                    tone="quiet"
                    size="xs"
                    iconOnly
                    aria-label="Mention someone"
                    onClick={() => {
                      const at = fieldRef.current?.selectionStart ?? draft.length;
                      const needsSpace = at > 0 && !/[\s([]/u.test(draft[at - 1] ?? " ");
                      const inserted = `${needsSpace ? " " : ""}@`;
                      setDismissedAt(null);
                      place(draft.slice(0, at) + inserted + draft.slice(at), at + inserted.length);
                    }}
                  >
                    <AtSignIcon />
                  </Button>
                ) : null}
                {/* It wraps: a reason that is cut off on a phone tells the person nothing to do. */}
                <span role={failed ? "alert" : undefined} data-slot="composer-status" className="min-w-0 py-0.5 text-needs-you-ink text-xs leading-snug">
                  {failed}
                </span>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <Kbd data-composer-hint="">↵</Kbd>
                <Button type="submit" tone="primary" size="sm" iconOnly aria-label="Send" disabled={blank || sending}>
                  <ArrowUpIcon />
                </Button>
              </div>
            </div>
          </ComposerSurface.Main>
        </ComposerSurface.Host>
      </form>
    </ComposerSurface.Shell>
  );
}
