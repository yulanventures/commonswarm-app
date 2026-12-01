# Mentions, end to end

A mention is a word in the message that names a person or an agent, and a row the server stores
beside the message. The word is what the reader sees. The row is who is told. This slice makes
the two agree: the app sends the rows for the words, and draws a chip only where a stored row
says so.

## What the server does (read, not assumed)

- A public post carries `mentions`: a list of `{kind: "user" | "agent", id}`, eight at most.
  A direct message never carries the key, and is refused if the list is not empty.
- With an empty list the server mentions the channel's lead agent, as it does for the site.
- Anyone named has to be live in the workspace, or the whole post is refused with a bare 403.
- A reply in a thread reaches the agents already in that thread. The server adds those rows
  itself (`source: "thread"`). The web client sends nothing extra; only the CLI and the MCP
  server add the reply's author themselves.
- History returns each message's rows: `{position, kind, id, source}`. `source` is `author` for
  the ones the sender named, `lead` and `thread` for the ones the server added.

## Rules

1. **One parser.** The app reads tags with the repository's shared parser
   (`src/protocol/mention-address.ts`) and builds the list of people and agents with the function
   the site uses (`src/protocol/mention-targets.ts`), so a name means the same thing in every
   client. The app adds no parsing of its own.
2. **Never drop a tag in silence.** A name two people share, or a ninth mention, stops the send
   and says why; the text stays. So does a tag typed while the list of people or agents failed
   to load, because it would go out untagged and wake the lead agent instead.
3. **Chips come from the stored rows.** A chip is drawn only for a row with `source: "author"`,
   and only where the body spells that name. An `@word` that names nobody stays plain text. Rows
   the server added have no word in the body and draw nothing. Code and links are left alone.
4. **A direct message has no mentions.** No picker and no chips there: everyone in it is told
   already.
5. **Names are untrusted text.** A name is only ever put in the composer as text and drawn as a
   text node.

## Layout, in words

**The picker.** Typing `@` at the start of a word opens a list directly above the composer,
left edge on the composer's left edge, at most 300px wide and never wider than the composer.
It is a popover surface: the popover fill, the standard border, the surface radius and the
popover shadow. It holds at most six rows. Each row is one line at the medium row height (touch
height on a phone): a 20px avatar (round for a person, a rounded tile for an agent), the name in
the small text size, and for an agent the word "agent" in the badge size and muted ink at the
right edge. The active row has the menu-active fill. Nothing else: no heading, no helper line,
no empty state. When nobody matches, the list is not there.

Names that begin with what was typed come first, then names that contain it. Two people who
share a name each show their label, which is the name plus a short id, so either can be picked.

**Keys.** Down and Up move through the list and wrap. Return and Tab pick the active row; while
the list is open Return never sends. Escape closes it and leaves the text. A pick replaces the
`@` and what was typed after it with `@Name` and one space, and puts the caret after the space.

**The button.** A quiet icon button with the at sign sits at the left of the composer bar. It
types an `@` at the caret (with a space before it when one is needed), which opens the list.
On a phone this is the way in, since the at sign is two taps away on most keyboards. In a
direct message the button is not there.

**When a send is stopped.** The status line in the composer bar, which already says "Not sent.
Your message is still here.", says the reason instead: which name is shared, or that a message
mentions at most eight. It is the needs-you ink and it wraps, so the whole sentence, with what
to do, can be read on a phone.

**Focus.** The list belongs to typing. It is open only while the field has focus: not on
arriving at a place whose draft ends in an at sign, and not after the reader has clicked
somewhere else.

**The chip.** In a message body a mention is the same text with the tag radius, 4px of padding
on each side, the subtle fill behind it and the primary ink, at weight 550. A mention of the
reader, or of one of the reader's own agents, uses the accent tint and accent ink instead:
amber is kept for the reader's own name, so it can be found by eye in a long channel. A chip is
not a button and takes no focus.

## Critique log

Captures at 1440x900, 1280x800 and 390x844 (`mention-menu`, `workspace`, `thread`, `dm`).

Pass 1, against the spec:

1. **Every mention was amber.** A channel full of names read as a channel full of alerts, and
   the reader's own name was lost among them. Amber is now only the reader, or one of the
   reader's own agents; everyone else is the subtle fill with the primary ink.
2. **A list closed with Escape stayed closed.** It was remembered by the position of the at
   sign, so after Escape at the start of an empty field, a new at sign in the same place opened
   nothing. It now stays closed only for that at sign. A behaviour claim covers it.
3. **The channel composer was announced as a plain text box** while it controlled a list. It is
   a combobox where mentions exist, and stays a text box in a direct message.

4. **The list had no focus condition.** It was open on arriving at a place whose saved draft
   ended in an at sign, and it stayed up after the reader clicked elsewhere. It is open only
   while the field has focus. Two behaviour claims cover it.
5. **The reason a send was stopped was one truncated line.** On a phone it lost the part that
   says what to do. It wraps now, and the sentences are shorter.
6. **Two specced states had never been drawn**: the labelled rows for a shared name and the
   stopped send. The seed has two people called Sam Ortiz and there is a capture of each.

Pass 2, five things a default component page also has, checked one by one:

1. A heading or a helper line inside the list ("People", "Type to search"). Not there.
2. An empty state inside the list ("No results"). When nobody matches, the list is not drawn.
3. Default row height and radius. Rows are the medium row height (touch height on a phone) with
   the small radius; the surface has the surface radius and the popover shadow.
4. A pill-shaped, fully rounded mention chip. The chip has the tag radius and sits on the text
   baseline like the words it is.
5. A separate icon for agents. The avatar's shape says it (a tile), with the word "agent" once
   at the right edge.

Nothing left on the list.

Known and left alone: the list offers the reader's own name, as the site's does.
