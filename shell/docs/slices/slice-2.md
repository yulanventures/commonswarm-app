# Slice 2: channels, direct messages and threads

Loop: layout spec in words, build, real Chromium captures, five default-shadcn tells listed and
fixed, repeat until none. All values are `style.md` tokens.

## What comes from where

Measured before building. Upstream's markdown renderer, timeline and composer each import 480
to 630 files, because they are written against upstream's own data model and server. They
cannot be taken whole. What stands alone was taken; the rest is CommonSwarm's.

| Part | Source |
|---|---|
| `.chat-markdown` typography, code block and table styles | Upstream stylesheet (mirrored in Slice 1) |
| Splitting a long message into stable blocks | Upstream `markdownStreamBlocks`, mirrored |
| Composer chrome | Upstream `ComposerSurface`, mirrored |
| Day dividers | Upstream `TimelineSystemDivider`, mirrored |
| Telling a person's upward scroll from layout shifts | Upstream `timelineScrollTarget`, mirrored |
| Markdown parsing | CommonSwarm, on the public `unified` and `remark` packages |
| Sanitizing | CommonSwarm, `hast-util-sanitize` with a GitHub-style schema |
| Message runs, threads, Brain links, composer behaviour | CommonSwarm |

Two upstream pieces were looked at and left out on purpose:

- **Upstream's markdown parser** is a WebAssembly module. The shell's `script-src 'self'` does
  not allow WebAssembly to compile, and upstream's own fallback without it is plain escaped
  text. Using it means loosening the CSP, which is a security decision, not a slice detail.
- **Upstream's render-to-islands step** writes static HTML through `dangerouslySetInnerHTML`.
  The shell forbids that everywhere, mirror included. Messages render to React elements.

## Layout spec (written before the build)

### Timeline

- One scrolling column in the stage, resting on the composer: a short conversation sits at the
  bottom. It opens at the newest message and follows new ones while the reader is at the end.
- Text measure 640px. Rows start at the header's 24px inset: a 36px avatar column, 12px gap,
  then text. Rows bleed 12px each side so the hover fill has an edge.
- **Day divider** between days: a hairline with a centred label (Today, Yesterday, or the date).
- **Run header**: avatar (round for a person, tile for an agent), name at 14px weight 650, time
  at 12px muted. A question carries an "Asks you" pill; a status carries "Working".
- **Run continuation**: a message from the same author within five minutes has no header. Its
  time appears in the avatar column on hover. A question, a status, a thread and a new day
  always start a new header.
- A line break typed in the composer is a line break in the message.
- **Body**: markdown at 15px in prose ink. Inline code and fenced blocks on the elevated fill in
  the mono face; a fenced block has a one-line bar with its language and a copy button. Tables
  scroll sideways inside their own box. Remote images render as links (the CSP blocks them).
- **Brain links** are chips that open the topic.
- **Thread line** under a message with replies: the reply count in accent ink, then the last
  reply's time when it is loaded. It opens the thread.
- **Row actions** appear on hover at the row's top-right as one small raised group: reply in
  thread, copy text. On touch only the reply action shows, quiet, in the same corner.
- **Scrolled up with new messages below**: a "New messages" pill at the bottom centre of the
  timeline. It jumps to the end.
- **Earlier messages**: one quiet button at the top when there are more.
- **Empty place**: the channel glyph and name at 22px, resting on the composer. No sentence.

### Composer

- Upstream composer surface at the timeline's measure, 16px radius, elevated fill.
- A text area that grows with its content to 240px, then scrolls.
- Bar under the text: on the right a return keycap and the send button. Send is neutral when
  empty and amber when there is text. A send that fails keeps the text and says so in the bar.
- Return sends. Shift+Return adds a line. On touch, Return adds a line and the button sends.
  Cmd or Ctrl+Return sends everywhere. Nothing sends while an input method is composing.
- A draft stays with its place while the app is open.

### Thread

- Desktop: a 300px panel at the right of the stage (the details width token), hairline on its
  left, raised fill. Header 56px: "Thread" and a close button. Then the root message, a divider
  with the reply count, the replies, and a compact composer.
- Under 900px the thread covers the stage. Its header has a back button.

## Critique log

### Round 0: token audit before looking

- The return keycap lost its token styling: the composer passed its own `data-slot` to the
  upstream keycap, the same mistake as the sidebar wrapper in Slice 1. It now uses its own
  attribute. Never pass `data-slot` to a mirrored component.
- Upstream's divider rules are drawn at 70% of the border colour, which is not a token value.
  They now use the hairline token.
- The touch audit flagged a Brain link chip inside a sentence at 23px tall. Links and chips set
  inside prose are exempt from the 44px floor, as in WCAG 2.5.8; everything else is held to it.

### Round 1

Looked at: hover, thread, mention menu, direct message and empty channel on desktop; channel,
thread, mention menu, direct message and empty channel on the phone.

Found four things a default page also has. A fifth was not there to find.

1. Row actions floating at the far right edge of a full-width row, detached from the text.
   Fixed: a row ends at the reading measure, so the hover fill and the actions sit by the text.
2. Raw link syntax left on show: `[[` and `]]` around a Brain link chip. Fixed: the brackets
   are part of the link and go when the topic becomes a chip.
3. The same wide layout squeezed into a narrow side panel. Fixed: thread rows use a 28px
   avatar column, which gives the text more of a 300px rail.
4. Every row spaced the same whether or not it continues a run. Fixed: a continuation hugs
   the message above it, so a run reads as one block.

### Round 2

Looked at: hover and thread on desktop after the fixes. Nothing new.

### Round 3: review before the PR

An independent review pointed out that the captures and the first behaviour proof ran on a
harness that updated instantly and never failed, which the live controller does not. The
harness now follows the controller: a send resolves later and can fail, a place empties before
its messages load, and an older page is put on top. That and the review found:

- **Two timelines after switching places.** The timeline and the composer shared one React
  key, so the old timeline stayed mounted beside the new one. Found by the proof the moment
  the harness could switch places. Fixed with distinct keys.
- **Mentions reached nobody.** The server takes mention recipients as their own field; the
  shell sends only the text. An `@` menu and mention chips would have promised a delivery that
  does not happen, so both were removed. See "Not built" below.
- **A lone line break was folded into a space.** It is a line break now.
- **Relative links.** The sanitizer's protocol list lets relative, fragment and `//host` links
  through, so a message could navigate inside the app by a relative path. Only absolute http(s)
  and mailto links survive; the rest keep their text. This does not ban an absolute link to the
  app's own address, which is a link as it would be from any site; sign-in stays protected by
  the callback's state and PKCE checks.
- **A thread reply counted as a new channel message**: it could raise the pill or scroll the
  channel. Only root messages count now.
- **A failed or dropped send cleared the draft.** The text now stays and the bar says so.
- **Loading an older page moved the reader.** The reader now stays on the message they were on.
- **The reply count on a root did not move** until the server's count arrived. It now shows
  the larger of the server's count and the replies loaded.
- **"Asks you" on every question.** The record does not say who a question is for. The pill
  says "Question".
- **Upstream's block splitter was written for another parser.** Tested: on seven shapes
  (fenced code with blank lines, loose and nested lists, tables, quotes) block-by-block output
  equals whole-message output, and it declines to split text with reference links.

### Behaviour, exercised in Chromium on the production-mode build

38 claims, all holding. The list with results is written next to the captures as
`chat-behaviour.json`. They cover: opening at the newest message; Return, Shift+Return and
blank sends; line breaks, markdown and a typed `<script>` tag; a new message while scrolled up
and the pill; an older page loading without moving the reader; a thread reply staying in its
thread and not disturbing the channel; drafts per place; a place whose messages load after the
switch; one timeline after switching; and a failed send keeping its text.

The hostile-input test for the sanitizer was run once with the sanitizer removed, to prove it
fails without it. It does, on a `javascript:` link.

### Not built in this slice

- Syntax highlighting in code blocks. Upstream's highlighter is tied to its diff package; it
  comes with diffs in Slice 3.
- **Mentions.** Addressing a message to someone is a server field with its own rules (who can
  be tagged, how many, agent reply chains). It needs the shell's post command to carry it and
  the shared tag parser, then a security check, because it changes who gets woken. Until then
  `@name` is plain text here, so nothing looks delivered that is not.
- Reactions, editing and deleting messages, attachments, and unread markers in the timeline.
- Upstream's rich-text composer. Its logic modules import about 40 files each through the
  upstream contracts package. This slice has a plain-text composer on the upstream surface.

### Cost

The markdown parser adds about 188 kB of script (56 kB gzipped). The web bundle is now 880 kB,
270 kB gzipped.

### Open question

Upstream's own markdown parser would need `'wasm-unsafe-eval'` added to the CSP. That is a
security decision with a real cost. The public parser used here renders the same GFM; what it
lacks is upstream's extras (math, directives, source positions).
