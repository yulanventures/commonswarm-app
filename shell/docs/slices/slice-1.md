# Slice 1: token foundation, kit, app shell, sign-in

Loop for every slice: layout spec in words, build, real Chromium captures, list five things a
default shadcn page also has, fix each, repeat until the list is empty. This file holds the spec
and the critique log for Slice 1.

## Layout spec (written before the build)

All values are `style.md` tokens. Dark only. No taglines, helper text or secondary labels.

### Desktop shell (768px and wider)

Three full-height bands with no page margin and no global top bar.

1. **Workspace rail**, 56px, sidebar fill, hairline on its right edge.
   - Top: one 36px tile per workspace, 10px radius, monogram on the avatar palette colour
     for that workspace. Tiles are 8px apart and start 10px from the top.
   - The active workspace has a 3px amber bar on the rail's left edge, the height of the
     tile, with rounded right corners. Inactive tiles are dimmed to 72% and return to full on hover.
   - Bottom: the signed-in person's round 28px avatar. It opens the account menu
     (accounts, settings, sign out). Nothing else lives at the bottom.
   - Every tile has a tooltip with the workspace name, on the right.

2. **Navigation column**, 280px by default, sidebar fill, hairline on its right edge. The rail
   and this column are one upstream sidebar (336px), so the upstream resize handle, collapse
   shortcut and phone drawer apply to both.
   - Header, 56px: workspace name on the left (14px, weight 650, ink, tight tracking). On the
     right, one 28px search button showing a `⌘K` keycap.
   - First block, no heading: Waiting on you, Agents, Brain, Files, Invitations. Rows are 32px,
     13px text, 8px radius, 18px leading icon, 8px inset. Waiting on you carries an orange count.
     Invitations carries a neutral count.
   - Channels: 12px muted heading with an add button at its right end. Rows lead with `#`
     (a lock for private channels). Unread rows are ink at weight 600 with a neutral count.
   - Direct messages: 12px muted heading. Rows lead with an 18px avatar.
   - One selection marker (active fill, 8px radius) glides between rows in 120ms.
   - Nothing at the bottom. A connection row appears there only while reconnecting.

3. **Stage**, the rest, ground fill.
   - Header, 56px, hairline below, 24px inset: the current place on the left (`#` and channel
     name, or the section name) at 14px weight 650. No subtitle. Actions sit on the right.
   - Body: the section view fills the remaining height and scrolls on its own.

### Phone shell (under 768px)

- Top bar, 56px: sidebar button (44px target) on the left, then the place name at 17px.
- The sidebar button opens the upstream drawer holding the rail and the navigation column.
- Bottom bar, 78px including the safe area: Messages, Waiting, Agents, Brain. Each is an icon
  over an 11px label in a 44px or taller target. The active tab is ink with an amber 2px bar
  above the icon; the others are muted. Waiting shows the orange count on its icon.
- The body scrolls between the two bars.

### Sign-in (signed out)

The sign-in screen is the app's own frame with nothing in it yet, so signing in fills the
frame instead of replacing a card.

- The rail, the navigation column and the stage header are drawn as on the desktop shell, as
  hairlines and fills only.
- Rail top: the CommonSwarm mark tile (amber fill, dark monogram), in the first workspace slot.
- Navigation header: the word CommonSwarm where a workspace name will be.
- Stage body, top-left, 24px from the header line and the left edge: a 320px column holding
  "Sign in" at 22px, then two 42px buttons 8px apart: Continue with GitHub (amber) and
  Continue with Google (secondary), each with its provider mark on the left.
- A sign-in error appears between the heading and the buttons as one line on the needs-you
  surface. Its row is not reserved; it is rare and pushes the buttons down.
- Phone: no rail or navigation column. A 56px top bar holds the mark and the word
  CommonSwarm. The column fills the width with 16px margins, and the buttons keep 42px height
  inside 44px targets.

### Kit sheet (capture only)

One page showing every kit part in every tone and size on the three surfaces (sidebar, ground,
raised), plus an open dialog and an open menu. It exists so captures and the token audit cover
parts that a seeded workspace does not show.

## Critique log

Each round is one full capture set from the production-mode capture build. The final set is 49
captures: 16 states at 1440x900, 1280x800 and 390x844, plus the phone drawer. The token audit,
the CSP check and the 44px touch audit run on all 49 by machine. A person-style review looks at
fewer; each round below says which captures were actually looked at.

### Round 0: token audit before looking

The audit failed before any screenshot was judged. Fixed, each with a guard:

- Nav row labels rendered in the wrong ink: `tailwind-merge` read the custom size `text-row` as
  a colour and dropped the real colour class. The size is now registered with the merge config.
- Muted text and borders computed as `oklab(...)` instead of token values, because upstream
  derives them through a contrast colour mix. The derived variables are now assigned directly.
- Dialog and drawer scrims kept a 4px blur. The minifier collapsed a prefixed and unprefixed
  `backdrop-filter` pair into the prefixed one, which Chromium ignores. Only the unprefixed
  property is written now, and a test forbids the prefixed one.
- The dialog action button kept upstream's inset highlight because its `data-slot` differs
  from a plain button. It is now covered by the flat-control rule.
- The primitives library injects a `<style>` element at runtime, which `style-src 'self'`
  blocks. The kit root disables that and ships the two rules as static CSS.

### Round 1

Five things a default shadcn page also has:

1. Icon-and-label nav rows that carry no live information. Fixed: Waiting on you shows the
   orange count, Agents shows a live working count, unread rows change weight.
2. A list pinned to the top with dead space above the input. Fixed: the timeline rests on the
   composer and opens at the newest message.
3. A textarea next to a text "Send" button. Fixed: one composer surface with an icon send
   that is neutral when empty and amber when there is text, plus a shortcut keycap.
4. A disabled primary button drawn as the active colour at reduced opacity. Fixed: inactive
   controls have their own neutral fill and muted ink.
5. An invalid field shown only by the message under it. Fixed: the field edge takes the
   needs-you colour, and the message row is reserved so nothing shifts.

Also fixed: sidebar was 256px instead of the 336px token, every message was a bordered card
with a boxed Reply button and a raw kind label, timestamps were ISO strings, "1 replies".

### Round 2

1. A dialog with both a corner X and a Cancel button. Fixed: no X. Cancel, Esc and the scrim
   close it.
2. A focused field with a coloured border and a ring. Fixed: one 2px outline, neutral border.
3. A text button under every row on touch. Fixed: one quiet icon action in the row's corner.
4. A keyboard shortcut hint shown on touch devices. Fixed: hidden on coarse pointers.
5. A sign-in card centred on an empty page. Avoided by design and confirmed in capture: the
   signed-out screen is the app's own frame with sign-in where the conversation will be.

### Round 3

Looked at: sign-in, sign-in with the focus ring, new channel and reconnecting on desktop; the
kit sheet at 1280; workspace, new channel, sign-in error and agents on the phone. Nothing left
that a default shadcn page also has. What remains shared with other tools is the genre (a rail,
a channel list, a timeline, a composer), not a default.

### Round 4: behaviour and release path

Found by exercising the app instead of looking at it:

- **Sidebar resize did nothing.** The app frame passed its own `data-slot` to the upstream
  sidebar wrapper, and the upstream resize handle finds its wrapper by that attribute. Removed.
  The capture run now drags the handle and reloads: 336px to 416px, and 416px after reload.
- **The dragged width was not restored.** Upstream writes the width but leaves restoring it to
  the caller. The frame now reads it on load.
- **Touch targets under 44px**: workspace tiles, the account button, menu rows, inputs and
  every old control. All raised on coarse pointers; the capture run now fails on any target
  under 44px on the phone viewport.
- **The release validator would have refused the build twice**: it pins the exact
  `<html lang="en">` tag, and it reads a `url()` nested inside upstream's grain-texture data URI
  as a missing asset. The dark class is now set by the entry module, the texture value is
  replaced in the built CSS, and the build check applies the validator's own `url()` rule.

Looked at in this round: brain, files, invitations and settings on desktop; thread, settings,
brain, account menu and invitations on the phone.

Not looked at by eye, checked by machine only: the 1280x800 set apart from the kit sheet and
reconnecting, and the waiting, agents and palette states on the phone after the last changes.

Still on the old markup, restyled on tokens only, and rebuilt in later slices: the to-do list,
agents table, brain, files, invitations, settings, local execution pane and command palette.

### Departures from the spec

- No unread dot on workspace tiles: the workspace list carries no unread count yet.
- `style.md` has no red. Errors and destructive actions use the needs-you family. This needs
  a ruling: add a danger colour to `style.md`, or keep one attention colour.
