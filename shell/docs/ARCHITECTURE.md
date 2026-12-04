# Shell architecture: a fork that keeps pulling from upstream

The CommonSwarm shell is a fork of `pingdotgg/t3code` (MIT), extended with group chat, a
Slack-like workspace, multiplayer, agent fleets across hosts, and cloud sync against the
CommonSwarm API. This file describes how the fork is laid out so upstream improvements keep
arriving with little friction.

## Why a file-level mirror and not a whole-app copy

The upstream web app is about 2,300 files, and most of them talk to the upstream server over
its own RPC contract. CommonSwarm has a different backend (GoTrue, PostgREST and Realtime), no
upstream server, and none of the upstream sign-in or relay services. Copying the whole app
would mean carrying thousands of files that cannot run here.

So the fork takes upstream **file by file**. Each file that is taken is copied byte for byte
and never edited. Each slice of the rebuild takes the next layer: UI primitives and the theme
architecture first, then the timeline and composer, then diffs and the terminal.

## The three parts

| Part | Where | Rule |
|---|---|---|
| Mirror | `apps/web/upstream/` | Byte-identical upstream files at upstream's own paths. Never edited. |
| Shims | `apps/web/src/upstream-shims/` | CommonSwarm implementations of upstream modules the mirror imports but the shell cannot carry (the settings store, the translation runtime, utilities bound to upstream contracts). Same relative path as the module they replace. |
| CommonSwarm layer | everything else under `apps/web/src/` | The kit (`kit/`), the app frame (`shell/`), views, and styles. |

`UPSTREAM_MIRROR.json` is the manifest: the pinned commit, every mirrored file with its git
blob id, every shim with the upstream blob it replaces and the reason, and the build-time
rewrites of upstream runtime strings.

### How a mirrored file finds a shim

Mirrored files import each other with `~/…` and relative paths. Every lookup tries the shim
root first and the mirror second:

- TypeScript: `paths` (`"~/*": ["./src/upstream-shims/*", "./upstream/src/*"]`) and `rootDirs`
  in `apps/web/tsconfig.json`.
- Vite: `apps/web/vite/upstream-overlay.ts`, which applies the same rule and the rewrites.

A module the shell implements itself therefore replaces the upstream one without touching any
mirrored file. Bare packages are shimmed the same way through `moduleShims`.

### App code uses the kit, not the mirror

`apps/web/src/kit/` is the only folder that imports mirrored primitives. It re-exports them,
wrapped where needed with `style.md` tones and sizes. A test fails if any other app file imports
`~/components/ui/*`, so re-syncing or swapping a primitive touches one folder.

Two rules when wrapping a mirrored primitive:

- Never pass `data-slot` to it. Upstream parts find each other by `data-slot` (the resize
  handle looks up its wrapper that way), and the theme sheet keys its overrides on it.
- Pass classes, not inline styles, unless upstream itself reads the value from an element style.

## Syncing with upstream

```bash
node scripts/check-upstream-sync.mjs          # what changed upstream since the pin
git clone --filter=blob:none https://github.com/pingdotgg/t3code <dir>   # or fetch an existing clone
node scripts/upstream-mirror.mjs sync --from <dir> --advance             # copy, record blobs, move the pin
node scripts/upstream-mirror.mjs verify
```

`check-upstream-sync` lists mirrored files that changed (re-sync them) and shimmed files that
changed (read the upstream change and update the shim if it matters). `sync --advance` also
rewrites `UPSTREAM_PIN.json`; update the commit in `THIRD_PARTY_NOTICES.md` and
`packages/contracts/src/attribution.ts` in the same change (a test holds them in lockstep).

To take a new upstream file: `sync --from <dir> --add <upstream path>`, run the typecheck, and
shim whatever it imports that the shell cannot carry. Prefer leaving a file out over shimming a
store, the router or a brand asset into it.

## Talking to the server

The server accepts exact request shapes: the command edge checks an exact key set, and the read
edge allows a person only some resources. A request the shell invents is refused.

- Chat requests and row shapes live in `packages/runtime/src/chat-wire.ts`, as pure functions.
- The repository's `tests/shell-wire-contract.test.ts` runs the shell's requests, as its own
  transport serializes them, through the server's code: read bodies through the read edge's
  parser, command envelopes through the bundled command edge. Each case keeps a witness, the
  body the shell used to send, which the same code refuses.
- The site suite's `shell-post-parity.test.mjs` compares each command with the one the site
  client builds for the same place. The site is the client in production, so it is the reference.
- Test doubles return rows with the fields the SQL builds and no others.

Four things about chat state that are easy to get wrong:

- **New messages.** The web transport has no realtime channel. The open place is read again
  every five seconds while the tab is visible, and the lists every thirty. A timed read that
  fails says nothing unless the session has expired.
- **Where "newer" starts.** Newer rows are asked for from the newest row of a page the server
  returned (`next_after`), never from the list on screen. This person's own message can be on
  screen ahead of one that landed a moment before it; asking from there steps over that one
  for good. After a post the app reads what is newer, and the list is kept in the server's
  order: time to the millisecond, then id.
- **Unread counts.** The `conversations` read's count is the person's unread for every kind of
  place. A channel read moves the channel cursor and a trigger mirrors it to the conversation
  cursor the count is measured from.
- **Read markers.** `conversation_mark_read` is one command for every kind of place, and it
  moves the same read position the site uses. The controller never sends it on its own: a
  timed read that brings a message is not the person reading it. The app sends it only when
  the tab is showing, the reader is at the newest message and the timeline is what is on top
  where it sits, through the newest row the server has paged, once for each position. A
  reader further up has not read what is below; a thread laid over the timeline on a phone,
  the navigation drawer or a dialog means the timeline is not being read, and the report is
  held until it shows again (`Timeline.tsx`, `isShown`).

**Mentions.** Who a body names is read by the repository's shared parser
(`src/protocol/mention-address.ts`) against the list the shared roster function builds
(`src/protocol/mention-targets.ts`, the one the site uses), so a name means the same thing in
every client. Shared code the app needs goes in `src/protocol`, not under `site/`: a file under
`site/` that imports anything is resolved through the site's TypeScript config, which the
shell-only release build cannot load. The app
sends the list on a channel post and never on a direct message; it sends nothing extra on a
thread reply, because the server adds the agents already in the thread. A send that cannot name
who it means (a shared name, a ninth mention, people not loaded) is not sent. A chip is drawn
only for a stored row the sender wrote. Spec and rules: `docs/slices/mentions.md`.

**Invitations.** Reviewing and accepting an invitation addressed to the signed-in person runs
the repository's shared controller over the shared client (`src/cloud/human-invite-controller.ts`,
`human-invitation-transport.ts`), the same two the site uses. The app binds the client to one
account and draws the view (`packages/runtime/src/invitation-review.ts`). The edge takes a
different envelope for this kind (no workspace, no stream), so it does not go through the
general transport. The content of the consent is fixed: `docs/slices/invitations.md`.

**Agents.** Who is in a workspace comes from the roster read; what each agent is doing comes
from the server's home overview (`packages/runtime/src/overview.ts`), which is not a complete
list and is never used as one. The words on a row are the repository's shared status function,
`classifySeatStatus` (`src/protocol/seat-status.ts`), fed the way the site feeds it; the work
class is the server's. The roster record has no state fields, so nothing can read a made-up one.
The apps an agent can be connected from, their steps and their sentences are the repository's one
catalog (`src/protocol/agent-hosts.ts`), which the site shows too; the site adds its own fields
by host id. `docs/slices/slice-3.md` has the rules.

Before adding a read or a command, find its validator in `supabase/functions` and what the site
client sends for it, write the body as a pure function, and add it to the contract test. A
transport double that accepts anything proves nothing about the wire.

## Tokens

`style.md` is the single source for fonts, colours, radii, shadows, motion and spacing.

1. `scripts/build-style-tokens.mjs` generates `packages/ui/src/tokens.css` (`--cs-*`) from it.
2. `apps/web/src/styles/theme.css` assigns every variable upstream components read from those
   tokens, by meaning: upstream `accent` is a hover fill and `primary` the call to action, so
   the amber accent goes to `primary` and `ring`.
3. Geometry upstream hardcodes in class strings is restated with `data-slot` selectors.

The stylesheet order in `styles/index.css` is the same boundary in CSS: mirrored upstream sheet,
generated tokens, override layer, then views not yet rebuilt.

## Branding and what ships

Upstream's name appears in mirrored comments and import specifiers, and in the provenance
documents. It never reaches users except as the plain-text attribution in Settings:

- `scripts/check-trademark-hygiene.mjs` scans source. The mirror may contain the upstream
  project name, repository slug and package scope; nothing else from the forbidden list.
- Upstream runtime strings that carry the name are replaced at build time (`brandRewrites`).
- `scripts/check-built-output.mjs` runs at the end of every web build and fails it if the
  output has an upstream name outside the attribution text, a service-role marker, or the
  capture harness.

## Proving a screen

```bash
npm run capture -- --out <dir>
```

This builds the capture harness and loads it in Chromium from disk, under the production
Content-Security-Policy, at 1440x900, 1280x800 and 390x844. It fails on any CSP violation,
console error or network request, and it audits every rendered colour, radius, font size, font
family and shadow against `style.md`. A value that is not a token is a default that leaked.

Each slice keeps its layout spec and critique log in `docs/slices/`.
