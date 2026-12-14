# Shell architecture: a fork that keeps pulling from upstream

The CommonSwarm shell is a fork of `pingdotgg/t3code` (MIT), extended with group chat, a
Slack-like workspace, multiplayer, agent fleets across hosts, and cloud sync against the
CommonSwarm API. This file describes how the fork is laid out so upstream improvements keep
arriving with little friction.

## Native agent frontend

Desktop and Web mount the pinned T3 router, thread sidebar, chat and composer.
CommonSwarm adds workspaces, people, channels and an authorized connection for
each computer. The upstream files remain byte-identical. Use the shims and
overlay for the integration points below.

- `apps/web/src/shell/agent-threads.ts` joins current workspace members' agent
  identities to the owner's authorized engine projections. The sidebar keys
  a thread by computer and engine thread ID. An offline binding can supply a
  temporary row. A loaded thread stays under T3 triage even when hidden,
  snoozed, settled or archived. Search, selection, menus and unread state
  come from T3. Side chats and subagents stay under the parent. Search
  loads as a sibling and consumes the same thread map, so opening it
  preserves sidebar state and composer drafts.
- `packages/runtime/src/sidebar-direct-messages.ts` supplies people and groups
  to navigation and search. A legacy agent conversation remains in history.
  A CLI or MCP credential alone provides no private destination.
- Channel membership uses the workspace principal. The roster exposes
  `is_thread_agent` so teammates can address a thread without receiving its
  private address or host. A channel author opens a private thread only for
  its owner and only when exactly one placement qualifies. Channel-only
  bindings remain available to channels.
- The local registration pool keeps sidebar subscriptions and display
  preferences through ordinary navigation. Leaving a thread ends its
  foreground connector grant. Changing login, workspace or view generation
  releases the old scope. Revocation removes the affected registration.
- The first sign-in enrolls an eligible client even before a second computer
  exists. Workspace choice follows the current login's authorized saved
  selection, then the sole workspace with a current owned thread on an
  automatic host, then the existing workspace order. The server checks host
  identity, generation and membership. Opening a thread still requires its
  own verified binding and permission.

Apply the workspace thread view migration before deploying the updated
workspace bootstrap read. The old read omits the new flag, so clients can
still use their own validated bindings while the server rolls forward.

| Milestone | Integration boundary | Acceptance |
|---|---|---|
| Launch and send | Signed owner commands, engine projections, resumable workspace binding | Launch both providers on a configured host, send a message, restore the selected permissions, verify channel membership requests. |
| Native local thread | Mount the upstream router context, Effect atom registry, draft store and locale around `ThreadRouteView`. Supply the selected host through the client runtime's environment RPC session. | Launch, send, steer, cancel and reconnect using the native composer. Switch accounts and threads with drafts and subscriptions isolated. |
| Native provider settings | Mount `ProviderSettingsPanel` in the same environment. Map provider discovery and explicit project or host configuration to locally authorized operations. | Toggle a provider, retain unrelated overrides, reconnect and launch it. Verify the UI reflects actual settings and permissions. |
| Remote thread and settings | Implement the same scoped operations and event streams over the signed host relay. Derive the capabilities shown in the UI from the session. | Two users on different devices see only their own authorized controls. Revoking a binding ends its streams and prevents further commands. |
| Remaining native screens | Attach onboarding and project/worktree routes, diff and terminal views, usage and updates. Route native folder dialogs through desktop IPC and updates through CommonSwarm release verification. | Exercise each enabled action on a packaged build and check compiled assets and network destinations. |

At the pin, `packages/client-runtime/src/rpc/client.ts` already distinguishes unary calls,
streaming commands and subscriptions. Its session is the seam for transport adaptation.
Use the existing broker checks for each operation. An engine bearer token stays on the
host. Terminal and settings require their own capability mappings before the corresponding
views can offer write controls. Keep the upstream attribution, source blobs and package
pin together through these changes.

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

Web, orchestration and definition roots select files from the pinned tree after applying the
manifest denylist. `sync --advance` copies eligible additions and updates the pin metadata.
Review changes to wrapped and shimmed originals reported by sync. A new denied-module import
or an HTML sink stops sync before it writes. Mobile still selects new files through `--add`.

### Stock renderer

```bash
pnpm --filter @commonswarm/shell-web run build
PUBLIC_BASE_PATH=/app/ pnpm --filter @commonswarm/shell-web run build
```

Both builds use `dist`. Desktop packages the root build and the public site packages the
`/app/` build. The public router uses hash history so a hard refresh loads through the site's
static ingress. For a local engine preview, run `vite preview` through the web package with
`SHELL_STOCK_ENGINE_PORT` set to the loopback port, then use the engine's pairing token at `/pair`.

Remote stock sessions require the relay's E2EE v2 and scoped stock flags. In Settings under
Hosts & devices, verify the remote host challenge and send the signed client proof back to the
owner on the host. A Desktop host creates the challenge under Hosts. On a headless host, use
`cswarm host pair --stock-challenge` and approve with `--stock-proof` and the verified client fingerprint.

A standalone host can supply `--engine-token-file` with a private version 1 JSON file containing
`version`, `readinessSecret`, and `bootstrapSecret`. The two secrets are distinct 64-character lowercase
hex strings matching the engine bootstrap. The host uses them to authenticate and renew its
loopback engine lease while the broker continues to enforce remote bindings.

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

**Agents.** T3 supplies thread status and provider icons. The workspace
overview supplies additional activity for the management page. The roster
defines channel identities and permissions. An incomplete overview cannot
add or remove a thread.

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

### Local engine authorization

The desktop main process checks the enrolled owner, paired device, provider allowlist and project folder before enabling a provider for a project. It opens a short-lived DPoP session with `orchestration:read` and `settings:write` and updates the project's provider instance override. The pinned engine replaces an earlier desktop-bootstrap bearer when a new bearer is exchanged. Using a separate proof-bound session preserves the broker's orchestration session.

Standalone `worktree.create` requires an owner-signed command and a repository inside the host's configured `allowed_workspace_roots`. The embedded launcher requests the engine's `source-control:write` scope at startup when the host has configured roots. An externally supplied engine token for standalone worktree creation needs that scope. Thread launch with the worktree strategy uses the standard orchestration scopes.

### Native route integration at the December pin

An esbuild import trace at the pinned commit resolved the following local inputs under
the upstream web app. Each entry was traced independently with the web source alias
resolved, package imports external, and static media external. The counts overlap.

| Entry | Local inputs |
|---|---:|
| ThreadRouteView | 1,070 |
| ChatComposer | 525 |
| ProviderSettingsPanel | 373 |
| FirstRunGate | 107 |

The native editor uses Tiptap. The surrounding composer also imports the environment atom
registry and router. Build one native route entry and reuse its state for provider settings.
Copying individual controls preserves their appearance but leaves thread behavior in the
CommonSwarm implementation.

The upstream `RpcSessionFactory.connect` supplies a typed client, initial server config,
a config subscription, readiness and probe effects, frame liveness and a close signal.
A local or relayed owner session must supply each before mounting the native routes.

| Native operation | Current implementation | Work for the native route |
|---|---|---|
| Shell, thread and command-output subscriptions | The broker and session client carry snapshot and delta streams. | Feed native environment atoms and close subscriptions on workspace, account or device generation changes. |
| Message dispatch and runtime mode | Signed turn and provider commands reach the engine through broker policy checks. | Translate supported native intents to signed owner actions and surface their acknowledgements and replay IDs. |
| Turn items, diffs and older history | The broker exposes scoped reads. The pin serves history pages over HTTP. | Back the timeline's read methods with those reads and preserve the engine history cursor. |
| Initial config, provider catalogs and runtime limits | The launch dialog combines host capability discovery and engine projections. | Supply a sanitized config snapshot and stream. Model `server.getProviderRuntimeModeLimits` and intersect it with host and seat policy. |
| Provider settings, auth and installation | Desktop can enable one installed provider for one authorized project. | Adapt panel mutations, auth progress and installation progress independently. Verify the session permission on every write. |
| Folder selection and desktop updates | Native folder IPC and CommonSwarm release checks already exist. | Adapt upstream LocalApi dialogs and update UI to these operations. |

The first executable milestone is a native route rendering a real local thread with initial
config, one live subscription and a signed send. The next milestone repeats those operations
after a disconnect and on a second paired machine. These are prerequisites for replacing the
current thread route.

### Project provider settings

**An engine project belongs to the enrolled device owner.** Host enrollment records
the owner, device ID and generation. The native folder picker grants access to a
project for that same identity. A device-scoped thread launch checks the project
root. The subsequent seat binding assigns the thread to a CommonSwarm workspace.
A project may therefore be used from multiple workspaces of its verified local
owner. Workspace membership or ownership by itself grants no provider-settings access.

Desktop pins the active account and workspace view before opening a project.
Only the authenticated local owner socket accepts the config subscription.
The broker checks the owner, current device generation and installation key.
Both read and write paths use `authorizeDesktopProviderProject` against the
same persisted enrollment, approved key, current root policy, and provider
allowlist. An empty root policy falls back to the verified native folder grant
or the embedded workspace directory. Each snapshot rechecks the current engine
project root and authority before delivery on the requesting socket.

A write requires the live read session for that exact project, directory,
installation key and view. Workspace switches close the session. Selecting
another authorized project requires a new session. Main constructs one project
override after rechecking authority, and uses a separate Desktop owner settings
connection to submit it. The broker keeps its orchestration-only credential.
The renderer can read device configuration summaries. Executable paths,
environment values, secret references, direct endpoints, and engine credentials
stay on the host.

The renderer supplies the pinned RPC session interface and RPC client with this
transport. It decodes initial config and subsequent snapshots using the native
server config schema. The current source fork reuses the provider list, detail
layout, status presentation, override inheritance and reset controls. Desktop and Web mount the stock routes through the shared router.

On a machine with the pinned engine, build the capture entry and run the rendered
integration test. Setting `CS_TEST_PROVIDER_SCREENSHOT` also captures the live
provider settings view.

```sh
pnpm --dir shell --filter @commonswarm/shell-web run build:capture
TMPDIR=/private/tmp CS_TEST_ENGINE_DIR=/Applications/CommonSwarm.app/Contents/Resources/engine \
  node --import tsx --test shell/tests/native-provider-settings.test.ts
```

### Bound thread RPC sessions

The native thread client opens a session for one authorized thread. Each request
signs the workspace, project and thread together with the device generation,
binding epoch and installation key. The broker checks current enrollment and
canonical roots on both transports. Relayed requests also require the binding
and key in the current producer ticket. A disconnected client opens a new RPC
session and gets a fresh snapshot.

The client offers projected configuration, thread snapshots and events, and
composer commands. The host verifies the selected thread before writing, clamps
its runtime mode and resolves attachment references through the binding. Config
reads and probes refresh the redacted project snapshot. The settings panel owns
project override writes. The stock route uses this transport for the selected thread.

The following test runs the bundled engine and Codex CLI against a local model
endpoint that holds a turn open. It exercises the signed owner socket and a
loopback instance of the relay, including cancellation and reconnect.

```sh
npm --prefix services/host-relay ci
TMPDIR=/private/tmp CS_TEST_ENGINE_DIR=/Applications/CommonSwarm.app/Contents/Resources/engine \
  node --import tsx --test --test-name-pattern='native bound client' shell/tests/host-device-shell-store.test.ts
```

### Composer entry

The stock route reads the scoped engine projection. The host resolves
attachments and validates the current thread for each command. Changing the
foreground thread leaves other sidebar subscriptions intact.

Run the mounted Chromium suites from the shell directory to exercise the
live router and sidebar against isolated engine and workspace fixtures.

```sh
node --import tsx --test --test-concurrency=1 tests/upstream-sidebar-agents-parity-w2.test.ts tests/upstream-sidebar-agents-parity-w3.test.ts tests/company-routes-stock.test.ts
```

To reproduce the renderer evidence, build the web capture entry and run the
bound-client integration test with `CS_TEST_THREAD_SCREENSHOTS` set to an output
directory. The fixtures render the production thread component in Chromium
with seeded workspace chrome. Its command port uses the actual signed store,
broker and bundled engine on local and relayed sessions.
