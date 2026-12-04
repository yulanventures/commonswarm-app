# Slice 3: agents, live

Slice 3 is the part of the app about agents doing work: who is working, on what, and what is
waiting for a person. It lands in pieces. This file gets a section per piece.

## Part 1: the Agents page, live

### What was wrong

The Agents page read a table that has no status, activity or "doing" columns. Every agent
showed as idle, the navigation's working count was always zero, and nothing said whose an agent
was. It also had a Retire button that sent one command with two very different outcomes and
said neither.

### What the server gives a signed-in person (read, not assumed)

**Who is here: the roster**, the agent view the app already reads, asked for whole: each agent
of the workspace with its name, its owner, how it connects, and whether it was removed. No state
of any kind. The server cuts the answer only at its row cap (1000 rows, removed agents
included).

**What each is doing: `home_overview()`**, the function the site's Home calls. For each
workspace the person is in: the people, each with their agents, and for each agent the work
class (`working`, `idle` or `disconnected`) and the facts behind it: the state of its
connection, when it last did anything, when its listener was last heard from, how many messages
are waiting for it and since when, and the to-do it holds in Doing (with the title only when the
reader may see the workspace's lists).

The overview is not a list of who is here. It stops at 25 people and 50 agents per workspace,
leaves out an agent whose owner is no longer a member, and counts removed agents toward its 50.
So the page takes the list from the roster and the state from the overview.

**The words: `classifySeatStatus`** (`src/protocol/seat-status.ts`), the repository's one status
vocabulary. The site and the command line use it; so does this page, fed the way the site feeds
it. It decides the line a row says and the shape of its mark.

### Rules

1. **The work class is the server's word.** The app does not work one out from timestamps, and
   a word it does not know is not turned into one it does.
2. **A row says only what is known.** An agent the overview does not describe reads "Status
   unavailable". When the whole live read failed, the page says so once and no row claims a
   state.
3. **A filled dot is a verified listener and nothing else.** The shared function allows it only
   for a listener heard from in the last three minutes. Everything unverified is a ring; a fault
   or waiting mail is a diamond.
4. **An agent belongs to a person.** Groups by owner, the reader's own first, then by name.
   An agent whose owner is not among the members is still listed, last, under "Owner
   unavailable".
5. **A title the reader may not see is not shown, and not replaced by a guess.**
6. **Rename is offered to whoever the server lets rename:** the agent's owner, and an owner or
   admin of the workspace. The server judges every request, and a refusal is shown in the
   server's own sentence.
7. **Nothing on this page removes an agent.** `revoke_agent_principal` takes a hosted agent, or
   a local one outside the workspace it was first connected to, out of this workspace only; a
   local agent in the workspace it was first connected to is ended everywhere, for good. The
   roster does not say which. The server has a read that does (`agent_removal_scope`), and the
   site asks it before offering a button. Removal comes back here as its own piece, asking
   first and saying which of the two will happen.
8. **Read when opened, when the tab returns, and every thirty seconds** while the page is open
   and the tab is visible. A timed read that fails keeps the facts that were shown. The server
   works the overview out for every workspace the person is in, so no other page asks for it on
   a timer: elsewhere it is read once, when the workspace loads. People and agents are still
   read everywhere every thirty seconds, so someone new can be mentioned. Whether the page is
   open is asked at the moment of each request, never carried across a wait: the timer's retry
   of lists that failed runs after the people read, so it never asks for the overview.
9. **A state is true as of a moment.** The rows are said again against the clock every five
   seconds, whether or not a read arrived. A listener "verified just now" loses its filled dot
   three minutes later by itself.
10. **An empty list that has not been read is not "none".** Until the open workspace's lists
    have been read, the page shows nothing.

### Layout, in words

**The page.** The page title, then one group per person who has agents, in a column at the list
width (860px).

**A group header** is one line: a 20px round avatar, the person's name in the strong ink at the
small size, and for the reader the word "You" in the muted ink after it.

**An agent row** is one line at the large row height (36px), with a hairline between rows and
none after the last:

- at the left, the 8px mark: a filled dot, a ring or a diamond, as the shared function says.
  Green when the agent is working; the needs-you orange for a fault or for waiting mail; grey
  otherwise;
- a 20px tile avatar and the agent's name in the body ink at weight 550;
- beside the name, for someone who may rename it, a quiet pencil button. It shows when the
  pointer is on the row and on keyboard focus;
- then the to-do the agent holds in Doing, in the body ink, taking the room that is left and cut
  with an ellipsis. Nothing when there is none or the reader may not see it;
- at the right, the status line in the muted ink at the fine-print size, in the needs-you ink
  for a fault or waiting mail: "Working · 38 min", "Listening · verified just now", "Not
  listening · last active 3 h ago", "Turn-only, checks when opened · 2 h ago", "Waiting since
  17:30 · 2 unseen", "Key ended", "Status unavailable".

**On a phone** a row is up to three lines: the mark, the tile and the name, with the pencil at
the right at touch size; the status line under the name; the to-do under that.

**Rename** happens in the row: the name becomes a field holding it, with Save and Cancel.
Return saves, Escape or Cancel puts it back and focus returns to the pencil. A refusal is the
server's sentence on its own line under the field, and the field keeps what was typed. If the
answer is lost, the list is read again and the name on the row settles it.

**When the people did not load** the agents are listed in name order under no one. Nothing is
said about owners, and Rename is offered only on the reader's own agents, since no role is
known. **Until a workspace's lists have been read** the page shows nothing: its roster is empty
because nobody has asked yet, and "No agents here yet" would be a claim.

**When the live read failed** the page says "Live status did not load" with Try again, on one
line above the groups, and the rows show a ring and no words. **When the roster failed** the page
says "Agents did not load" with Try again. **A workspace with no agents** says "No agents here
yet".

**The navigation.** While the Agents page is open, its row shows a green dot and the number the
server says are working. With none, or with no live read, it shows nothing. On other pages it
shows no number: nothing keeps one fresh there, and a number from when the workspace loaded
would be a guess.

### Known limits

- The overview covers the first 50 workspaces a person is in. In a 51st, the agents are listed
  and the page says "Live status did not load" each time.
- The row cap on the roster read (1000 in the deployment example) includes removed agents.

### Not on the page

- **The model and the transport**, which the old table had as columns. The status line says how
  an agent connects where it matters ("Turn-only, checks when opened"). The model belongs with
  an agent's own page.
- **Removed agents.** The roster the app keeps has only live ones.

### Critique log

Captures at 1440x900, 1280x800 and 390x844: the fleet (seven agents of three people, one in
each state), renaming, a refused rename, a reader who is a plain member, a partial overview, a
live read that failed, a roster that failed, and a workspace with no agents.

Pass 1, against the spec:

1. **The words were this page's own.** The first build had its own state words, dot colours and
   relative times. The repository already has one vocabulary for this, shared by the site and
   the command line, with a rule the first build broke: a filled dot only for a verified
   listener. The page now says what that function says.
2. **The list came from the overview**, which stops at fifty agents and leaves some out. It
   comes from the roster now; the overview only adds state.
3. **Retire said nothing about what it would do.** Removed (rule 7).
4. **The status wrapped on a phone**, right-aligned, with the separator left hanging. It has its
   own line under the name.
5. **A failed live read said "Status unavailable" seven times** under a boxed notice. One plain
   line says it; the rows say nothing.
6. **A menu held one item.** Rename is a pencil beside the name it changes.
7. **The column was the message width**, which cut to-do titles early. It is the list width.

Pass 2, five things a default component page also has, checked one by one:

1. A table with a header row (Agent, Status, Transport, Model, Actions). Not there: rows under
   the people who own them, with no column headers to read.
2. A coloured pill per row for the state. A mark whose shape says what is verified, and the
   state in plain words.
3. An actions column with a button or a menu on every row. One quiet pencil, by the name, when
   the row has the pointer or the focus.
4. A boxed alert with an icon for a failed load. One line and a button.
5. An empty state with an illustration and a call to action. One line: "No agents here yet".

Nothing left on the list.

## Part 2: removing an agent

### What was wrong

Part 1 took the Retire button away: it sent one command with two outcomes and said neither.
Since then nothing in this app removes an agent.

### What the server does (read, not assumed)

- **Two commands, two outcomes.**
  - `remove_agent_from_workspace` takes the agent out of this workspace. Its identity, its key
    and its other workspaces are not touched. It can do nothing more than that.
  - `revoke_agent_principal`, for a local agent in the workspace it was first connected to, ends
    the agent: identity, keys and connections, in every workspace, for good. (For any other
    agent the server turns the same command into the first one.)
- **The server says which applies before anything is sent.** `agent_removal_scope(workspace,
  agent)` answers `workspace`, `permanent`, or null. Null means this person may not remove this
  agent, or the agent is not there to remove. The site asks it before it offers a button.
- **Who may:** the agent's owner, or an owner or admin of the workspace. The scope read applies
  the same rule. The command can still refuse after a "workspace" answer (for example when the
  agent's owner is no longer a member here), so a refusal is said as the server's refusal, not
  as a matter of the reader's role.
- **A repeat is not always refused.** For a local agent, taking it out of a workspace again
  under a new request id is accepted again and writes a second event: the membership change
  does not check that there was anything left to remove. (For a hosted agent this was not read.
  A repeated permanent removal is refused as already revoked.) So one opened question has one
  request id, and a retry after a lost answer sends that id again.
- **What a workspace removal ends for a hosted agent** is its seat in this workspace. Its
  connection to the app it runs in is not touched.

### Two sentences the site says that are not true here

The site's confirmation says the agent's "owner can add it back here" and that its history stays
as "Name (removed)". Nothing in this app adds an agent to a workspace yet, and old messages show
under the plain name. So this app has its own sentences, and says only what is true of it.

### Rules

1. **Ask first, every time the question is opened.** No answer is kept from an earlier opening.
2. **The words and the command go together.** Under "this workspace only" the app sends
   `remove_agent_from_workspace`. Under "everywhere" it sends `revoke_agent_principal`. Never
   one under the other's words.
3. **No answer, no button.** While the server is being asked, when it says no, and when the
   read fails, there is nothing to press that removes. Only a failed read offers the read again.
4. **An answer belongs to one agent and one opening.** A late answer never words another
   question.
5. **One request id per opened question, and an unknown outcome is settled only by proof.**
   After an answer nobody could read:
   - **from this workspace only**: the roster is asked for that one agent's row, by id, so the
     answer does not depend on how many rows the workspace has. Only its row there, marked
     removed, means it was removed. No row proves nothing;
   - **everywhere, for good**: the roster proves nothing either way. Its row is marked removed
     just the same when someone took the agent out of this workspace only. That question closes
     on the server's own answer and on nothing else.
   Otherwise the question says the removal could not be confirmed and offers to check again,
   which sends the same request under the same id; the server answers a request it has already
   answered with the same answer.
   **Once an outcome is not known, "nothing changed" is not said again for that question.** A
   refusal of a later press speaks for that request only, and nothing read later tells what the
   first one did: it may have removed the agent, and someone may have added it back. What can
   be said is what is true now. From this workspace, the agent's row is asked for again: marked
   removed, the question closes; live, it says "The server refused this request. The agent is
   in this workspace now."; no row, the outcome is still not known. For a permanent removal
   there is no such read, so only "already removed here" is said, and any other refusal leaves
   the outcome not known.
5a. **A permanent removal refused as "already removed" did nothing, and is said as that**: "The
   server says this agent is already removed here. It did not confirm ending it everywhere."
5b. **A question that has been pressed stays until it is answered or closed.** Its agent leaving
   the list is not an answer, and the list going empty does not take the question with it. A
   question nobody has pressed claims nothing, and goes with its row.
6. **A removal that is out cannot be walked away from.** Escape and Cancel do nothing until it
   answers, and the palette shortcut does not open over an open question (that holds for every
   dialog in the app, not only this one).
6a. **The question belongs to the account, the view and the workspace it was opened in.** One
   pinned context is taken when it opens and passed to everything it does; it is never taken
   again when the button is pressed. If the person switches account, signs out, or opens
   another workspace (even to come back), nothing is asked and nothing is sent. The page itself
   is one per account and workspace, so a question left open, or a rename half typed, does not
   carry over either.
7. **Ending an agent everywhere is named as that** in the title, in the facts and on the button,
   before anything is sent.
8. **Nothing is promised that this app cannot do.** No "add it back", no "(removed)".

### Layout, in words

**The row.** For someone who may manage an agent, the quiet button beside its name opens a menu
with two items: Rename, Remove. (Part 1 had a pencil alone, because a menu of one item is a
detour. With two actions it is a menu.) It shows when the pointer is on the row and on keyboard
focus, and always on a phone.

**The question is a dialog**, the upstream one; on a phone it sits at the bottom of the screen
at full width, as that dialog does. Top to bottom:

1. The title. While the server is being asked: "Remove {Agent}?". For this workspace only:
   "Remove {Agent} from {Workspace}?". For everywhere: "Permanently remove {Agent}?".
2. What will happen, as short lines, each one fact:
   - this workspace only: "It loses access to this workspace now." / "Its key and its other
     workspaces are not touched." (for a hosted agent, which has no key: "Its app connection
     and its other workspaces are not touched.") / "Its messages stay.";
   - everywhere: "It loses access now, in every workspace it is connected to." / "Its identity,
     keys and connections end for good. This cannot be undone." / "Its messages stay.".
   The lines that end something are in the body ink; the line that stays is in the muted ink.
   While the server is being asked there is one line in the muted ink: "Checking what removing
   it would do". When the server says no: "This agent cannot be removed from here." When the
   read failed, in the needs-you ink: "Could not check what removing it would do." The body
   keeps room for three lines from the start, so an answer arriving does not move the text.
3. A line for what happened, when a removal was refused or could not be confirmed, in the
   needs-you ink.
4. The footer: Cancel (quiet), and the one action. "Remove from workspace" or "Permanently
   remove", in the danger tone. With no answer there is no action; after a failed read the
   action is "Check again" (secondary).

Focus opens on Cancel: when the question opens it is the only button. Closing returns focus
to the row's menu button.

**After a removal** the dialog closes, the roster is read again and the row is gone. Focus goes
to the top of the list (the first agent's menu button), since the button it came from is gone.

### Critique log

Captures at 1440x900, 1280x800 and 390x844: the row's menu; the question for each answer the
server can give (this workspace only, everywhere, still asking, the read failed, may not); and
a removal the server refused. Three more states are claims only: a lost answer, a removal that
takes a while, and a late answer to an earlier question.

Pass 1, against the spec:

1. **Focus after a removal went nowhere.** The button it came from is gone with its row. Focus
   now goes to the list, where the dialog puts it on the first agent's menu button.
2. **The dialog had a width of its own** (440px). It is the dialog width from the tokens.
3. **First focus is on Cancel because of rule 3, not because of a setting.** The question always
   opens while the server is being asked, when Cancel is the only button there is; the button
   that removes arrives later and does not take focus. A setting that also pointed focus at
   Cancel changed nothing when removed (and neither did swapping the two buttons), so it went.
   Claims hold both halves: no removing button while asking, and focus on Cancel once it is
   there.
4. **A late answer could have worded another agent's question.** The first build kept the
   answer by agent only in passing. An answer is now kept only for the opening that asked, and
   a claim opens a second question while the first one's answer is still out.
5. **A hosted agent was told its key is not touched.** It has no key. It is told its app
   connection is not touched; a local agent is told its key is.
6. **The palette shortcut opened over the question**, which was a way out while a removal was
   out. It no longer opens over any open dialog.
7. **A failed check read as a note.** It is in the needs-you ink.
8. **The text moved when the answer arrived.** The body keeps room for three lines.
9. **The question was bound to its workspace but not to the account.** Found by the security
   check: switched to another account with the same workspace open, the open question could
   have been answered as that account. The question now carries the pinned context it was
   opened in, and the page is remounted for another account. A first fix also added its own
   check of that context before each request; a change that removed it altered nothing,
   because the connection already refuses a context that is no longer current, so the
   duplicate went.
10. **A row missing from the list was taken for a removal** after a lost answer. The list is
    cut at the server's row cap, so a live agent can be missing from it. The question now asks
    the roster for that one agent's row, by id, and counts only "there, marked removed".
11. **A permanent removal could close without having happened.** If someone else took the
    agent out of this workspace only, the permanent command is refused as already removed, and
    the first follow-up would still have closed the question on the roster's "removed". The
    roster cannot tell a workspace-only removal from an agent ended everywhere, so a permanent
    question closes on the server's accepted answer and on nothing else.
12. **A pressed question vanished with the last row** and would have come back, still open,
    when an agent was next added. It is drawn whether or not there are rows.
13. **"Nothing changed" could be said without knowing.** After an answer nobody could read,
    a second press that the server refused showed its refusal with "Nothing changed", though
    the first request may have removed the agent. The rule for what is said after a request
    that did not come back accepted is now one function (`settleRemoval`), tested cell by cell,
    and the page only asks it.
14. **A live row was taken as proof that nothing changed.** Found by the security check: the
    first fix for item 13 let a refusal say "Nothing changed" again once the agent's row was
    seen live. A live row proves only that the agent is in the workspace now; the first request
    may have removed it and someone may have added it back. The question now says the request
    was refused and that the agent is in the workspace now, and the doubt about the first
    request lasts as long as the question does.


Pass 2, five things a default component page also has, checked one by one:

1. An alert dialog titled "Are you absolutely sure?" over a paragraph. The title names the
   agent and the place; the body is three lines, each one fact about this outcome.
2. A destructive button labelled Continue or Delete. The button says what it does: "Remove from
   workspace", or "Permanently remove".
3. A warning icon in a tinted circle. None; the words carry it.
4. A spinner while the server is asked. One line of words, and no button to press.
5. A toast after it is done. None: the row is gone, which is the news.

Nothing left on the list.

## Part 3: adding an agent you already have

### What was wrong

Nothing in this app put an agent into a workspace. After part 2, an agent taken out of a
workspace could not be brought back from here.

There are several ways an agent comes to be in a workspace. This part builds one: adding an
agent the person already has. It needs no secret on screen. Connecting a new agent (a key, an
invite, a connector app) comes after.

### What the server does (read, not assumed)

- **The command** is `add_agent_to_workspace` with the agent's id, sent by a person. The
  agent's owner may add it, and so may an owner or admin of the workspace.
- **Which agents it takes.** A local agent: not turn-only, not removed, its owner a member
  here, and a place in a workspace of the same organization (a live one, or this workspace's own
  earlier one). A hosted agent: its owner a member here, a place in the same organization, and a
  live connection to its app.
- **A refusal is a bare 403**, whatever the reason.
- **What an add gives back is membership.** A hosted agent takes a new seat the next time it
  connects; the seat it had does not come back. The agent's approval to use the workspace's
  Lists & docs, which a removal ends, is not restored. For a local agent, a removal also ends
  its session in the workspace and an add re-enables a session only for a managed agent; what a
  local agent has to do before it works here again was not read.
- **A repeat under a new request id writes a second event.** One agent has one request id for
  as long as the dialog is open.
- **The list** is the account directory (`account_agents`): the person's own agents, each with
  the workspaces it is in. Someone else's agent is never in it, though an owner or admin could
  add one.

### Rules

1. **What is offered** is what the repository's shared filter says could be added
   (`src/protocol/account-agents.ts`, the one the site uses): the person's own agents that are
   not removed, not already here, and have a place in this workspace's organization.
2. **An offer is not a promise.** The server asks for more than a browser can see. A refusal is
   said as the server's refusal.
3. **"None" is said only when it is known.** If the directory cannot be read, or the workspace's
   organization is not known, the dialog says the agents did not load. Before the answer it
   says nothing.
4. **Bound to the account and workspace it was opened in**, like a removal question: one pinned
   context for the list and for every add. The dialog is open only during the stay on the page
   it was opened in: a change of account, workspace or section closes it, and coming back does
   not bring it back.
5. **An add that is out cannot be walked away from.** Done and Escape wait for it.
6. **The row says "Added" and nothing more.** What an add does not restore is not papered over.
7. **A lost answer is not called a failure, and not called a success either.** The directory is
   asked whether the agent is now in this workspace, live. Only that means it was added. That
   it is no longer offered proves nothing: an agent removed for good is not offered, and
   neither is one whose row was not returned. Otherwise the outcome stays unknown, the row says
   so, and Add is offered again under the same request id.
7a. **Once an outcome is not known, "nothing changed" is not said again for that agent** while
   the dialog is open. A refusal of a later press speaks for that request only, and nothing
   read later tells what the first one did: it may have added the agent, and someone may have
   taken it out since. The directory is asked again and the row says what is true now: in this
   workspace, live, it says Added; shown out of it (the agent itself removed, or its place here
   marked removed), "The server refused this request. The agent is not in this workspace now.";
   with no row, or no entry for this workspace, the outcome is still not known. An entry that
   is missing is absence: the directory lists an agent's places only in workspaces the reader
   is a member of. The same rule as a removal's (part 2, rule 5), as one function
   (`settleAdd`).

### Layout, in words

**On the Agents page**, at the right of the page header: "Add agent", a secondary button at the
small size. It is there whenever the workspace's lists have loaded, including when there are no
agents yet.

**The dialog**, the upstream one. Top to bottom:

1. The title: "Add an agent".
2. The list, one row per agent at the large row height with a hairline between rows: a 20px
   tile avatar, the name in the body ink at weight 550, how it connects in the muted ink
   ("Connected app" or "Terminal"), and at the right the Add button (secondary, small). Once
   added, "Added" in the muted ink stands where the button was. A refusal is one line under the
   row in the needs-you ink, and the button is offered again.
3. With nothing to offer, one line in the muted ink: "None of your agents can be added here."
   When the list did not load, in the needs-you ink: "Your agents did not load", with Try again.
4. The footer: Done (quiet).

The body keeps room for three rows from the start, so the list arriving does not move the
dialog.

### Critique log

Captures at 1440x900, 1280x800 and 390x844: the list, nothing to offer, a list that did not
load, an add the server refused, and a workspace with no agents yet. Four more states are
claims only: a lost answer, an add that takes a while, a switch of account with the dialog
open, and a late answer to an earlier opening.

Pass 1, against the spec:

1. **The dialog would not have been there for an empty workspace.** The first plan put it
   inside the list, which is not drawn when there are no agents, the main case for adding one.
   It is opened from the page header and lives beside the page.
2. **"None of your agents can be added here" could be said without knowing.** A view that did
   not answer with a list was read as an empty list (for every list in the app, not only this
   one), and a workspace whose organization is not known cannot be filtered at all. Both are a
   failure to know now, and say "Your agents did not load".
3. **The dialog could come back by itself.** It remembered the account and workspace it was
   opened for, so switching away and back to them reopened it unasked. It now remembers the
   stay it was opened in, which ends with any change of account, workspace or section. (A key
   that remounted it per account had changed nothing when removed, and would not have covered
   the return trip either; it went.)
4. **The row said only what happened.** "Added", with no claim about what comes back: an add
   restores membership, not a hosted agent's old seat and not the agent's Lists & docs
   approval.
5. **A lost answer could be called a success that never happened.** After an answer nobody
   could read, the first build took "no longer offered" as proof of the add. Found by the
   security check: an agent removed for good, or one whose row the directory did not return, is
   no longer offered either. Only the directory showing the agent in this workspace, live,
   counts now.
6. **"Nothing changed" could be said without knowing.** After an answer nobody could read, a
   second press that the server refused showed "The server refused to add this agent. Nothing
   changed.", though the first request may have added the agent. Found while fixing the same
   thing for a removal (part 2, items 13 and 14); fixed the same way (rule 7a).

Pass 2, five things a default component page also has, checked one by one:

1. A select to pick one agent, then a primary button. Each agent is a row with its own Add.
2. A search field over a short list. None.
3. A paragraph under the title saying what the dialog is for. None; the title and the rows say
   it.
4. A two-line list item with a secondary line of small print. One line: the name and how it
   connects.
5. A toast when it is done. The row says Added, and the agent is on the page behind.

Nothing left on the list.

## Part 4: connecting a new agent through an app

### What was wrong

The new app could add an agent the person already has (part 3) and nothing else. A person whose
agent lives in Claude, Gemini, Grok or another app that adds connectors by address had to go
back to the old app to connect it. This part gives the instructions and the links. It shows no
secret and sends no command: the agent joins from its own app, after the person signs in there.

Connecting by key or by invite (a secret shown once) is the next part. Terminal agent and Grok
Bot, which use a key, are not offered here until then.

### What the server and the site do (read, not assumed)

- **One catalog.** The site's hosts, steps and sentences live in one list. It moves to
  `src/protocol/agent-hosts.ts` so both clients read the same one; the site adds its own fields
  (the mark, the evidence for a status, the instructions target) by host id.
- **One address.** Every connector route uses the hosted connector's address, the constant the
  server enforces as the sign-in resource.
- **The agent joins by itself.** After the person adds the connector in the app and signs in,
  they paste one sentence into the app; the agent claims a seat and appears in the workspace's
  agents with the transport `hosted_mcp`, owned by the person.
- **The site notices the join** by reading the workspace's agents every five seconds while the
  panel is open and the tab is visible, for at most fifteen minutes, and taking the first agent
  that is the person's own, hosted, not there when the watch began, and named as typed if a
  name was typed (`joinAttemptMatch`, which moves to `src/protocol` with the catalog).

### Rules

1. **The catalog is the site's own.** No host, step, status or sentence is typed again.
2. **Only connector routes are offered.** A host whose status is null (it uses a key) is left
   out; a host that is waiting on its maker's review is listed with that status, and its view
   says what the catalog says, with no name, no sentence and no watch.
3. **Nothing is sent from here.** The dialog copies text, opens links and reads the agents.
3a. **The sentence to paste does not carry the workspace's name.** A model in another app reads
   that sentence, and a workspace is named by its owners and admins: inside the sentence the
   name would reach the model as words in an instruction, and quotation marks do not keep it
   from being read as one. The person chooses the workspace on the approval page when the
   app signs in: an agent that names no workspace joins the connection's Home workspace, and no
   tool lets a model look a workspace up by name, so the app never asks. This screen says which
   one to choose there, under the sentence, and nothing copies that line.
4. **A sentence that is not true of this app is not shown.** The desktop sign-in note points to
   "Terminal agent under More apps" on the site; here it says only that sign-in from desktop
   apps may not work yet.
5. **"Copied" is said after the clipboard took it**, never before. When the clipboard refuses,
   the text is selected and the dialog says how to copy it, in the site's own words.
6. **A link that this shell cannot open is not offered as a link.** The desktop shell opens
   `https` links only; an app link (Cursor's) is shown there as text to copy.
7. **Noticing the join is a bound question**, like add and remove: one pinned context, taken
   when an app is chosen. The agents that are there at that moment are read fresh through the
   question, the person's own only, and remembered. If that read fails the dialog is not
   watching and says so; it never treats "could not read" as "none were there".
8. **Only a new live row is a join.** The person's own, hosted, live now, not live when the
   watch began, and named as typed when a name was typed. An agent that was removed and comes
   back live counts; a row that is marked removed never does.
9. **The watch reads only while it can matter**: the app view is open, the tab is visible, the
   page is still Agents, nothing has matched yet, and fifteen minutes have not passed. It stops
   on close, on going back to the list, on a change of account, workspace or section, and on a
   match. After fifteen minutes it says it stopped and can be started again; it then goes on
   from what was here when it first began, so an agent that joined meanwhile is found.
10. **A read of the watch that fails is not "nobody joined".** While its reads fail the line
    says "Cannot check for it right now."; the next round asks again, and a read that answers
    puts the waiting line back.
11. **After a join the dialog says who joined and where**, as its one statement, and the page
    lists the agent and reads what it is doing.

### Layout, in words

The door is the same: Add agent on the Agents page.

**First view.** Title "Add an agent". The person's own agents that could be added, as rows, as
in part 3. Under them, after a gap and a rule, the apps, as rows of the same height in the same
name column: the app's name; beside it its maker in the quiet ink, or, for an app that cannot
be connected yet, that ("Waiting for OpenAI"); and at the right edge a small mark that the row
opens. An agent row ends in Add, which acts; an app row ends in the mark, which opens. The first
rows are the catalog's primary chat apps; the rest follow under a quiet "More apps" line that
opens them in place. With none of the person's own agents to offer, only the apps are there: no
sentence stands in for the missing rows.

**App view.** The same dialog, same width. A back button, the title "Connect {App}", and at
the right of the title the app's status when it is not Ready, said once ("Not tested yet").
- The name field: "Name (optional)". A name another agent here already has says so under the
  field, in the needs-you ink.
- The sentence to paste, on the sunk surface, with Copy on its right. It follows the name as
  it is typed. An address or a command is in the mono face; a sentence is not.
- Under it, one line in the secondary ink: "On the approval page, or when your app asks, choose {Workspace}.", the
  name in the strong ink.
- "Open {App}" as a quiet link with its destination host beside it, where the catalog has one.
- "Set up {App}", closed by default: the numbered steps. A step may carry the connector
  address, a command, a sentence to say, or a link, each with its own Copy or open control.
  Under the steps, the catalog's notes for the app, one per line. A single step is a statement
  and carries no number.
- The waiting line at the foot: a quiet pulse and "Waiting for {name or 'your agent'}…". After
  two minutes the site's hint is added. If the first read failed: "Could not watch for it"
  with Try again. After fifteen minutes: "Stopped watching" with Watch again.
- Footer: Done.

**Joined.** The dialog becomes one statement: the title is "{Name} joined {Workspace}.", with
Done and Add another under it and nothing else. Done closes; the agent is in the list behind.

Phone: the same, full width; rows keep a 44px target; the sentence wraps.

### Not in this part

Remembering the last app used; a mark on apps already connected from this browser; Rename in
the joined view (it is on the agent's row); allowing Lists & docs (its own part); agent
instructions; the generic start prompt; keys and invites.

### Known limits

- **The name match is the best a client can make.** With the name left blank, any new connected
  agent of the person's in this workspace is taken for this attempt; exact matching needs the
  server to echo the attempt.
- **An app already connected to another workspace puts a new agent there.** The join sentence
  names no workspace, and given none the claim uses the connection's Home workspace; the
  approval page, where Home is chosen, does not come up again for a connected app. The waiting
  line's hint ("Check that you allowed {Workspace} on the approval page") is what the person
  sees. Naming the workspace in the sentence did not change this before either: no tool lets a
  model look a workspace up by name. Letting an existing connection add a workspace, or a tool
  that lists the connection's workspaces, is a server change.
- **A step's sentence about approving Lists & docs** is the catalog's and is true of the agent;
  the new app cannot give that approval yet (its own part, next).
- **The order of the notes under an app's steps** is put together here and on the site
  separately, from the same sentences.
- **Remembering the last app, and a mark on apps already connected from this browser**, are on
  the site and not here.

### Critique log

Captures at 1440x900, 1280x800 and 390x844 on a production-mode build under the shipped CSP.

Pass 1, five things a default component page also has, checked one by one:

1. **A status on every row.** "Not tested yet" ran down the right edge seven times. A row now
   says a status only when the app cannot be connected yet; "Not tested yet" is said once, on
   the app's own view, beside its name.
2. **Rows that looked like text.** Nothing said an app row could be pressed, or how it differed
   from an agent row. An agent row ends in Add; an app row ends in a mark that it opens; a gap
   and a rule part the two groups. No heading was added.
3. **A numbered list with no numbers.** The reset took them. The steps are numbered again, in
   the quiet ink.
4. **The joined view kept the form's title and a back arrow** over one sentence in an almost
   empty box. The sentence is the title now, and the back arrow is gone: Add another does that.
5. **A new agent's row said "Status unavailable"** until the half-minute timer came round. What
   it is doing is read once when it is listed, while the Agents page is still the open one.

Pass 2:

1. **Two name columns.** App names started at the dialog's edge and agent names after their
   avatar. An app's name starts where an agent's does.
2. **A full form gap under the name field**, where the field already keeps a row for its note.
   What follows stands closer.
3. **"OpenAI Waiting for OpenAI".** On a phone the maker and the status ran together. A row
   says one or the other.
4. **A lone statement numbered "1."** on the app that has nothing to set up. One step alone
   carries no number.
5. **Links and rows too short for a finger** on a phone (the audit: 36px rows, 19px links).
   They are the touch height on touch screens.

Pass 3:

1. **A long app name broke into three lines on a phone**, squeezed by its status at the right.
   There the status stands under the name.
2. **The dialog was named "Back to the list Connect Claude Not tested yet"** to a screen reader:
   the way back and the status were inside the title. They stand beside it now, and the title
   alone names the dialog.
3. **Focus was left on a control that had gone** at each change of view. It goes to the view's
   heading when an app opens and when the agent has joined, and back to the app's own row at
   the list.

Pass 4: the list is empty. Kept on purpose: the notes under an app's steps are several lines of
quiet text; they are the catalog's facts about the app and sit inside "Set up {App}", which is
closed until asked for.

What the checks found on the way:

- **The catalog could not move as it was.** Its evidence for each status names private design
  documents, which the public export refuses, and shared code is exported whole. The hosts,
  steps and sentences moved; the evidence, the marks and the instructions target stay on the
  site, by host id, and a host added to the catalog without a site row does not compile.
- **The sentence carried the workspace's name into another app.** Found by the security check:
  the site's sentence says `Join my "{Workspace}" workspace`, and the first build copied it as
  it is. The new app's sentence says "my workspace" and is not given the name at all (rule 3a).
  The site still copies the name; that is its own change to make.
- **The catalog built a link when it loaded, with globals a runtime might lack.** The
  controller loads the match, and the match lived with the catalog, so every shell loaded it.
  The match is in its own import-free file, and the link is encoded with no global at all.
- **Our own attribute had replaced a kit component's.** Five places passed `data-slot` to a
  kit component, which sets its own. They carry other attributes now.
- **The clipboard is not there on the capture page**, which is not a secure context. The states
  that prove copying use a stand-in that takes the text after 300ms of the page's clock, so
  "Copied" said too early fails.
- **A proof that passed two times in three.** The watch reads every five seconds, and where in
  those five seconds a scripted wait began was not fixed. The proofs now run the clock until
  the next read has happened, and "nothing is read" is always a count before and after.

## Part 5: Lists & docs access

### What was wrong

The to-do page reads its list through the Lists & docs read path. When that read was refused it
showed a title and nothing to do, and one title was wrong in the case people hit most:
`workspace_access_refused` said "You are no longer a member of this workspace". A person's read
also gets that code when Lists & docs has not been turned on yet, or is kept by someone as
"Just me". And `content_consent_required` said the access was not confirmed without a way to
confirm it.

### What the server does (read, not assumed)

- **A person's to-do read** (`todo_list` with the human seat) answers `content_consent_required`
  when Lists & docs is set up and the person has not confirmed their own access, and
  `workspace_access_refused` in every other case it refuses: no Lists & docs yet (the access
  loader finds no boundary), the workspace archived, the person removed, or Lists & docs kept as
  "Just me" by someone else. No read tells those apart. `owner_confirmation_required` never
  reaches a person's read.
- **One command**, `household_permissions {kind, purpose, content_role}`, general envelope,
  answers HTTP 200 with `{status: "committed", …}` or `{status: "refused", reason}`. The
  transport passes a 200 through, so a refusal arrives as a body, not an error. The first call in
  a workspace, by its owner, turns Lists & docs on with that purpose; after that each person
  confirms their own role, and any other purpose is refused (`workspace_boundary_mismatch`).
- **Same id, same body** returns the stored answer of a committed request; same id, another body
  is `request_id_reused`; refusals are not stored.

### Rules

1. **The words are the site's.** `site/src/lib/household-access.ts` moved to
   `src/protocol/household-access.ts`; the site re-exports it.
2. **The page says only what the read's reason is true of.** `workspace_access_refused` is
   "Lists & docs is not open to you in this workspace".
3. **What is offered:** confirm one's own access for `content_consent_required`; turn Lists &
   docs on for `workspace_access_refused` only when the members list shows the person is the
   owner. Role not known: nothing.
4. **One command for both, always "Me and people I invite".** "Just me" is permanent and stops
   invitations; the lead and the security check decided (2026-12-01) that this app does not offer
   it. The site still does.
5. **Nothing is preselected.** The one choice is the person's own access, Reader or Editor; the
   button names what will be sent, in the site's words.
6. **Bound question** (`beginListsAccess`), like add and remove: one pinned context; one request id
   per role for the opening.
7. **Proof after a lost answer:** the to-do list read back as an actual list means the person can
   read Lists & docs here now (not which role a lost request set). An answer without a list is a
   failed read, on the page and here, never "no to-dos". Otherwise the outcome stays unknown, the choice is held, and Check again sends the same
   request. Once an outcome of the opening was not known, "Nothing was changed" is not said again;
   a later refusal is said with what the read-back shows (`settleListsAccess`).
7a. **The owner is told the setting is for good**, before anything is sent and apart from their
   own access: "This sets Lists & docs here for you and people you invite. It cannot be changed to
   Just me later." Someone only confirming their own access is not told it: they set nothing.
8. **A refusal for "Just me" never asks for a choice this app lacks.** A member is told only the
   owner can use it (the site's words); an owner is told only the person who set it up can.

### Layout, in words

The to-do page's notice keeps its place: the title, and under it one button when something can be
done ("Confirm my access" or "Turn on Lists & docs").

The dialog: the title ("Confirm your access to Lists & docs" or "Turn on Lists & docs"); "Your
access" over two rows of the same height, each a radio, the role and what it allows under it in
the quiet ink, the whole row the target; the chosen row tinted in the accent. Under them, when
there is one, the refusal or "The result is unknown." in the needs-you ink. Footer: Cancel, then
the button, which wraps when its label is long.

### Critique log

Captures at 1440x900, 1280x800 and 390x844 on a production-mode build under the shipped CSP.

Pass 1, five things a default component page also has, checked one by one:

1. **A page title that guessed.** "You are no longer a member" for a refusal that is more often
   "not turned on". The title is true of every case.
2. **A notice with nothing to do** for an access that can be confirmed. It has its one action.
3. **A preselected choice.** None: the button cannot be pressed until a role is chosen.
4. **A button label that ran past its edges** on a phone (the owner's). It wraps.
5. **Radio dots counted as 16px touch targets** by the audit, though the whole row is pressed.
   The audit now counts a labelled radio's label as its target, as it counts a kit input's
   control.

Pass 2:

1. **The Turn on dialog's title changed on the way out**, to the other offer's. It holds what it
   was opened for while it closes.

Pass 3: the list is empty.

What the checks found on the way:

- **The read cannot tell "not turned on" from the other refusals.** Read on the server before the
  titles were written; the owner's title is as neutral as the member's, and the command's answer
  says which case it was.
- **The one request id per opening would have been refused** if the person changed the role after
  a refusal (same id, another body). It is one id per role, and the choice is held while an
  outcome is not known.
- **The proof was a second read of its own.** The read-back used other arguments than the page's
  read and a stricter answer check, neither proven against the server. It is the page's own read
  now, so "confirmed" means exactly that the page will show a list.
- **Focus went nowhere after a confirmation.** The button that opened the dialog goes with the
  notice. Focus goes to the page's title once the list shows and the dialog has finished closing
  (the to-do view's own title is hidden in this layout, and a modal holds focus until it closes).
- **"Turn on" in an archived workspace** would only be refused, with a sentence about membership.
  It is not offered there; the workspace list carries when a workspace was archived.
- **Reading the list again after a confirmation** retried every failed list, the overview too, off
  the Agents page. It leaves the overview out.
- **A missing list read as an empty one.** Found by the security check: the page's to-do read
  turned an answer without a list into "no to-dos", so a malformed answer could settle a lost
  confirmation. Only a list is a list now, on the page too.
- **The owner was not told the setting is permanent.** Found by the security check; rule 7a.
- **Refusals are not stored.** Read in the command: refusals return before the step that stores an
  answer, so the same id can be sent again with another role after one.

## Part 6: A wider thread

Asked for by the owner (2026-12-01): make the thread column resizable, to read it more easily.

### Layout, in words

- On screens 900px and wider, the thread's left edge is a separator named "Resize thread". It is a
  16px target centred on the border, with a 2px line that darkens on hover and while dragging (the
  sidebar rail's treatment) and takes the focus colour under keyboard focus.
- Dragging it left widens the thread. It goes from 300px (style.md `--spacing-details`, the default)
  to 720px (a message at its readable measure), and never so wide that the messages beside it go
  under 360px. A narrower window later makes the thread give way, not the messages.
- Arrow keys step 16px (left wider, right narrower); Home and End go to the ends; a double-click puts
  it back to the default.
- The width is kept for the next thread and the next visit (beside the sidebar's width).
- On a phone the thread covers the stage, as before, and has no edge.
- The drag is upstream's resize drag (`useResizeDrag`), the one the sidebar rail uses; upstream's
  rail itself is not used because a click on it toggles its sidebar.

### Critique log

- **The first edge was a 3px accent line.** Louder than the sidebar's edge beside it, and a default
  look. Now the sidebar rail's 2px line, with the accent kept for keyboard focus only.
- **A 9px target.** Narrower than the sidebar rail's 16px. Now 16px.
- **Fast key presses were lost.** A step read the panel's rendered width, which a press arriving
  before the next render had not yet changed. A step now builds on the last width chosen.
- **Dragging only kept the messages' room by luck at 1440px.** The proof now drags in a 1100px
  window and checks the width the separator reports against the width shown.

## Part 7: When a new release is live

Asked by the owner (2026-12-01): does the new app notice a new version? It did not: an open tab ran the old build until reloaded. The old app had a check; this ports it.

### Layout, in words

- When the server serves a build of `/app` other than the one this tab runs, a quiet card appears under the header's right end: "CommonSwarm was updated", **Not now** and **Update**. On a phone it spans the width under the header. It is never over the composer, takes no focus, and never reloads by itself.
- **Update** reloads. **Not now** hides it for that build, for the rest of the session; a later build asks again; a rollback to the running build hides it.
- The words are the old app's ("updated", never "new version": a rollback is a change too).

### Rules (ported from the old app)

- The probe fetches the page's own path, never its query (it can carry a one-time sign-in code), with no cache; while the tab is visible: on show, on focus, and every five minutes.
- A build is the sorted set of the page's own hashed scripts and stylesheets. A failed fetch, an error status, or a page that is not this app teaches nothing.
- One probe at a time, one queued; a probe already out when the person chose Not now cannot overrule them.
- Upstream T3 Code's update pill is for its desktop app and local server over its own connection, so it is not used here. Desktop and mobile shells need their own update paths later.

### Critique log

- **First placement, bottom right:** over the composer's corner on desktop and over the whole composer on a phone. Moved under the header.
- **The proof read a textarea's text with `innerText`,** which is always empty; it reads the value now.
- **A late answer test** used the dismissed build, so a missing stale-answer guard passed; it now answers with another build.

## Part 8: Waiting on you

Slice 3's second half: what is waiting on the signed-in person across questions (`decision_queue` + `ask_choices`) and to-dos (`waiting_todos_page`), replacing the legacy `.cs-split` / `.cs-card` `TodosView` with a `style.md` / `kit/` surface.

### What was wrong

- `TodosView.tsx` still used the raw scaffolding `.cs-split` / `.cs-card` / `.cs-btn` markup, repeated a topbar title ("Waiting & To-dos"), and pinned a permanent creation form above the queue.
- `AppShell.tsx` computed the sidebar and phone tab-bar badge only from `state.todos` open approvals/offers, missing open questions (`decision_queue`) and showing zero when Lists & docs was unconfirmed even when questions waited.
- Approve/Decline buttons in `TodosView` rendered for every open approval regardless of whether the viewer was the assigned decider (`household_todo_decide` enforces `assignee.id === viewer`), and inline offer acceptance did not gate on `deciderUserId`.

### Rules

1. **Questions are independent of Lists & docs access.** `swarm_read.decision_queue` (+ `decision_queue_page`) and `swarm_read.ask_choices` load independently of `todo_list` refusal. When Lists & docs is not confirmed yet, open questions still render above the Lists & docs confirmation notice; when no open questions exist, the confirmation notice stays the sole stage notice (preserving Part 5's exact focus and capture behavior).
2. **Waiting count combines open questions and waiting to-dos.** `computeWaitingCount` sums open asks from `decision_queue` and open/doing items from `waiting_todos_page`, falling back to `home_overview.needs_you` before the queue loads.
3. **Approve and Decline are strictly gated to the assigned decider.** `canDecideApproval(todo, viewerUserId)` requires `kind === "approval"`, `state === "open"`, `decisionStatus === null`, and `assignee.kind === "user" && assignee.id === viewerUserId`. Inline Approve/Decline on a waiting approval card additionally requires `notes_truncated !== true` and a valid `version >= 1`; otherwise the card offers **Review & decide** to open the full detail panel first.
4. **Offer requests enforce the canonical safety gate and decider check.** `canAnswerOffer(todo, viewerUserId)` requires `offer.deciderUserId === viewerUserId`. Inline acceptance additionally requires `evaluateInlineOfferTerms` eligibility (`notes_truncated !== true`, safe gate, valid `offer_id` and `version >= 1`); ineligible requests show **Review & decide** and open the detail panel with full notes and prerequisite before accepting (`fromDetail: true`).
5. **Choice questions and plain questions answer on the server's exact wire contracts.** Structured choices render with lettered rows (`A`, `B`, …), recommended option first, `"Something else"` last; single fixed choices send v1 `answer_choice` (`option_id`), multi-select / Other send v2 (`option_ids` / `other_text`). Plain asks send directed replies (`post_signal` with `in_reply_to`), plus a quiet **Close as stale** action (`STALE_ASK_CLOSE_BODY`). Untrusted text renders strictly through React text nodes or sanitized `Markdown`, never `dangerouslySetInnerHTML`.
6. **Every RPC and pagination step checks context pinning.** `CloudTransportAdapter` checks `pinned.isCurrent(workspaceId)` before and after every page of `decision_queue`, `decision_queue_page`, `ask_choices`, and `waiting_todos_page`, and fails closed on malformed payloads.

### Layout, in words

- **Stage column** capped at `var(--cs-spacing-waiting-max)` (`860px`), scrolling inside the stage beside an optional right-hand detail rail (`360px` on desktop `>= 900px`, full-stage overlay with Back button on phone `< 900px`, matching the thread panel).
- **No duplicate stage title.** The app header already reads `Waiting on you`. At the top of the column sits one quiet toolbar: segmented view tabs (**Needs you** with count, **All to-dos** when Lists & docs is loaded) and a quiet **New to-do** button opening a `kit/` modal dialog.
- **Questions section:** one clean card per open ask (`--cs-color-raised`, `1px solid var(--cs-color-card-border)`, `--cs-radius-card`) with avatar, sender, clickable conversation place (`#launch-plan`, DM), timestamp, optional **Asked again** pill, prompt text, and interactive choice rows or inline reply bar.
- **To-dos waiting on you section:** approvals and requests use `--cs-color-approval-surface` and `--cs-color-approval-border` (`style.md` approval tokens) with reason badge (`Approval`, `Request`), requester, due date, clickable place, title, optional notes preview, offer terms chips, optional single-line note toggle for inline approvals, and decider-gated **Approve** / **Decline** / **Open** (or **Review & decide**) buttons. Assigned tasks show **Mark done** + **Open**; blocked/hold/removed-agent items show **Open**.
- **All to-dos tab:** dense hairline list (matching the Agents page) split into Open and Closed, never a stack of heavy cards. Clicking a row opens the detail rail with full notes, prerequisite status, decider-gated actions, and comments.
- **Empty state:** quiet `StageNotice` reading `Nothing waiting on you`.

### Critique log

Captures and token audits at `1440x900` (desktop), `1280x800` (laptop), and `390x844` (phone) across `waiting`, `waiting-detail`, `waiting-all-todos`, `waiting-new-dialog`, `waiting-empty`, `waiting-questions-refused`, plus Part 5's `todos-refused`, `todos-closed`, `todos-failed`, and `lists-access-confirm` (0 CSP violations, 0 off-token values, 0 touch target leaks, 29/29 interactive claims holding):

- **Phone channel place chips (`#launch-plan`, `#billing-migration`) first inflated to 44px rectangles.** Putting `min-height: var(--cs-spacing-touch)` directly on the painted chip turned the inline header tag into a tall dark block; moving the hit-area to a `::before` pseudo-element kept it compact visually but failed the button bounding-box touch-target audit. Wrapped the label in an inner `[data-slot="waiting-place-pill"]` so the `<button>` carries the full `44px` coarse-pointer height (`margin: -11px 0`) while the visible pill stays crisp inline with the sender and timestamp.
- **Decline used `tone="danger"` beside primary amber `Approve` on the warm approval surface.** Two warm/reddish fills competed on `#17130F`. Switching `Decline` to `tone="secondary"` lets `Approve` hold the single amber call-to-action cleanly on both queue cards and the detail rail.
- **Empty state `Nothing waiting on you` was double-indented by 24px.** `StageNotice` adds `px-pad-header` inside `[data-slot="waiting-inner"]`, which already carries `padding: 16px var(--cs-spacing-pad-header)`. Zeroing horizontal padding on `StageNotice` inside the tab panel aligns it flush with the segmented control and header title.
- **Lowercase state tokens leaked into copy (`open`, `done`) in the detail rail and Closed list.** Normalized state and decision copy (`Open`, `Doing`, `Done`, `Dropped`, `Approved`, `Declined`) to match Open rows.
- **Public OSS boundary check (`#827`).** Moved `choices.ts` into `shell/packages/contracts/src/choices.ts` instead of importing `site/src/lib/choices.ts`, keeping `shell/` free of non-OSS `../site/` imports.

## Part 9: Unified agent status indicators in channels, threads, and DMs (Stage 1)

Asked for by the owner (2026-12-01): carry T3-Code-style thread status indicators onto agent avatars and names everywhere agents appear in CommonSwarm — channels, threads, 1:1 agent DMs, the `@mention` picker, and Waiting on you question cards — so live agent state is readable directly in conversation without switching to the Agents page.

### Rules

1. **One canonical presenter (`agentStatusIndicator`).** Lives in `shell/packages/runtime/src/agent-status-indicator.ts` and maps strictly from existing workspace-visible `home_overview()` + `classifySeatStatus` (`src/protocol/seat-status.ts`) + `agentDoingTitle`. Stage 1 introduces zero new server RPCs and zero audience expansion; finer local/host turn phases remain deferred to Stage 2 after visibility-rules review.
2. **Truthful geometry and motion.** A filled dot (`shape: "dot"`) renders only when `classifySeatStatus` verifies a live push listener within the 3-minute freshness window; stale or unverified states degrade to a hollow ring (`shape: "ring"`), and waiting/fault states render a diamond (`shape: "diamond"`). The subtle breathing pulse (`cs-status-pulse`) runs only on verified live `Working` states and is disabled under `prefers-reduced-motion: reduce`.
3. **Quiet chat defaults.** Active and attention states (`Working`, `Waiting`, `Needs attention`, `Offline`) render both the avatar corner presence mark and a compact 11px inline mark + short label beside the agent's name (`<AgentStatusInline>`). Calm idle states (`listening`, `not_listening`, `turn_only`) render only the avatar corner mark so conversation timelines stay quiet, with the full `classifySeatStatus` sentence available on hover/focus. When `overview` is absent or omits an agent, indicators fail silent (`null`).
4. **Live freshness parity and bounded age.** `sectionKeepsOverviewLive(section)` covers `roster`, `channels`, and `todos` (`Waiting on you`) so all three live operational surfaces refresh `home_overview()` on open, visibility return, and the 30-second timer, and re-evaluate against the clock every 5 seconds via the existing feed poll tick (no extra timers). Every successful `overview` read stamps its client clock (`receivedAtMs`), and `isOverviewFresh` enforces a 90-second bounded lifetime (`OVERVIEW_LIVE_MAX_AGE_MS`) enforced both in `agentStatusIndicator` and `App.tsx` (including synchronously on `visibilitychange` return before the async refresh resolves). A failed `refreshOverview()` immediately invalidates the matching workspace's cached overview (`overview: null`) and records `"overview"` in `failedReads` (with workspace and sequence fencing so stale/out-of-order failures never clobber a newer successful read), ensuring cached `Working` indicators and `Doing` titles cannot persist across outages or revoked Lists & docs access. On document/admin sections (`brain`, `files`, `invitations`, `settings`), `overview` is left untouched and no stale status badge is rendered.
5. **1:1 agent DM binding.** `splitConversations` sets `peerAgentId` strictly for `kind === "dm"` conversations with exactly one active non-viewer agent member; group DMs and human DMs leave `peerAgentId: null`.
6. **Zero duplicate pills or tab stops.** When an agent message of kind `working-on` already shows the live `Working` inline indicator beside the name, the redundant static `Working` pill is omitted. When `<AgentStatusInline>` is visible beside an avatar, it owns the single keyboard tab stop for that row's status tooltip; avatars carry the keyboard focus stop only when the inline label is omitted.

### Layout, in words

- **Avatar corner mark:** bottom-right presence badge on agent `tile` avatars across timelines, thread panels, sidebar 1:1 agent DMs, DM stage headers, `@mention` rows, and Waiting on you question cards, using surface-matched `--cs-color-*` cutout borders (zero off-token `box-shadow`s).
- **Inline status (`<AgentStatusInline>`):** T3-Code-style crisp 6px mark + short label (`11px`, medium weight) directly after the agent's name, before the timestamp, with a `Tooltip` showing the full authoritative `classifySeatStatus` line (`Working · 38 min`, `Waiting since 17:30 · 2 unseen`, `Key ended`, etc.).
- **DM sidebar & header:** 1:1 agent DMs render the agent's `tile` avatar with its live corner mark in the sidebar and stage header, plus `<AgentStatusInline>` beside the agent name in the stage header.
- **`@mention` picker:** agent suggestions render their `tile` avatar + corner mark alongside a right-aligned compact status label (`Working`, `Waiting`, `Offline`).

### Critique log

Captures and token audits at `1440x900` (desktop), `1280x800` (laptop), and `390x844` (phone) across `workspace`, `thread`, `agent-dm`, `dm`, `mention-menu`, `waiting`, `lists-access-confirm`, `tick-channels`, `tick-brain`, `tick-agents`, and `tick-leave` (0 CSP violations, 0 off-token values, 0 touch target leaks):

- **Avatar corner cutouts initially risked custom `box-shadow` ring leaks.** Replaced ring shadows with surface-keyed `border: 2px solid var(--cs-color-ground | --cs-color-sidebar | --cs-color-raised)` (plus matching hover cutout border on hovered message rows) so the token audit passes cleanly with zero off-token values.
- **Duplicate keyboard tab stops on agent messages.** When both the avatar wrapper and `<AgentStatusInline>` carried `tabIndex={0}`, keyboard users hit two identical status tooltips per message. Deduplicated so `<AgentStatusInline>` owns the tab stop whenever a label is rendered, while the avatar owns it only for calm idle states without an inline label.
- **Stale status on non-polled sections.** Added `todos` to `sectionKeepsOverviewLive` and suppressed `agentStatusFor` off live sections (`brain`, `files`, `invitations`, `settings`), matching `workingAgentCount`'s truthfulness invariant so stale overview data is never displayed as live status.

## Part 10: Channels, Threads & DMs Composer + Reading Ergonomics

Asked for by the owner (2026-12-01): bring T3-Code-grade composer and reading creature comforts into channels, threads, and direct messages — per-surface persisted drafts, honest unread boundaries, and calm Jump-to-newest navigation — strictly inside `shell/` with zero server/schema changes and full multi-account storage hygiene.

### Rules

1. **Per-account, per-workspace, per-surface persisted text drafts (`ComposerDraftStore`).** Lives in `shell/packages/runtime/src/composer-drafts.ts` and persists strictly under `commonswarm:shell:v1:drafts:<originHash>:<loginId>` (one isolated bucket per signed-in account and deployment origin, zero collision with `site/` or credential slots). Entries are stored as a schema-validated JSON array (`{ v: 1, entries: [{ w, s, t, u }] }`) — zero dynamic object keys, zero prototype-pollution surface, zero delimiter collisions.
2. **Strict bounds & fail-safe storage.** Capped at `16,000` chars per draft (surrogate-safe clamping), `50` LRU entries per account, and `128 KiB` serialized UTF-8 per account bucket. Blank whitespace is never persisted; clearing the final draft deletes the storage key rather than writing an empty tombstone. Corrupt JSON, unknown schema versions, and `QuotaExceededError` fail safe without throwing. Binary `File` staged attachments live strictly in memory (never serialized to `localStorage`).
3. **Lock-serialized durable ownership fencing & sign-out erasure.** `ComposerDraftStore` requires an ownership coordinator (`ShellAccountManager` / `DraftOwnershipCoordinator`) before touching durable storage (failing closed to memory-only when unbound or when `accounts.sharedPersistenceAvailable` is `false`). Every durable `setDraft` and `clearDraft` write serializes through `ShellAccountManager.withOwnedLoginLock(loginId, ...)` using the exact `registry -> slot` lock order and rechecks durable login ownership (`hasDurableOwnership(loginId)`) inside the lock boundary; erasure hooks (`onLockedLoginErasure`) run synchronously inside that exact same lock boundary during `signOut`, `signOutAll`, and same-user login replacement before locks are released:
   - `signOut(loginId)` deletes only that account's durable bucket and in-memory state (leaving other still-signed-in accounts intact);
   - `signOutAll()` sweeps every `commonswarm:shell:v1:drafts:<originHash>:*` key and clears all in-memory drafts and staged files;
   - re-authenticating the same user replaces its `loginId` and deletes the retired `loginId`'s draft bucket;
   - a surviving stale tab can never recreate a removed or replaced login's bucket, even before cross-tab `storage` events are delivered;
   - `switchAccount` purges departing in-memory staged `File` handles and unmounts `<ChatView key={contextKey}>` so zero cross-account or cross-workspace bleed can occur.
4. **Honest unread boundaries (`findFirstUnreadSignalId`).** Reads the server's existing `read_through_at` / `read_through_id` cursor on `swarm_read.conversations` (matching `swarm.conversation_summary_json` down to Postgres microsecond precision + UUID tie-breaking). Never fabricates a divider when `unreadCount <= 0`, when `readThroughAt` is null/malformed, when only viewer-authored messages follow the cursor, or when `hasEarlier` is true and the boundary sits on an earlier unloaded page. Live incoming non-viewer messages arriving while scrolled up place an honest `New` divider directly above the first newly-arrived message (and always start a full non-compact author header). Replying in the surface or leaving and returning clears the latched divider cleanly.
5. **Calm Jump-to-newest across channels, DMs, and threads.** Scrolling `>= 160px` away from the bottom shows a calm secondary `Jump to newest` pill (never flashing on small micro-scrolls or causing continuous scroll reflow churn); new arrivals while scrolled up preserve the reader's scroll position and upgrade the pill to `New messages` (or `New replies` in `ThreadPanel`) in warm accent tint. Both buttons are keyboard reachable and hand focus cleanly back to the scroller on keyboard activation.

### Layout, in words

- **Unread divider (`[data-slot="unread-divider"]`):** full-width `1px` warm amber hairline (`--cs-color-accent-border`) with centered `New` label (`--cs-color-accent-ink`, `--cs-text-badge`, weight `600`), matching `day-divider` vertical rhythm and un-compacting the first unread message below it.
- **Floating jump pill (`[data-slot="jump-to-newest"]`):** `position: absolute` above the composer, centered inside the exact reading/composer measure (`calc(var(--spacing-message-max) + 48px)`) in `Timeline` and centered inside `ThreadPanel`'s scroll wrapper, using `Button` (`rounded-pill`, `shadow-popover`) so phone touch targets stay `>= 44px` with zero layout shift.

### Critique log

Captures and token audits at `1440x900` (desktop), `1280x800` (laptop), and `390x844` (phone) across `workspace`, `unread-channel`, `scrolled-up`, `thread`, `thread-scrolled`, `dm`, `agent-dm`, `composer-typed`, and `send-failed` (0 CSP violations, 0 off-token values, 0 touch target leaks, 95/95 interactive chat & ergonomics claims holding):

- **Live unread divider caused a 28px scroll jump on subsequent `Earlier messages` load.** `seenRef.current.height` was recorded before the live `[data-slot="unread-divider"]` rendered into the DOM, making `scroller.scrollHeight - seen.height` overshoot by the divider's height. Syncing `seenRef.current.height` in `useLayoutEffect([unreadDividerId])` (and capturing live `scrollHeight` on `Earlier messages` click) restored pixel-exact anchoring.
- **`Jump to newest` pill drifted right of the composer on 1440px desktop.** Centering across the full stage (`inset-x-0 justify-center`) placed the pill near the right edge of the left-aligned 712px reading column. Constraining the floating wrapper to `max-w-[calc(var(--spacing-message-max)+48px)]` with `md:px-pad-header` centered it squarely over the composer and message column across desktop, laptop, and phone.

## Part 11: Message reactions across channels, threads, and DMs

Brings message reactions to channels, threads (both root and replies), and direct messages strictly inside `shell/` over the existing server RPCs (`conversation_history` with `include_reactions: true`, `swarm_read.signal_reactions`, and `/functions/v1/command` `add_reaction` / `remove_reaction`) and shared protocol validation (`src/protocol/signal-reactions.ts`), with zero server, schema, or edge changes and full standalone `commonswarm-app` OSS export parity.

### Rules

1. **Shared protocol validation, zero `site/` imports.** `shell/packages/runtime/src/chat-reactions.ts` derives `REACTION_PICKER_EMOJIS` directly from `SIGNAL_REACTION_SHORTCODES` and validates every emoji through `normalizeReactionEmoji` (`src/protocol/signal-reactions.ts`). Command builders (`addReactionCommand`, `removeReactionCommand`) emit the exact three-key payloads (`kind`, `signal_id`, `emoji`, omitting `source` so human reactions default to `"manual"`) and reject non-UUID signal ids or invalid emojis before hitting the network.
2. **History reads and live readback stay truthful and fail closed.** `historyRequest` sets `include_reactions: true`, and `signalFromRow` parses grouped reactions fail-closed (dropping malformed groups, invalid emojis, and empty actor lists). Because `readNewerSignals` only fetches rows after `newerCursor`, `WorkspaceController.refreshActiveFeed` piggybacks a bounded `signal_reactions` readback over `swarm_read.signal_reactions` for the newest 50 loaded messages plus any active thread root and its replies, with strict UUID filtering, 50-id batching, 500-row pagination, and fail-safe handling (`truncated: true` never wipes reactions on omitted messages).
3. **Optimistic toggles with strict per-`(signalId, emoji)` isolation and stale-poll fencing.** `WorkspaceController.toggleReaction` applies and rolls back only the single `(signalId, emoji)` delta so concurrent toggles on distinct emojis never clobber each other, dedupes rapid duplicate clicks while the same `(signalId, emoji)` command is in flight, pins every read and write to `PinnedAccountContext` (clearing pending toggles on account/workspace switch), and fences background polls via `reactionMutationSeq` + `pendingReactions` overlay so pre-mutation polls can never revert committed reactions or flicker in-flight toggles. Server refusals (such as `409 reaction_limit_reached` at the 64-emoji per-actor bound) roll back cleanly and show a quiet inline `role="alert"` directly below the reaction strip.
4. **Accessible, keyboard-first, zero clutter.** Messages with no reactions show no empty row. Reaction pills carry `aria-pressed`, tabular counts, and tooltips naming reactors with `"you"` first (resolved from workspace members, active roster, and loaded signal authors as plain React text nodes). The 12-emoji reaction popover supports arrow keys, `Home`/`End`, `Enter`/`Space`, and `Escape` focus return.

### Layout, in words

- **Message hover/focus actions (`[data-slot="message-actions"]`):** quiet `Add reaction` (`SmilePlusIcon`) button beside `Reply in thread` and `Copy text`. While the action-bar picker is open, `[data-slot="message"][data-picker-open]` keeps the row raised and the action group visible.
- **Reaction strip (`[data-slot="reaction-bar"]`):** placed below message text/attachments and above `[data-slot="thread-line"]`. Default pills use `--cs-color-elevated` with `--cs-color-card-border`; viewer-reacted pills use `--cs-color-accent-surface`, `--cs-color-accent-border`, and `--cs-color-accent-ink`. A trailing quiet `+` pill appears beside existing reactions.
- **Reaction popover (`[data-slot="reaction-picker"]`):** `kit/` `Popover` (`--cs-color-popover`, `--cs-color-border`, `--cs-shadow-popover`, no blur) in a 6×2 grid on desktop (`32px` cells) and a 4×3 grid on coarse pointers (`44px` cells with `touchBackdrop`). Inline reaction pills and `+` buttons extend their coarse-pointer hit area via `::after` to `44×44px` without inflating the visual pills.

### Critique log

Captures and token audits at `1440x900` (desktop), `1280x800` (laptop), and `390x844` (phone) across `workspace`, `reaction-picker`, `thread`, `dm`, `agent-dm`, and `unread-channel` (0 CSP violations, 0 off-token values, 0 touch target leaks, 119/119 interactive chat, ergonomics & reaction claims holding):

- **Phone action icons crowded the `Question` badge and clipped line 1 when the picker opened.** On `390px` touch viewports (`@media (hover: none)`), placing both `Add reaction` and `Reply in thread` at `top: 2px` with `28px` visual height let the active button highlight touch the first line of message prose and crowd badges in the author header. Reserving `padding-right` on non-compact message headers (`60px` in timeline, `32px` in thread rail), adding `2px` bottom header margin, and anchoring `22px` visual icon boxes at `top: 4px; right: 6px` (keeping upstream `Button`'s `44×44px` `::after` hit target) aligned the icons cleanly inside the author header band with zero prose overlap.
- **Reaction bar sat slightly tight above compact continuations.** Adjusting `[data-slot="reaction-area"]` margin to `5px 0 2px` balanced breathing room above and below the pills without inflating timeline density.

## Part 12: Workspace Files

Rebuilds the Files section on `style.md` tokens and `kit/` primitives (`shell/apps/web/src/files/FilesView.tsx` + `shell/apps/web/src/styles/files.css`), retiring the legacy `.cs-stage` / `.cs-topbar` / `.cs-table` scaffolding while adding safe signed-URL download, strict raster-only lightbox preview, workspace file upload (`file_version_create` → same-origin storage PUT → SHA-256 → `file_version_commit`), calm inline removal (`file_tombstone`), and client-side search — strictly inside `shell/` (+ `tests/shell-wire-contract.test.ts`), with zero server/DB/edge changes and clean standalone `commonswarm-app` OSS export parity.

### What was wrong

- Legacy `FilesView.tsx` rendered inside `.cs-stage` / `.cs-topbar` (hidden by `.cs-topbar:not(:has(.cs-topbar-actions))`, hiding its own `Refresh` button) and a raw HTML `.cs-table` with no upload, no preview, no removal, and no filter.
- `App.tsx` mounted `FilesView` without gating on `state.listsLoaded`, showing an empty table before the workspace's files read finished, and did not key `FilesView` on `contextKey`.
- `WorkspaceController.normalizeFile` dropped `current_version` and `uploaded_by_kind`, and did not filter uncommitted pending rows (`current_version < 1`).
- `FilesView` relied on raw `file.downloadUrl` instead of minting fresh same-origin signed `/storage/v1/` downloads through `file_download_url` + `downloadStorageBytes`.

### Rules

1. **Honest loading, empty, and failure states.** `App.tsx` gates the Files section on `state.listsLoaded` (matching `AgentsView`) and keys `FilesView` on `contextKey` so filters, inline confirmations, and previews never bleed across accounts or workspaces. Before lists load, the stage stays blank; when loaded and failed it shows `StageNotice` `"Files did not load"` + **Try again**; when loaded and empty it shows `StageNotice` `"No files shared yet"`.
2. **Accurate committed-file listing (`normalizeFile` + `filesRefreshSeq`).** `WorkspaceController` excludes both `tombstoned_at !== null` and uncommitted `current_version < 1` rows, keeps `currentVersion` and `uploadedByKind`, and fences `selectWorkspace`, `retryFailedReads`, `refreshFiles`, and `tombstoneWorkspaceFile` with a monotonic `filesRefreshSeq` so an older in-flight refresh can never overwrite a newer read or resurrect a removed file.
3. **Untrusted bytes remain strictly untrusted (`FILE_CONTENT_WARNING`).** Whenever files are listed, `FILE_CONTENT_WARNING` renders verbatim in a calm `role="note"` strip. Filenames and resolved uploader names render strictly as React text nodes (hostile HTML never becomes markup). Inline preview (`ImageLightbox`) is gated strictly on `canPreviewWorkspaceFile` (PNG, JPEG, GIF, and WebP `<= 25 MiB` only — never SVG, HTML, PDF, or archives), with `AbortController` + monotonic request IDs and guaranteed `URL.revokeObjectURL` cleanup on close or unmount. Downloads always mint a fresh short-lived same-origin `/storage/v1/` download path via `loadAttachmentBlob` (bounded by 25 MiB and `PinnedAccountContext`) and trigger a `rel="noopener noreferrer"` blob download.
4. **Pinned upload & calm removal on exact wire contracts.** `shell/packages/runtime/src/workspace-files.ts` builds exact-key `file_version_create`, `file_version_commit`, and `file_tombstone` commands (verified against the real bundled command edge in `tests/shell-wire-contract.test.ts`), derives bare allowlisted MIME types from the extension (never trusting OS `File.type`), reuses the server's returned `file_id` on `file_version_commit` when uploading a new version of an existing name, validates `upload_path` through `resolveSafeStorageUrl` before PUT, and checks `pinned.isCurrent(workspaceId)` before and after every async boundary. Removal uses an inline single-step confirmation (`Keep` focused by default, `Escape` cancels and restores focus to the trigger, `Remove` tombstones with 30-day server retention and converges idempotently on `409 file_tombstoned`).

### Layout, in words

- **Stage header:** `Files` title on the left, quiet **Upload file** secondary button at the right end (opening the hidden `<input type="file">` synchronously inside the click handler so user activation is preserved across browsers, matching `Add agent` in `AgentsView`).
- **Stage column:** capped at `var(--cs-spacing-waiting-max)` (`860px`), starting with a compact filter bar (`Filter files…`, file count in `tabular-nums`, **Refresh**), optional transient upload/error feedback strip, the quiet hairline untrusted-bytes note (`role="note"`), and a dense hairline file list (`[data-slot="file-row"]`).
- **Each row:** type glyph, middle-truncated filename (`title` holds the full name) with a compact mono `vN` badge only when `currentVersion > 1`, secondary metadata line (size, mono declared MIME, resolved member/agent uploader, relative age with exact timestamp tooltip), and right-aligned **Preview** (safe raster images only), **Download**, and **Remove** actions. Confirming removal expands a warm hairline confirmation band directly inside the row without a modal dialog.

### Critique log

Captures and token audits at `1440x900` (desktop), `1280x800` (laptop), and `390x844` (phone) across `files`, `files-empty`, `files-loading`, `files-failed`, `files-preview`, `files-confirm-remove`, and `workspace` (0 CSP violations, 0 off-token values, 0 touch target leaks, 22/22 interactive files claims and 119/119 chat claims holding):

- **Duplicate `Upload file` button on the empty state.** Putting `Upload file` both in the stage header and as the `StageNotice` action repeated the same button twice on `files-empty`. Omitting the `StageNotice` button when the stage header owns the trigger matches `AgentsView` cleanly.
- **Desktop filter input sat 10px taller than the adjacent `Refresh` button.** Kit `Input` defaults to `42px` while `Refresh` (`size="sm"`) is `32px`. Matching the filter input to `var(--cs-spacing-btn-sm)` (`32px`) on `@media (pointer: fine)` while retaining `var(--cs-spacing-touch)` (`44px`) on `@media (pointer: coarse)` aligned the toolbar cleanly on desktop without hurting phone touch ergonomics.
- **Phone row actions shifted right on previewable image rows.** Placing the optional `Preview` icon before `Download` indented `Download` on PNG rows relative to PDF/CSV/SVG/MD rows on `390px` phone width. Ordering `[data-file-download]` first (`order: -1`) under `@media (max-width: 640px)` aligned every `Download` button straight down the `26px` content edge on phone while keeping right-aligned vertical column alignment on desktop.

## Part 13: Command Palette (`⌘K`) and Settings

Rebuilds the final two live legacy web surfaces — the `⌘K` Command Palette (`shell/apps/web/src/palette/CommandPalette.tsx` + `palette.css` + pure `command-palette.ts`) and Settings (`shell/apps/web/src/settings/SettingsView.tsx` + `settings.css`) — on `style.md` tokens and `kit/` primitives, retiring `components/CommandPalette.tsx`, `components/SettingsView.tsx`, and all `.cs-palette*` legacy CSS rules, strictly inside `shell/` with zero server/DB/edge changes and clean standalone `commonswarm-app` OSS export parity.

### What was wrong

- Legacy `CommandPalette.tsx` rendered a hand-rolled `.cs-palette-backdrop` / `.cs-palette` div with a flat ungrouped list, omitted workspaces, agents, and workspace files, showed no unread counts or live agent status, had no empty-match notice, and did not close automatically when switching accounts or workspaces.
- Legacy `SettingsView.tsx` used `.cs-stage` / `.cs-topbar` / `.cs-card` / `.cs-btn-danger` scaffolding, exposed raw internal `SHELL_STORAGE_NAMESPACE` strings, offered no per-account Switch, Sign out, or Add account controls, and fired `Sign out all` immediately with zero confirmation.

### Rules

1. **Deterministic grouped search (`shell/packages/runtime/src/command-palette.ts`).** Empty queries render a focused high-signal jump list (**Channels** with `#general` first then unread then alphabetical, excluding archived channels; **Direct messages**; **Workspaces** when more than one is joined; and **Sections**). Typing any query performs multi-token case-insensitive matching across all 7 groups (**Channels**, **Direct messages**, **Workspaces**, **Sections**, **Agents**, **Files**, **To-dos**), ranking exact > prefix > word-boundary > substring > detail/keyword matches within each group.
2. **Accessible kit `Dialog` palette.** `CommandPalette` runs inside `kit/` `Dialog` (`aria-label="Command palette"`, `bottomStickOnMobile={false}`), focuses the search combobox immediately on open, manages `aria-activedescendant` across `ArrowUp` / `ArrowDown` / `Home` / `End` / `Enter` / `Escape`, scrolls active items into view, resets query state on close, and closes automatically whenever `contextKey` (account or workspace) changes. Live agent status indicators and unread counts carry through from `App.tsx` without extra fetches.
3. **Calm account management in Settings.** `SettingsView` keys on `activeAccount.loginId`, displays every signed-in account with `Avatar`, `Active` badge, and mono email/id, supports per-account **Switch** and **Add account** (GitHub / Google via existing `startOAuth`), hides **Sign out all** when only one account is signed in, and gates both per-account **Sign out** and **Sign out all** behind inline confirmation strips (`Keep` focused by default, `Escape` cancels and restores focus to the trigger, stating that local saved drafts for the signed-out account(s) will be cleared). `Open Source Notices` continues to render `SHELL_OPEN_SOURCE_ATTRIBUTION` cleanly on `style.md` tokens.

### Layout, in words

- **Command palette (`[data-command-palette]`):** `kit/` `DialogPopup` (`max-width: var(--cs-spacing-dialog)`) with a borderless search header (`SearchIcon`, combobox input, quiet `X` clear button when non-empty), hairline-separated scrollable grouped listbox (`max-height: 380px`, `36px` desktop rows, `44px` coarse-pointer touch rows), and a quiet desktop-only keyboard hint footer (`↑ ↓ Navigate`, `↵ Open`, `Esc Close`).
- **Settings (`[data-slot="settings"]`):** `max-width: var(--cs-spacing-waiting-max)` (`860px`) matching `AgentsView` and `FilesView`, containing hairline-separated **Accounts** rows with inline sign-out confirmations, secondary **Add GitHub account** / **Add Google account** actions, and one raised hairline **Open Source Notices** card.

### Critique log

Captures and token audits at `1440x900` (desktop), `1280x800` (laptop), and `390x844` (phone) across `palette`, `palette-filtered`, `settings`, `settings-confirm-signout`, and `workspace` (0 CSP violations, 0 off-token values, 0 touch-target leaks, 18/18 palette & settings claims and 119/119 chat claims holding):

- **Upstream `DialogPopup` default `initialFocus` kept focus off the search combobox on open.** Adding `autoFocus` plus an open-time focus effect focused the search input immediately so `ArrowDown`, `Home`, `End`, and typing work right after `Ctrl+K` / `⌘K`.
- **Native `<input type="search">` clear icon painted harsh bright white on `palette-filtered`.** Suppressed `::-webkit-search-cancel-button` and added a quiet `style.md`-token kit clear button (`XIcon`) when the query is non-empty.
- **Phone palette placeholder clipped mid-word (`"secti"`) at `390px` width.** Shortened copy to `"Jump to channel, person, or file…"` so it fits cleanly at `16px` phone font size.
- **Active account's quiet `Sign out` button on phone looked indented beside the bordered `Switch` button below it.** Pulling a leading `[data-tone="quiet"]:first-child` by `-10px` under `@media (max-width: 640px)` aligned the button text flush with the account name above it.
