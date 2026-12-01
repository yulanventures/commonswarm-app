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
- Under it, one line in the secondary ink: "On the approval page, choose {Workspace}.", the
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
