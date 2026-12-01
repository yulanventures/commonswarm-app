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
5. **One request id per opened question.** After an answer nobody could read, the same question
   sends the same id, and the roster is read again: an agent that is gone from it was removed.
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

Pass 2, five things a default component page also has, checked one by one:

1. An alert dialog titled "Are you absolutely sure?" over a paragraph. The title names the
   agent and the place; the body is three lines, each one fact about this outcome.
2. A destructive button labelled Continue or Delete. The button says what it does: "Remove from
   workspace", or "Permanently remove".
3. A warning icon in a tinted circle. None; the words carry it.
4. A spinner while the server is asked. One line of words, and no button to press.
5. A toast after it is done. None: the row is gone, which is the news.

Nothing left on the list.
