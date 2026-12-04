# Reviewing an invitation

Someone inside CommonSwarm invites a person who already has an account. The invitation waits for
that person. Joining shows them to the people there and shows them the workspace's shared
content, so it is a review with consent, not a button.

The previous app had this as a card and a dialog. The new app lists invitations but could not
act on them. This slice builds the review here.

## What is shared and what is not a design choice

The steps are the repository's shared controller (`src/cloud/human-invite-controller.ts`), the
same one the site runs, over the shared client. This app draws its view and supplies a client
bound to the signed-in account (`packages/runtime/src/invitation-review.ts`).

The content of the consent comes from the site's review and is kept exactly:

1. **Nothing is chosen for the person.** Neither kind of access is selected when the review
   opens, or when it is opened again.
2. **A tick: "I'm joining as myself."** Join does nothing without it.
3. **The server's disclosure is shown as sent.** The app adds no words to it and removes none.
4. **What stays private** is said in one line: your other workspaces.
5. **The two kinds of access** use the shared sentences (`src/protocol/household-access-copy.ts`).

The dialog standard says "defaults, not switches". On this dialog it loses to rule 1: a
preselected access would be consent the person did not give.

## What the server does (read, not assumed)

- The list read returns invitations to this person that are still open: the workspace's name,
  who invited them, when it expires.
- A preview returns who is there, the disclosure, the expiry, a digest of what was shown and the
  consent version.
- Joining sends the consent version, that digest and the access chosen. If the workspace changed
  since the preview, the digest no longer matches and the join is refused (`review_changed`):
  the person reviews again.
- Declining removes the invitation. It cannot be undone from here.
- The envelope for this kind carries a request id, the client version and the command, with no
  workspace and no stream. The edge refuses either.
- A result that could not be read is asked for again with the same request id, so a retry is
  never a second join.

## Layout, in words

**The Invitations page.** The page title, then the invitations to this person, then (in a
workspace) the form that sends one. Each invitation is one card: a sentence, "{Inviter} invited
you to {Workspace}.", with both names in the strong ink, and at the right two buttons: Review
(secondary) and Decline (quiet). On a phone the buttons go under the sentence, full width, at
touch height. With no invitations the list is not drawn: no heading and no empty sentence.

**Declining asks once, in place.** The card's buttons become "Decline {Workspace}?" with
Decline (the needs-you tone) and Keep (quiet). No dialog: the question sits where the button
was pressed.

**When the list cannot be read** the page says "Invitations did not load" with Try again, as
other lists do. It never shows as "none".

**The review is a dialog** (the upstream dialog; on a phone it fills the width at the bottom of
the screen as that dialog does). Top to bottom:

1. The title: "Join {Workspace}?"
2. **Who is here.** A small label in the label style, then the people as one line of names, each
   followed by its role in the muted ink.
3. **What you will see.** The same label style, then the server's disclosure in the prose ink,
   and under it one line: "What stays private: your other workspaces."
4. **Your access.** Two cards side by side (stacked on a phone), each a whole-card target: the
   name of the access in the strong ink and its sentence in the muted ink. The chosen card has
   the accent border and the accent tint. Neither is chosen at first.
5. **The tick.** A checkbox and "I'm joining as myself."
6. A line for what happened, when something did: the controller's own sentence, in the needs-you
   ink when it is a failure.
7. The expiry, in the fine-print size and the muted ink.
8. The footer: "Join {Workspace}" (primary) and "Not now" (quiet). Join is disabled until an
   access card and the tick are both chosen, and while a request is out.

Not now and Escape close the dialog and return focus to the Review button. Nothing is sent.

**After joining** the dialog closes. The card becomes "You joined {Workspace}." with one button,
Open, which goes to that workspace. The workspace also appears in the rail.

**When the workspace changed since the review** the dialog says so in the status line, clears
the access and the tick, and offers "Review again" in place of Join.

**When the result could not be read** the dialog stays as it is, says so, and Join becomes
"Check again": pressing it asks for the same request's result.

## Critique log

Captures at 1440x900, 1280x800 and 390x844: the list, the review as it opens, the review with
both choices made, the decline question, after joining, a workspace that changed, a result that
could not be read, and a list that did not load.

Pass 1, against the spec:

1. **The access inputs were 16px targets.** On a phone the capture run's touch check failed
   them. The real input now lies over the whole card (and the whole consent line), unseen, and a
   drawn mark shows the choice, so the target is the card. A phone claim taps the sentence, far
   from the mark, and the access is chosen.
2. **The cards kept the kit card's column direction**, so the buttons sat under the sentence on
   a wide screen. A row on wide screens; under the sentence, full width, on a phone.
3. **The button after joining was named only "Open".** Read out alone that says nothing, and
   on a phone it sat beside "Open navigation". Its name is now "Open {Workspace}"; the word on
   the button is still Open.

Pass 2, five things a default component page also has, checked one by one:

1. A preselected option in the choice group. Not there, and three claims hold it: on opening,
   on opening again, and on reviewing again after a change.
2. A helper paragraph under the title. Not there; the sections carry what has to be said.
3. Browser-default radio and checkbox. Drawn marks on tokens: a ring for the access, a filled
   square with a tick for the consent, the accent colour for both.
4. A spinner while the preview loads. The title is already known from the list, so it is shown
   at once and only the body is held, as three bars.
5. A modal confirm for Decline. The question is asked in the card, where the button was.

Nothing left on the list.
