# The Audit

The Audit page shows who did what on the server, when, and how it ended. To open the page, click "Audit" in
the sidebar, under "Settings". It has two tabs:

- "Everything": each change of the settings, of a zone and of an account, each login, and each action, such
  as a flush of the cache.
- "Revisions": each saved version of the settings files. An operator or an administrator can roll back to an
  older one here.

The page does not read by itself again. To read the open tab again, click "Read again" at the top right.
An old link to the page "History" opens the tab "Revisions".

The server keeps an entry for a time, 365 days by default. An administrator changes this time with "Keep the
audit for" on the DNS page. A change of the records of a zone goes after 90 days, whatever that number is.
See [How long the audit keeps an entry](settings.md#how-long-the-audit-keeps-an-entry).

## The list of everything

The newest row is first. Each row has:

- "When": the date and the time, in the time zone of your browser.
- "Who": the name that the person had at that time, and how they came in, in gray:
  - "Session": they logged in to the console.
  - "API token": a program used a token of the account.
  - "Local socket": a command on the machine of the server.
  - "Command line": a command that ran while the server was stopped.
  - "The server": nobody asked for it. The server did it by itself. A settings file that somebody edited on
    the machine shows this too.
- "What": what they did, such as "Turned blocking off: for 10 min".
- "On": what they did it to, such as an account, a list, a zone or "Revision 43".
- "Result":
  - "Done" in green: it worked.
  - "Failed" in red: it did not work. The panel of the row says why.
  - "Not known if it was done" in yellow-brown: a restore of a backup ended the row, and nothing says if the
    action was done. The row does not change any more.
  - "Began, and the end is not known" in yellow-brown: the server wrote that the action began, and then it
    did not write an end. For example, the server stopped in between. The action can be done or not done.

A failed login, a request that the server refused, and a read have no row. If one account gets 100 failed
logins in an hour, one row "Many failed logins" says it. If 10 wrong codes came with the right password of
an account since its last good code, one row "Many wrong codes" says it. The server
manual says what to do: [Somebody sends wrong codes of a second factor](../server/troubleshooting.md#somebody-sends-wrong-codes-of-a-second-factor).

On a phone, each row stacks. On a screen of middle width, the name stands under
"What", and "On" shows only in the panel of the row.

## Find a row

The controls above the list choose which rows show. The address of the page holds each choice, so you can
keep it as a bookmark or send it to somebody.

- The time: "Last 24 hours", "Last 7 days", "Last 30 days" or "All time".
- "Who did it": the name of an account. Type the whole name. Capital letters count, so "Dana" does not find
  "dana".
- "Kind": "Settings and zones", "Accounts", "Logins", "Actions" or "Overrides of signing". An override is a
  decision about a signed zone that the server does not make by itself, such as the end of its signing.
- "Action": one action, such as "Flushed the cache".
- "Include changes by machines": also shows the changes of records that the server made by itself or for a
  device. There can be very many, so they are off at first.

Each kind, action or thing that is on has a button under the controls. Click it to take that one off.
"Clear filters" takes all of them off, and keeps the time.

"Older", "Newer" and "Back to newest" under the list go through the pages. "Rows per page" sets how many
rows a page has.

A search for something rare can take long, so the server looks through a part of the rows at a time. If it
found nothing yet, the page says "Nothing found yet." Click "Keep looking" to go on. Only "Nothing matches
the filters." means that the server looked through all of it.

If the server started again while you read, it can lose the place of an older page. Then the page starts at the
newest row again, and says so.

## One row in full

Click a row to open its panel. It shows all that the row holds. For a change of the settings, it also shows
each setting with its value before and after:

- "Default" means that the file did not hold the setting, so the default value applied.
- "It changed. The audit does not keep this value" means that the value can hold a secret or a private text.
- A list shows the entries that were "Added" and "Removed". The audit takes private parts out of an entry, such
  as the path of an address. So the same text can stand in both, where only the private part changed.
- A file of records or a blocklist shows how many lines came and went.
- A very large change, and a row of an older Tadoru server, show the names of what changed, or only the words
  of the server.

An override of signing, and a choice or a statement in the change of a key, has two more parts:

- "What the person saw": what the server knew about the name when the person decided. Each fact has its own line,
  such as the state of the zone and its DS records.
- "What the server said": the risk that the server named for the way that the person took, or what it asked
  the person to make sure of first. For the change of a key, this part is "What the person stated", and it says
  what the person chose or stated.

Both are the words of the server at that time, so they do not change later. If the result is "Not known if it was
done", they still say what the person read before.

"Revision 43" in the panel is a link to that revision in the tab "Revisions", where you can roll back to it.

"Filter by this row" at the end of the panel shows only the rows with the same recorded name, of the same
action, or about the same thing. The recorded name is the name that the account had at that time. If somebody
renamed an account and gave its old name to another one, the rows of both can show.

## Who sees what

- An administrator sees every row. A group of accounts can make an account an administrator too. They alone see the logins, the changes of accounts, the address that a
  person came from, and the id of their session or token. This id is not a secret, and nobody can log in
  with it.
- An operator and a viewer see the changes of the settings and of zones, and the actions.
- An account with the role "Limited" needs a right to the audit. It sees only the changes and actions of the
  parts that it can view. If a change also touched something else, the panel says "This change also touched
  something that your account cannot view."

If your account cannot read the audit, the page shows the words of the server. If somebody takes the right
away while you read, the rows go with the next read. After another failure, the rows stay, with the error above
them.

## The revisions

The tab "Revisions" shows every [revision](../server/glossary.md#revision) of the settings files, newest first. A
revision is one saved version of all the settings files of the server. For each revision, the tab shows its
time, who made it, what changed and whether the server applied it.

The tab reads the newest 200 revisions at three times: on open, after a click on "Read again", and after a
rollback. "Load older revisions" under the table adds the 200 revisions before them.

## The table of revisions

The table has one row for each revision:

- "Revision": the number of the revision. The number goes up by one at each change.
- "When": the date and the time of the revision, in the time zone of your browser.
- "Who": who made the change.
  - A name, such as "dana": the account that saved the change in the console or through the API.
  - "On the server": somebody edited a settings file on the server.
  - "From the cluster": the change came from another node of the cluster.
  - "Dynamic update": a device or another server changed the records of a zone with a DNS
    message.
  - "Certificate order (ACME)": the server wrote a check record into a zone, to get or renew its
    own certificate.
  - "[Serial witness](../server/glossary.md#serial-witness)": the server wrote a new serial into the files of a zone. The serial witness
    keeps a record of the serials that each zone served, so that a serial never goes back.
  - "From a catalog zone": the server changed the member zones of a secondary catalog zone, so
    that they match the catalog that it copies from the primary.
  - Another word: a newer server sent an origin that this console does not know.
- "What": what changed. See [What changed](#what-changed).
- "State": what the server did with the revision.
  - "Running" in green: the server uses this revision now. The server says which revision runs.
    An older server does not say it. Then the running revision is the newest applied revision.
  - "Applied" in green: the server applied this revision, and a newer one came after it.
  - "Refused" in red: the server refused this revision. Under the row, the words of the server
    say why. The settings did not change. The word opens a short description: tap it, click it, or
    press Enter on it.
  - "Interrupted" in yellow-brown: the change stopped before the server applied it. For example,
    the server stopped during the change.
  - Another word in yellow-brown: a newer server sent a state that this console does not know.

A newer revision can be refused. Then an older revision still runs, and the row "Running" is not
the top row.

On a phone, each row stacks. The first line gives the revision, the state and the time. The
next lines give who, then what changed.

## What changed

The "What" column has a line for each settings file that the revision changed, with the settings in the
words of their pages:

- "Changed server.toml: Retries after a failure": the revision changed this setting in the file.
- "Added zones/lab/records.zone" or "Removed zones/lab/records.zone": the revision added or
  removed the file. A file of records, or a file the server could not read, shows no settings.
- "Changed server.toml: only comments or layout": the settings stay the same. Only the comments,
  the spaces or the order changed.
- "with 3 settings": the server counted the settings, but did not name them.
- "70 files changed": the server counted the files, but did not name them.

The row shows the first 3 files and the first 5 settings of each. Then "and 4 more
settings" and "and 2 more files" count the rest.

A revision from an older Tadoru server shows the words of the server instead. So do some refused
revisions, such as a change that the server refused because another change came first.

## One revision in full

Click a row to open the panel of the revision. On a phone, it rises from the bottom. It shows when the
revision came, who made it, its state, and each setting that it changed. Beside the words of a setting is
its name in the file, such as `max_retries`, in gray.

- A setting with one value shows "Before" and "After". "Default" means that the file did not hold the
  setting, so the default value applied.
- A list, such as the blocked names, shows the entries that were "Added", "Removed" and "Changed", and how
  many entries stay the same.
- A file of records or a blocklist shows its line only.

A change of more than 200 files shows the first 200. Click "Show more files" to see the next 200.

The server keeps the settings files of the running revision and of the 10 before it. For an older revision,
the panel shows the values that the audit kept, as [one row in full](#one-row-in-full) does. If the audit has
none, for example for a change of an older Tadoru server, the panel shows the names of what changed, and says
"The server has no values for this change, so this shows its names." A refused revision names what
it tried to change. The settings did not change.

At the end, "In the words of the server" is the text that the server recorded for the change. To close the
panel, press Escape or click outside it.

## Older revisions

The page shows the newest 200 revisions first. To see older ones, click "Load older revisions"
under the table. The page adds up to 200 revisions before the oldest row that it shows. Click
again to go further back. When no older revision is left, the button goes, and the line "No
older revisions." shows in its place.

An older Tadoru server does not give the list in parts. With such a server, the page shows only
the newest 200 revisions, and there is no "Load older revisions".

If the older revisions do not load, the words of the server show above the button. The rows that
the page shows stay. Click "Load older revisions" again to try again.

"Read again" and a rollback read the newest 200 revisions again. The older rows go from the page.

## The link from a save

After you save a settings form, the message "Changes saved as revision 42" has the button "Show in
Audit". The button opens the tab "Revisions" with that revision marked with a gray background. The page
scrolls to the row.

If the revision is not in the rows that the page shows, a line says "Revision 42 is not in the
revisions shown". Click "Load older revisions" to look further back. When the row comes, the page
marks it.

## Roll back to a revision

A rollback puts every settings file back to its content at an older revision. The rollback makes a
new revision. It does not remove the revisions after the older one. Accounts do not change.

Only an operator, an administrator, and an account with the right to change the history see "Roll back to
this". A viewer reads the list only. The server also asks for the right on each part that the rollback changes.

A row has the menu button with three dots, with "Roll back to this", only in this case:

- The server says that a rollback can reach the revision. The server still keeps the settings
  files of that revision, the revision does not run, and the server did not refuse it.
- The server sent the tag of the running revision with the list. A rollback sends that tag, so the
  server knows which list you saw. A server of this console always sends it. Without it, no row
  shows "Roll back to this".

This works on every row that the page shows, also on the rows of "Load older revisions". The
server keeps the 10 revisions before the running one, so an older row usually has no menu.

An older Tadoru server does not say which revisions a rollback can reach. With such a server, the
page guesses: a row offers "Roll back to this" if its state is "Applied", it is older than the
running revision, and it is one of the 10 newest applied revisions under the running revision.

To roll back:

1. Find the revision that you want to go back to.
2. Open the menu of its row and click "Roll back to this". The panel of the revision has the same button.
3. Read the question, such as "Roll back to revision 38?". The text under it says what the
   rollback does.
4. Read "What the rollback changes". See [What the rollback changes](#what-the-rollback-changes).
5. Click "Roll back" to roll back, or "Cancel" to stop. "Roll back" works only after the list of
   changes loads.

When the rollback works, a message says "Rolled back to revision 38 as revision 44". The page then
reads the list again, and the new revision is "Running". After their next read, the settings forms
show the new revision too.

The rollback can turn "Store the names" or "Store the clients" off. Then another message can say
"The query log still holds the names of 4,120 rows". The old rows keep that data until the
query log removes them.

If the rollback changes a setting that waits for a restart, such as "UDP workers", another message
says "1 saved setting waits for a restart of the server.".

## What the rollback changes

The question shows what the rollback changes now, compared with the revision that runs. The
line "Compared with revision 43, which runs now." names that revision. Under it, each settings
file that the rollback changes has a line in the words of the "What" column, such as "Changed
server.toml". Under the file, each setting shows its words, its name in the file and two values:

- "Now": the value that the server uses now.
- "After": the value that comes back with the rollback.

A value shows as the server writes it, so a text keeps its quotes, such as `"nas.example.com"`.
"Default" means that the file does not hold the setting, so the default value applies. A file of
records, such as `records.zone`, shows its line only, with no settings. "No settings file
changes." means that the files of the revision are the same as the files that run now.

A rollback that changes many files shows the first 200. Click "Show more files" to see the next 200. If somebody saves a change while you read, the list loads again from the start.

The list of changes does not show a change of the serial of a zone. The server can also still
refuse the rollback, for example where it changes a frozen zone.

The rollback puts back every settings file of the revision. This includes the files after the
first 200 that you did not open with "Show more files", and the serials of zones. If somebody
saves a change after the list of changes loaded, the server refuses the rollback with "Another
change came first". Then open the question again to see the new list of changes.

If somebody saved a change after the page read the list of revisions, the question says, for example,
"Revision 45 runs now. The list shows revision 43. Read the list again to see the changes in
between." Then "Roll back" waits, because the rollback would also undo changes that the page does
not show. Click "Read the list again". The question closes, and the page reads the list. Then
click "Roll back to this" again.

After a restore of a backup, the question can say "The list is out of date. Read the list again
before you roll back." Do the same: click "Read the list again", then roll back again.

If the list of changes does not load, the question shows the words of the server and "Try
again". For example, the server refuses to list a revision that it refused before. When the
server is busy, wait a moment, then click "Try again". "Roll back" waits until the list of
changes loads.

If the server does not show the list of changes, the question says "The server did not show what
this rollback changes.", with the words of the server under it where they come. An older Tadoru
server does this, and so does a server that no longer keeps the revision. "Roll back" works as
before. If the server no longer keeps the revision, it refuses the rollback with its own words.

## When the rollback fails

- "Another change came first. Look at the list again before you roll back.": somebody saved a
  change after the question showed what the rollback changes. The page reads the list again. The list shows your
  rollback as a "Refused" row. Look at the new rows. If you still want the rollback, roll back
  again.
- "This change needs an admin": the revision holds a list with a reach that only an admin gives.
  An example is a list with "Reach an address inside your network" that the running revision does
  not hold. The message names each such list, and what the rollback gives it. Ask an admin to roll
  back.
- A message with the words of the server, for example that the server no longer keeps that
  revision: the server refused the rollback. The settings did not change. The server keeps only
  the 10 revisions before the running one. It cannot roll back to a refused revision.
- "The console cannot reach the server.": the console sent the rollback three times and got no
  answer. The outcome of the rollback is not known yet. Click "Read again" to see the list. Is the
  rollback not in the list? Then click "Roll back to this" on the same row again. The console
  sends the same request again, so the server never applies the rollback twice.
- Another message with the words of the server, for example that this account cannot do this or that
  the server is busy: the settings did not change. Wait a moment, then try again, or ask an
  administrator.

## When the list of revisions does not load

If the page cannot read the list, it shows the words of the server and "Try again". For example,
"The kept configurations could not be listed" means that the server cannot read the store of its
older settings files. Click "Try
again" to read the list again. Did the list load before? Then the page keeps it and shows the
error above it.

If the server has no revision yet, the page says "No revisions yet."
