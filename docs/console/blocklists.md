# The Blocklists

The blocklists page shows each blocklist that the server reads. The lists with a problem come first, and
then the others, each part in the order of `blocking.toml`. For each list, it shows the state of the
list, its rules, its last read and its next read. A click on the name shows the rest. Did the
overview say "1 of 3 blocklists serve no rules"? Then use this page to find the list and the
cause. To open the page, click "Blocklists" in the sidebar.

The page reads the lists when you open the page, when you click "Read again", after you save a
change, and after each refresh or accept. It does not read again by itself.

An operator, an administrator, and each account with the right `modify` on `blocking` can
add, change, move and remove a list. This page calls each of them a person who can change the lists.
[Change the lists](#change-the-lists) says how.

## The header line

Under the title, a text says what the page is for. The line below it gives the totals of all lists, for example "3 lists", "224,572 rules"
and "5.2 MB in memory". A rule that is in two lists counts twice. A list that serves nothing adds no rules
and no size. If a list allows names, the line counts the two kinds of rules apart, for example
"224,572 block rules" and "1,240 allow rules".

On the right is "Read again". Click it to read the lists again, for example after you changed
`blocking.toml` on the server. Next to it, a person who can change the lists sees "Refresh all", "Add a
known list" and "Add a list".

## When the setting turns blocking off

The setting "Blocking" of the Blocking settings page can turn blocking off for every device. While
it is off, a line in yellow-brown above the table says "blocking.toml turns blocking off, so no
list blocks now.". The server still reads and refreshes the lists, and the table still shows their
state. But no list blocks a name until the setting turns on again.

Click "Open the setting" beside the line to open the Blocking settings page at the setting. The
switch of the top bar cannot turn the setting on. [The Settings](settings.md) says how to turn it
on, and [Moving Around the Console](the-console.md) says what the top bar shows meanwhile.

## The table

The table has one row for each list:

- "List": the name of the list in `blocking.toml`. Click it to see the list in full
  ([One list in full](#one-list-in-full)). A list that allows its names has "Allows
  names" in gray beside its name. A list that blocks has no such word. A list that reads
  `blocklists/` and its own name, such as `blocklists/ours.txt`, has "Uploaded" beside its name.
  That is the place of an upload, so a list that a person wrote there by hand has the word too. A
  list can have both words. If a newer server gives a list another action, the page shows that word,
  such as "Action redirect".
- "State": what the list does now.
  - "Serving" in green: the server uses the rules of this list. A list that blocks blocks its
    names, and a list that allows names allows them.
  - "Serves its old copy" in yellow-brown: the last read of the list failed, so the server keeps the copy
    that it had before. The line under the row says why. The word opens a short description.
  - "Refused" in red: a check of the server refused the last copy of the list, and no older copy
    of the list serves now, so the list blocks nothing. For a list that allows names, the list
    allows nothing, so other lists can block its names. The word opens a short description: tap
    it, click it, or press Enter on it.
  - "No rules" in red: the list blocks nothing, or allows nothing, for another reason. For
    example, the server did not get the list yet.
  - Another word in yellow-brown: a newer server sent a state that this console does not know.
  - "Not read yet" in gray: the server did not read the list yet, for example just after you added
    it.
  - "State unknown" in gray: the page could not read the state of the lists. The line above the
    table gives the words of the server.
- "Rules": how many rules the list serves. For a list that allows names, these are its allow
  rules.
- "Last read": the date and time of the last read of the list, as month-day and hour.
- "Next read": the date and time when the server reads the list next by its interval, as month-day
  and hour. The title opens a short description: tap it, click it, or press Enter on it.
  - The time is an estimate. The server can read the list up to a tenth of the interval later, so
    that many servers do not ask the publisher at the same moment. After a read that did not reach
    the address of the list, the time is half a minute later. A list file that the configuration
    does not hold, or holds damaged, waits its ordinary interval instead, and the next change of the
    configuration reads it at once.
  - A refresh that you ask for, with "Refresh" or "Refresh all", does not move the time of the next
    read.
  - "Soon": the server reads the list at its next chance. The page shows it just after a start of
    the server, while the server reads the list on its own schedule, and just after a change of the
    list: where it is, what it does, how the server reads it, or its checks. A change of how often
    the server reads the list keeps the time. The page also shows "Soon" when the time passes while
    the page is open, because the page does not read again by itself. Click "Read again" to get the
    new time.
  - A list that the server did not report has no next read, because "Not read yet" or "State
    unknown" says why. On a phone, its row then has no line for it.
  - The time comes from the clock of the server. If the clock of your computer is ahead of it, a
    time can already be behind your clock when the page reads it. The page then shows the time,
    not "Soon".

## The lines under a row

Only a list with a problem has lines under its row, in small text:

- The problem of the last read, in the words of the server. For example: "it holds 3 block rules,
  and the fewest this source is allowed is 10".
- Why the last read reached no list, in plain words. An example is "The server did not find the
  address of the host of the list.". An `admin` also reads the words of the server under it, with
  the address and the port. Another person does not see them, because those words show
  which machines of your network answer. The message after "Refresh" gives the same lines.
- "The server did not read all of this copy, so it cannot be accepted.": see
  [Accept a refused copy](#accept-a-refused-copy).
- "The server did not save this list to disk. A restart loses it." in yellow-brown: the server
  serves the list from its memory only. After a restart, the server must read the list again.

## One list in full

Click the name of a list. A panel at the right shows the list in full:

- "State", with why the list has a problem.
- "What the list does": block its names, or allow them.
- "Where": where the server reads the list from. That is a web address, or a file in the
  [config root](../server/glossary.md#config-root) of the server. The config root is the directory that
  holds the settings files of the server.
- "Rules", and "Size": how much memory the rules of the list use.
- "Last read": the time of the last read, and what that read did.
  - "Read": the server got a new copy and serves it.
  - "Unchanged": the copy was the same as before.
  - "Recompiled": the server built the rules again from the copy that it has.
  - "Refused": a check of the server refused the copy. The list keeps the copy that it served
    before, if it has one.
  - "Unreachable": the server did not reach the address of the list, or it could not read the list
    file of an uploaded list.
  - "Failed": the read failed for another reason.
  - "Not read yet": the server did not read the list yet.
- "Next read", and how often the server reads the list, such as "Read every 8 hours".
- "Same list as ...": the copy is the same as the copy of the list that the line names.

Under it, "The copy of ..." says when the server got the copy that it serves, with the counts of the copy.
The panel shows only the counts that are above 0:

- "lines": all lines of the copy.
- "lines meant as rules": the lines that look like rules.
- "duplicates": rules that are in the copy more than once.
- "comments and blank lines": lines that hold no rule.
- "rules in a syntax that the server cannot read": rules that the server skips. Under this count,
  the panel names their kinds. For example: "rules with a modifier", "regular expressions" and
  "rules with a wildcard". The other kinds are "rules that start with a dot" and "rules for the
  elements of a page". The last two are "rules for a URL" and "rules of another shape".
- "lines with no usable name": lines that the server cannot use as a rule.
- "rules that a badfilter line took out": a `$badfilter` line in the copy removes these rules.
- "badfilter lines that matched no rule": `$badfilter` lines with no rule to remove.

"Actions" at the bottom of the panel has the same items as the menu of the row.

## Refresh a list

Only a person who can change the lists sees the actions of this section. Another person sees the lists,
but no action that changes them.

- "Refresh" is in the menu of each row, the button with three dots. Click it to make the server read that list now. The row is gray
  while the server reads the list. When the read is done, the row shows the new state at once.
  Then the page reads the lists again, and the buttons wait for that read. A refresh that you ask
  for, with "Refresh" or "Refresh all", does not move the time of the next read.
  A message then says what the list serves, for example "ours serves 12 rules". If the list
  serves nothing, the message says "far-away serves no rules", with the words of the server. If
  the server refused the new copy, or did not reach its address, the list keeps its old copy. The
  message then says "ours still serves its last good copy", with the words of the server.
- "Refresh all" is next to "Read again". Click it to make the server read every list again, one
  after the other, in the order of the saved file. While the server reads them, the button says
  "Refreshing all lists". At the end, one message says "3 lists refreshed", and the page reads the
  lists again.
- The server reads one list at a time. So while one read runs, "Refresh", "Refresh all" and
  "Accept this copy" wait for it. "Read again" also waits, and while the page reads the lists,
  the other buttons wait. While "Refresh all" runs, "Review and save" waits too, and the bar at the
  bottom says "The save waits until "Refresh all" ends."
- A list that the server could not reach still counts as refreshed. Its row shows why.
- If a list changed or left `blocking.toml` while the server read it, the server keeps nothing for
  it. The message then says, for example, "2 of 3 lists refreshed", and under it "Changed or
  removed during the run, so nothing was kept: far-away."
- If the server takes longer than 20 seconds, it goes on with the run. A message says "The run
  goes on. The page reads the lists again until it ends." The page then reads the lists every 5
  seconds. The button gives the place of the list that the server reads next: one more than the
  lists with a new read. For example, it says "Refreshing 2 of 3" after one list has a new read.
  When every list has a new read, one message says "3 lists refreshed". After 10 minutes, the page
  stops and says "The run still goes on. Read again in a minute."
- If you leave the page, the page stops reading the lists. The run goes on in the server.

## Accept a refused copy

A check of the server can refuse a copy of a list that is correct. For example, a small list of
your own can have fewer rules than the server expects. Then the menu of the row has
"Accept this copy". The row says "Refused" if the list serves nothing. If the server still serves an
older copy of the list, the row says "Serves its old copy".

1. Open the menu of the row, the button with three dots, and click "Accept this copy".
2. Read the question, for example "Serve the refused copy of tiny?". Under it are the words of the
   server about the copy. For this one copy, the server skips four of its checks.
3. Click "Serve this copy" to serve the copy, or "Cancel" to keep the list as it is.

When the server serves the copy, the row shows "Serving", and a message says how many rules the
list serves. Then the page reads the lists again, and the buttons wait for that read. The accepted copy takes the place of an older copy. The server still checks the size
of a copy that you accept.

If the server did not read all of the copy, you cannot accept it. Then the row says "The server
did not read all of this copy, so it cannot be accepted.", and the menu has no such item. Fix the list or
its address, then click "Refresh".

## Change the lists

A person who can change the lists sees the buttons of this section. A change stays on the page until you save
it, so you can make several changes and save them together.

- "Add a list": opens a panel for a new list at the right side of the page, beside the table. On a
  phone, it rises from the bottom. Give the list a name, and say where the list is: a web address
  that starts with `https://`, or "A file in the config root". The file must be there already.
  Click "Done", and the list goes to the end of the table. The third place, "A file from this
  computer", sends a file of your computer to the server and saves it at once, as
  [Upload a list from this computer](#upload-a-list-from-this-computer) says.
- The menu of a row, the button with three dots, also holds "Edit", "Move up", "Move down" and "Remove".
  A list in a file also has "Download the file". An uploaded list has "Upload a new version" and
  "Delete" in place of "Remove", because a removal leaves its file in the config root.
  [The file of a list](#the-file-of-a-list) says how they work.
  - "Edit" opens the same panel. The name of a list that the server already has does not change. To
    rename a list, add a new list, change the groups that name the old one on the Devices page, and
    then remove the old list. For an uploaded list, the panel shows "Where the list is" and the file
    as text, so the list keeps its file.
  - "Move up" and "Move down" move the list one place. The server tries the lists in the
    order of the file. The page shows the lists with a problem first, so a list can stay in its place here.
  - "Remove" asks first. If a group of devices names the list, the question names the group. The
    server then refuses the save until the group stops naming the list. For a list that allows
    names, the question says that other lists can block those names after the save. A removed list stays in the
    table, struck out, with "Undo", until you save.
- "Add a known list": opens a panel with the lists that this release of Tadoru knows.
  [Add a known list](#add-a-known-list) says how to use it.
- "What the list does" in the panel has two choices. "Block these names" blocks each name of the
  list. "Allow these names" answers each name of the list as usual, for each group that uses the
  list, whatever another list or your own blocked names say. "Its allow rules cancel" comes right
  under it. For an allow list, that field stays in place but you cannot change it, and the list
  does not keep its value. The switch then says "Allow the names under each name". If you pick
  "Block these names" again, "Its allow rules cancel" takes your last pick again. A server that
  does not know the choice gets no such field, and each list blocks.
- "Reach an address inside your network" stands under "Web address". For a list in a file of the
  config root, the switch stays in place but you cannot change it, because the file is on this
  server. It is off by default. The server then reads the list only from a public address. It
  refuses a list at an address of your network, such as 192.168.1.10. Turn it on for a list on a
  machine of your network, such as a NAS, or on this server. The server can then connect to an
  address inside your network, at the host and the port of the web address. A redirect to another
  host still goes only to a public address. Only an `admin` sees a switch. Only an admin can change
  the setting, so another person sees "On" or "Off", and can still edit the other fields of
  such a list. A new web address for it needs an admin, as
  [When a change needs an admin](#when-a-change-needs-an-admin) says.
- "Checks of a new copy" in the panel holds the six checks of the server for this one list. An empty
  field takes the number of `blocking.toml`, which the Blocking page sets. If the file names no
  number, the field takes the default of the server. The line "Default:" under each field shows the
  number that an empty field takes, and says when it comes from the Blocking settings. The default
  of "Fewest rules" is 100 for a list at a web address, and 1 for a list in a file. An older server
  does not report its own defaults, so the line is absent for them. "Fewest rules" counts the rules
  of what the list does: block rules for a list that blocks, and allow rules for a list that allows.
- "Cancel" closes the panel. Escape, a click outside the panel, the close button at the top and a
  swipe close it too. If you changed the form, the panel does not close at once. "Cancel" turns red
  and says "Discard changes", and a line beside it says "Click again to close without your
  changes.". Click it again, or press Escape again, to close the panel and drop what you typed. To
  keep the form, click a field: the button says "Cancel" again.
- A changed row has a line at its left edge, and a word next to its name: "new", "changed", "moved"
  or "removed".

### Add a known list

The panel "Add a known list" shows the lists that this release of Tadoru knows, in the order of the
server. The server keeps this table itself and does not fetch it.

1. Click "Add a known list". The panel opens at the right side of the page. On a phone, it rises
   from the bottom.
2. Type in "Find a list" to show only the lists that hold each of your words in their title, their
   publisher or their topic. For example, "oisd ads" finds a list by its title and its topic. Case
   and accents do not count. Enter does nothing here.
3. Under "Lists", pick a list. Each list gives its title and its "Topic", such as "Ads and
   tracking". Under the lists, the panel shows the list that you picked:
   - "Action": "Blocks names" or "Allows names".
   - "Publisher" and "License".
   - "Size": for example "About 224,572 names on 2026-09-15". The number is an estimate of that
     date, not the size of the list today.
   - "Home page": opens the page of the publisher in a new tab.
4. Click "Use this list". The panel shows the form of a new list, with the name, the web address,
   what the list does, how the server reads it, and the switch of the names under each name. The
   title says "Add a list". "Where the list is" says "A web address", and you cannot change it.
5. Change the name if you want, then click "Done". If another list has the name, the form says so,
   and you type another name.

After "Done", the list goes to the end of the table, and the panel shows the known lists again. The
list that you added now says "In your changes as" and its name, so you cannot pick it twice. A list
that the server reads already says "In use as" and the name of that list. Nothing goes to the server
until you save, as [Save the changes](#save-the-changes) says.

"Back" in the form, Escape, a click outside, the close button and a swipe go back to the known
lists, with your pick and your search. If you changed the form, the first of them turns "Back" red,
and it says "Discard and go back". A line beside it says "Click again to go back without your
changes.". On a phone, the back gesture of the phone closes the panel.

In the list of known lists, "Cancel", Escape, a click outside, the close button and a swipe close the
panel at once.

If you click "Use this list" with no list picked, the panel says "Pick a list.". While no list
that the panel shows can be picked, "Use this list" is off. If no list holds your words, it says "No known list matches. Try another word.". If the server knows no list, it
says "This server knows no lists. Add a list by its address.". If the panel cannot read the known
lists, it says "The known lists did not load.", with the words of the server and "Try again".

### Upload a list from this computer

"A file from this computer" puts a list file of your computer on the server. The server keeps the
file as `blocklists/` and the name, such as `blocklists/ours.txt`, in its config root. The upload
saves at once as a new [revision](../server/glossary.md#revision), which the Audit page lists. It does not wait for "Save changes".

1. Click "Add a list", and pick "A file from this computer" under "Where the list is".
2. Type a "Name": lower case letters, digits and hyphens, 40 at most. The name of a list that the
   server or your changes hold already is refused: "Another list has this name.". So an upload
   never replaces a list.
3. Under "File", click "Choose a file". The panel shows the name and the size of the file. The
   panel refuses a file larger than 16 MiB, a file that is not text in UTF-8, and an empty file.
4. Pick "What the list does", then click "Review and save". The panel checks the name and the
   file, and then shows the review: "Add ours", with the list, what it does, the file and its size,
   and where the server keeps it.
5. Click "Upload and save". While the file goes to the server, the button says "Saving", and the
   panel stays open. When the server takes the file, the panel closes, and a message says "ours is
   saved as revision 12. The server reads it in a moment.", with "Show in Audit".

The other settings of the list, such as its checks, take their defaults. Change them after the
upload with "Edit" of its row and "Save changes".

The upload waits while the page holds changes that you did not save, while "Refresh all" runs, and
while a save runs. After a save, it also waits until the page reads `blocking.toml` again. The panel
then says why at the top, such as "An upload saves at once. Save or discard the changes of the list
first.". "Review and save" in the form and "Upload and save" in the review are off until then.

"Back" in the review, Escape, a click outside, the close button and a swipe go back to the form, with
your name and your file. If the server refuses the upload, the review shows its words in red:

- Under the line of the change, for a refusal of the name or of the file. "Back" then shows it
  under that field. For example, "The list ours reads a web address or another file, so it takes no
  upload. Pick another name.", or "The list tiny reads blocklists/ours.txt too. Pick another
  name.", which names the other list that reads the file.
  For a list that the server cannot use, the words of the server follow, with the counts of the
  lines, as in the panel of a list ([One list in full](#one-list-in-full)).
- Above the change, for any other refusal. If the server reads another large file, it says "The
  server takes one large file at a time. Try again in a moment.".

If another change of `blocking.toml` came first, the page reads the file again, and the review says
"Another change of blocking.toml came first. Upload again to send the file over it.". If that change
added a list of the same name, the review says "Another list has this name.", and "Upload and save"
is off. Click "Back" and type another name.

The server compares the file with the list that serves now. If the file keeps fewer of those rules
than the list asks for, the server asks first. The review then shows this line in red: "This file
keeps fewer of the rules of the list before it than the list asks for, and the server asks before
it serves it.". The words of the server follow, with the numbers of its check, and then "Upload it anyway". Nothing is
saved yet.

- To serve the new list, click "Upload it anyway". The panel sends the same file again. When the
  server serves it, the panel closes. A message then says "ours is saved as revision 12, and the
  server serves the new list.", with "Show in Audit".
- If the server saves the file but does not serve it yet, the message says "ours is saved as
  revision 12, but the server does not serve the new list yet. The row of the list says why.". If
  the row says "Refused" or "Serves its old copy", click "Accept this copy" in the menu of the row, as
  [Accept a refused copy](#accept-a-refused-copy) says. If the row does not show it yet, click "Read
  again" first.
- If the server still reads the file when it answers, the panel closes, and a message says "ours is
  saved. The server still reads it. Read again in a minute.". Then click "Read again" at the top of
  the page to see the row.
- If the review shows the words of the server with the numbers of the check but no "Upload it
  anyway", click "Upload and save" again. The server then asks again, with the button.
- If the server says that the checksum is not the one of this file, click "Upload and save" again.
  The server then asks again, with the button.
- To keep the list as it is, click "Back", and then "Cancel".

If the server gives no answer, or says that the upload did not end in time, the review says "The
server did not say whether the upload landed. Read the list again before you upload again.", with
"Read again". Click "Upload and save" again for the same file: the same upload cannot apply twice.
It goes against the revision that the first try read, so if another change came first, the review
says so, and the upload never replaces a list that the other change added.

If the server named its change in that answer, "Read again" also looks for the change in the
newest page of the revisions:

- If the change runs, or ran, the upload landed. The panel closes, and the message says "ours is
  saved as revision 12. The server reads it in a moment.", with "Show in Audit".
- If the server refused the change, the review says "The Audit page shows that the server refused
  this change.", with the reason of the server under it. Fix the cause, then click "Upload and
  save". The next click is a new upload.
- Else the review keeps its line, and "Upload and save" sends the same upload again. The change
  can still run, so click "Read again" a moment later.

While "Read again" asks, "Upload and save" waits.

If the server answers with a fault that names no change, the upload did not land. The review shows
the words of the server. Click "Upload and save" to try again.

### The file of a list

A list in a file of the config root has "Download the file" in the menu of its row. Each person who opens the page sees it, so a
person who cannot change the lists sees a menu with this item alone. A list that the server reads from a web address
has no such item, and neither does a list that your changes added and that you did not save.

- "Download the file" saves the file that the server runs now, byte for byte, as the name of the list
  and `.txt`, such as `ours.txt`. A file that is not UTF-8 keeps its bytes.
- If the download fails, a message says "The file of ours did not download.", with the words of the
  server. If the server no longer has the file, or the list now reads a web address, the page reads
  the lists again too.

An uploaded list also has "Upload a new version", for a person who can change the lists. It opens the
panel of the upload, titled "Upload a new version", with the name of the list as text and its action
picked. Choose the new file and, if you want, another "What the list does", then click "Review and
save". The review says "Change ours: file", with "action" where the action changes. Then click
"Upload and save". The rest goes as
[Upload a list from this computer](#upload-a-list-from-this-computer) says, and the check of a name
that another list has does not apply. It also waits while the page holds changes that you did not
save, and then says "Save or discard the changes of the list first.". If another change deleted the
list, the panel says "ours is gone already.", and "Upload and save" is off.

An uploaded list has "Delete", for a person who can change the lists. It removes the list and its file at
once, as a new revision, which the Audit page lists and can roll back. It does not wait for "Save
changes".

1. Click "Delete" in the menu of the row. A panel opens with the review "Delete ours and its file",
   with the list, what it does and where its file is.
2. Read the line under them: "The server stops blocking the names of this list at once. The
   Audit page can roll the delete back.". For a list that allows names, it says that other lists can block them. If
   a group of devices names the list, the review says so: "The group kids names this list. The
   server refuses the delete until it stops naming it.".
3. Click "Delete list and file". While the server deletes, the button says "Saving". When it is
   done, the panel closes, the row goes, and a message says "ours is deleted.", with "Show in
   Audit".

"Back", Escape, a click outside, the close button and a swipe close the panel at once. The delete
waits for the same causes as the upload, and then the review says why, such as "Save or discard the
changes of the list first.".

If the server refuses the delete, the review shows its words, for example for a group that names
the list. For a refusal of `clients.toml`, a link under them says "Open the Devices page". If another
change of `blocking.toml` came first, the page reads the file again, and the review says "Another
change of blocking.toml came first. Delete again to delete over it.". If another change deleted the
list already, the panel closes, and a message says "ours is gone already.". If the server gives no
answer, or says that the delete did not end in time, the review says "The server did not say
whether the delete landed. Read the list again before you delete again.", with "Read again". Click
"Delete list and file" again: the same delete cannot apply twice. If the server named its change in
that answer, "Read again" also looks for the change in the newest page of the revisions. If the
delete landed, the panel closes with the message of a delete. If the server refused it, the review
says "The Audit page shows that the server refused this change.", with the reason under it, and
the next click is a new delete. Else the line stays. If the server answers with a fault that names
no change, the delete did not land, and the review shows the words of the server.

A file of the place of an upload that no list reads blocks nothing, and the page does not list it.
Such a file stays after a removal through "Save changes". To remove it, send
`DELETE /api/blocking/sources/ours/list` with `curl` and the token of an account that can change the lists,
as the API reference of the server says.

### Save the changes

At the bottom of the page, a bar counts your changes, with "Discard" and "Review and save".

1. Click "Review and save". The review opens in a panel at the right side of the page, beside the
   table. On a phone, it rises from the bottom. It lists each change, such as "Add mine" or "Move
   tiny from 2 to 1". A change of what a list does names `action`, such as "Change fixes: action".
   A list of the server that turns to allow also names `exceptions`, because it drops that setting.
   Click "Back" to close the panel: your changes stay on the page.
2. Read the line about comments. The comment lines of `blocking.toml` stay at their place in the
   file. After a removal or a move, a comment can sit above another list. The comment lines inside a
   list are lost.
3. Click "Save changes". The panel stays open until the server answers. A message says "Changes
   saved as revision 42", with "Show in Audit".

The server reads a new list at once, so the table soon shows its state. If the server refuses the
change, the review stays open and shows the words of the server. When the words name one list, they
also show under its row after you click "Back", with a red line at its left edge. Words that name
no list show above the changes, with the file and the setting that the server names, under "File"
and "Setting". For example, if a group still names a list that you removed, the review shows
"File" `clients.toml` and "Setting" `group.kids.sources`. Here `kids` is the group. If the server
refused "Save changes", these words show above the table after you click "Back", with the same
file and setting. For a refusal of
`clients.toml`, a link under them says "Open the Devices page". Your next change of the lists
clears the words. If another change of the configuration came first, the page reads
`blocking.toml` again and keeps your changes. If the other change also changed the lists, a line
above the table asks you to pick: "Keep your list" or "Take the list of revision 43". Until you
pick, the table shows the lists as you last read them, and "Review and save" waits.

If the server gives no answer, the review says so. Click "Save changes" again: the same changes
cannot apply twice.

### When a change needs an admin

Some changes let the server reach the machines of your network. Only an `admin` can make them. If
an `operator` makes one, the server refuses the check of the review and the save. The review then
says "This change needs an admin". Under the words of the server, one line names each list and
what the change gives it:

- "The change lets the list nas reach an address inside your network.": the change turns on
  "Reach an address inside your network" for a list. A new list with it on gives the same line.
  So does a new name or a new web address for such a list.
- "The change reads the list ads from a web address that is not a known list, through the outbound
  proxy.": the server reads the list through the outbound proxy of "This node", and "Add a known
  list" does not hold its web address. A new list gives this line, and so does a new name or a new
  web address for a list. A change of "This node" can give it too: it turns on "Downloads of
  blocklists", or it removes an entry of "Hosts that go direct" that such a list used. A list that
  already went through the proxy with the same name and web address gives no line.
- "The change sends the list ads through an outbound proxy that no list goes through now.": the
  lists go through a proxy that no list of the running revision went through. A change of "This
  node" that sets another outbound proxy, or a new one, gives it. A change of the lists can give it
  too. An example is the first list at a web address, with a proxy set and the lists direct before.

Ask an admin to make the change, or take that part out of your changes. A list of the running
revision stays as it is. So you can still change its other fields, or remove it.

## On a phone

On a narrow screen, the page shows no column titles. Each row shows the name of the
list and its menu first. Under them are the state, the rules, the last read and the next read. The lines
of a problem come after that. The panel of a list rises from the bottom.

## When there is nothing to show

- "This server keeps no blocklists.", above the table: blocking does not run on this server, so the
  page cannot show the state of the lists. The words of the server follow. You can still change the
  lists.
- "No blocklists yet.": `blocking.toml` names no list. A person who can change the lists clicks
  "Add a known list" or "Add a list". Another person sees "A person who can change the blocklists can add a list."

## Errors

When the page cannot read the lists, it shows the error of the server, with "Try again".
Click "Try again" to read the lists again. When the page already shows the lists, it keeps them on
the screen and shows the error above the table.

- The console cannot reach the server: check that the server runs and that your network works.
- Your session ended: the console opens the login page. Log in again.

If a read takes longer than 20 seconds, the server goes on with it. A message then says
"The read of ... goes on. Read again in a minute.", and the page reads the lists again. Click "Read
again" after a minute to see the result. "Refresh all" says "The run goes on" instead, as
[Refresh a list](#refresh-a-list) tells.

When "Refresh", "Refresh all" or "Accept this copy" fails, an error message gives the words of
the server, and the page reads the lists again:

- The server runs another read: the server reads one list at a time, and its timer also starts
  reads. Wait a moment, then try again. For "Refresh all", the message says "No list was
  refreshed. Try again in a moment." first.
- Nothing keeps the lists current: the server does not read its lists. For "Refresh all", the
  message says "No list was refreshed." first. Read the log of the server, and restart it.
- A fault of the server stopped "Refresh all": the message says, for example, "1 of 3 lists
  refreshed. A fault ended the run. Read the log of the server." The lists before the fault
  keep what they read, and the server did not read the rest.
- If the server stops reading its lists while "Refresh all" goes on, or your session ends, the page
  stops reading the lists, and the message gives the words of the server.
- The server read another copy: the list changed after the page showed it. Look at the row again
  before you accept a copy.
- Nothing is refused: the server serves the list already, or it refused nothing.
- No list with this name: someone removed the list from `blocking.toml`.
- This account cannot do this: only a person who can change the lists can refresh or accept a list.
- The read failed: the server did not finish the read. The words of the server say why.
