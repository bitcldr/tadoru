# The Settings

The pages under "Settings" in the sidebar show the settings files of the server. A settings file
is a TOML file on the server that tells it how to work. The DNS page shows `server.toml`, which
every node shares. A node is one Tadoru server. The pages for `node.toml` and the history of the
changes come in a later release.

## How a settings form works

Each settings page is a form. From top to bottom, the form shows these parts:

1. The header.
2. The sections, each with its settings.
3. The save bar, while you have changes.

On a wide screen, the list "On this page" stays at the right side. Click a name in the list to go
to that section. A narrow screen does not show the list.

The form reads the file at two times: on open, and after a click on "Read again". It does not
read again by itself.

### The header

The header gives the name of the page and the file that the page shows. The line under it says
"Running revision 41". A revision is one saved version of all the settings files of the server.
The number goes up by one at each change. The running revision is the one that the server uses
now. A change of any settings file makes a new revision. So the number can change after a change
of another file.

On the right is "Read again". Click it to read the file again, for example after somebody changed
it on the server.

### A setting

Each setting shows these parts, from top to bottom:

1. The label, such as "Retries after a failure".
2. The value, in a field that you can change.
3. The help: what the setting does.
4. The limits and the default, such as "From 0 to 10. Default: 2."

The kind of field depends on the setting:

- A switch turns the setting on or off.
- A list of words, such as `forward` and `recurse`, gives the choices of the setting.
- A number field takes a whole number. A unit, such as "seconds", stands after the field. Two size
  settings also show the size in words, such as "64 MiB".
- A text area takes a list, with one entry on each line. Blank lines do not count.
- A text field takes text.

If a number field holds text that is not a whole number, the field turns red and says "Enter a
whole number". The form checks only the shape of a value. The server checks the limits at the save of the change.

If the file leaves a setting out and the setting has no default, the field says "Not set". The
console cannot remove a setting from the file. If you empty such a field, the form counts no
change.

Some settings show a small table, such as "Forwarding by name". The console cannot change these
settings yet. The line under the table says "Edit these in server.toml on the server. The
console cannot change them yet".

If the server sends a setting that the console does not know, the form shows it in the last
section, "Other settings". That section shows the name and the value, and you cannot change them
there. A newer server can add a setting before the console knows it.

### Your changes

When you change a setting, a mark in the main color shows at its left edge. A screen reader says
"Changed". If you change the value back to the value of the server, the mark goes away.

While you have changes, the save bar stays at the bottom of the page. It says how many changes
you have, such as "2 changes".

To drop your changes:

1. In the save bar, click "Discard".
2. The console asks "Discard 2 changes?" Click "Discard" again.

The form then goes back to the values of the server.

This release of the console cannot save the changes yet. The review list and the save come in the
next release.

Do you have changes and click a link in the sidebar or the user menu? Then the console asks
"Leave this page?". Click "Leave" to go and lose the changes. "Log out" asks the same question. A reload or a
close of the tab gets the question of the browser. The Back button of the browser does not ask.

### Read again with changes

"Read again" keeps your changes. The form reads the file and puts your changes on top of the new
values:

- A setting that you did not change shows the new value of the server.
- A setting that you changed keeps your value.
- If the server now has the same value as your change, the change goes away, because it is no
  change now.

If the file has a new revision, a message says "Another change came first. Your changes are kept
on top of revision 43.".

If somebody else changed the same setting to another value, the message
adds "Pick a value for 1 setting.".

### What a viewer sees

A user with the role `viewer` can read the settings and cannot change them. The form shows each
value as text, with its label, its help and its limits. A switch says "On" or "Off". The form
shows no fields and no save bar.

### If the read fails

While the form reads the file the first time, it shows gray rows. If that read fails, the page
shows the error and "Try again". If a later read fails, the form keeps its values and shows the
error above the first section.

## The DNS page

To open the DNS page, click "DNS" under "Settings" in the sidebar. The header says "DNS" and
"server.toml, shared by every node". A change on this page applies to every node.

The page has these sections:

- "Resolution": how the server answers a name that it does not hold. It forwards the question to
  other resolvers, or it asks the servers of the DNS itself, from the root down.
- "Upstreams": the tries, the waits and the limits of the questions that the server sends.
- "Forwarding by name": the names that go to a resolver that you pick. You can only read this
  table here.
- "Cache": how much memory the cache uses, and how long it keeps an answer.
- "DNSSEC": the check of the DNSSEC signatures. The table "Names not checked" holds the names that
  the server does not check for a time. You can only read this table here.
- "Client subnet": whether a query carries a part of the address of the client.
- "Rebinding protection": the server refuses an answer from the internet that points to an address
  of your network.
- "Rate limits": how many queries and connections one client address can use.
- "Query log and privacy": what the query log stores, and how long it keeps each row.
- "Zone defaults": the values of a zone that nobody wrote a value for.

### The privacy settings

The privacy settings are on the DNS page, because `server.toml` holds them. They are in the
section "Query log and privacy":

- "Store the names": the query log stores the name that each query asked for.
- "Store the clients": the query log stores who asked.
- "Keep the query log for": how long the query log keeps each row.

If you turn off "Store the names" or "Store the clients", new rows do not hold that data. The old
rows keep it until the query log removes them.
