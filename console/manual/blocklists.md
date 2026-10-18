# The Blocklists

> This page is a first draft. The maintainer has not yet approved the design of the blocklists
> page, so the page and this text can change.

The blocklists page shows each blocklist that the server reads, in the order of `blocking.toml`.
For each list, it shows the state of the list, its rules, its size and its last read. Did the
overview say "1 blocklist failing"? Then use this page to find the list and the cause. To open the
page, click "Blocklists" in the sidebar.

The page reads the lists at two times: when you open the page, and when you click "Read again". It
does not read again by itself.

The page cannot add, change or remove a list. The server cannot write `blocking.toml` from the
console yet. To change a list, edit `blocking.toml` on the server.

## The header line

Next to the title, one line gives the totals of all lists, for example "3 lists", "224,572 rules"
and "5.2 MB". A rule that is in two lists counts twice. A list that serves nothing adds no rules
and no size.

On the right is "Read again". Click it to read the lists again, for example after you changed
`blocking.toml`.

## The table

The table has one row for each list:

- "List": the name of the list in `blocking.toml`, and under it, where the server reads the list
  from. That is a web address, or a file in the configuration directory of the server.
- "State": what the list does now.
  - "Serving" in green: the server blocks with the rules of this list.
  - "Refused" in red: a check of the server refused the last copy of the list, so the list blocks
    nothing.
  - "No rules" in red: the list blocks nothing for another reason. For example, the server did
    not get the list yet.
  - Another word in yellow-brown: a newer server sent a state that this console does not know.
- "Rules": how many rules the list serves.
- "Size": how much memory the rules of the list use.
- "Last read": the date and time of the last read of the list, as month-day and hour, and under it
  what that read did.
  - "Read": the server got a new copy and serves it.
  - "Unchanged": the copy was the same as before.
  - "Recompiled": the server built the rules again from the copy that it has.
  - "Refused": a check of the server refused the copy.
  - "Unreachable": the server did not reach the address of the list.
  - "Failed": the read failed for another reason.
  - "Not read yet": the server did not read the list yet.

## The lines under a row

Under a row, in small text, the page shows only the lines that apply:

- The problem of the last read, in the words of the server. For example: "it holds 3 block rules,
  and the fewest this source is allowed is 10".
- "Same list as ...": the copy is the same as the copy of the list that the line names.
- "The server did not save this list to disk. A restart loses it." in yellow-brown: the server
  serves the list from its memory only. After a restart, the server must read the list again.
- "Read every 8 hours" or "Read every 90 minutes": how often the server reads the list.

## Details

A list that serves rules has "Details" under its row. Click "Details", or press Enter on it, to
see the counts of the copy. The page shows only the counts that are above 0.

- "The copy of ...": when the server got the copy that it serves.
- "lines": all lines of the copy.
- "lines meant as rules": the lines that look like rules.
- "duplicates": rules that are in the copy more than once.
- "comments and blank lines": lines that hold no rule.
- "rules in a syntax that the server cannot read": rules that the server skips. Under this count,
  the page names their kinds. For example: "rules with a modifier", "regular expressions" and
  "rules with a wildcard". The other kinds are "rules that start with a dot" and "rules for the
  elements of a page". The last two are "rules for a URL" and "rules of another shape".
- "lines with no usable name": lines that the server cannot use as a rule.
- "rules that a badfilter line took out": a `$badfilter` line in the copy removes these rules.
- "badfilter lines that matched no rule": `$badfilter` lines with no rule to remove.

## On a phone

On a narrow screen, the page shows no column titles. Each row shows the name and the address of
the list first. Under them are the state, the rules, the size and the last read. The lines and
"Details" come after that.

## When there is nothing to show

- "This server keeps no blocklists.": blocking does not run on this server. The line under it
  gives the words of the server.
- "No blocklists yet. Add a source to blocking.toml on the server.": blocking runs, but
  `blocking.toml` names no list. Add a list to that file on the server.

## Errors

When the page cannot read the lists, it shows the error of the server in red, with "Try again".
Click "Try again" to read the lists again. When the page already shows the lists, it keeps them on
the screen and shows the error above the table.

- The console cannot reach the server: check that the server runs and that your network works.
- Your session ended: the console opens the login page. Log in again.
