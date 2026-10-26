# The Rules

> This page is a first draft. The page and this text can change.

The rules page shows the names that the server blocks or allows, whatever the blocklists say. It
also shows the patterns that match a name by its shape. These are the `[[block]]`, `[[allow]]` and `[[regex]]`
entries of `blocking.toml`. Did a list block a name by mistake, or let a tracker through? Then use
this page to see your own rules first. To open the page, click "Rules" in the sidebar.

When you open the page, it reads `blocking.toml`. It does not read again by itself.

The page only shows the rules for now. To change a rule, edit `blocking.toml` on the server, then
open the page again.

## The header line

Next to the title "Rules", one line gives the counts of the three lists, for example "12 blocked
names", "3 allowed names" and "2 patterns".

## The tabs

The page has three tabs, one for each list:

- "Blocked names": the names that the server blocks. A name also covers the names under it, so
  `ads.example.com` blocks `img.ads.example.com` too.
- "Allowed names": the names that the server never blocks. An allowed name wins over every block,
  from every list.
- "Patterns": the patterns that match a name by its shape.

Each tab shows the count of its list. The address of the page holds the open tab, so a reload or a
link opens the same tab. On a phone, the row of tabs scrolls sideways.

## Find a name

Type in "Find a name" to show only the rows that hold the text, in any case. The text can be a part
of a name, of a pattern, or of a note. If you open another tab, the filter stays. To show every
row again, clear the field.

## The rows

The rows keep the order of `blocking.toml`.

- A blocked or allowed name shows the name. If the name has a note, the note shows next to it.
- A pattern shows the pattern, and under it a line that says what the pattern does, such as "Blocks
  A and AAAA for kids, as NXDOMAIN" or "Allows every type for every group". Its note shows next to
  it.

The line of a pattern says:

- "Blocks" or "Allows": what a match does.
- The query types that the pattern applies to, or "every type".
- The groups of devices that the pattern applies to, or "every group".
- "where the pattern does not match": the pattern applies to every name that it does not match. An
  inverted block pattern blocks every other name.
- The answer of a block pattern: "the zero address", "no data", "NXDOMAIN", or the addresses of
  the answer. "an address, with none set" means that the pattern asks for the address answer and
  names no address. If the line names no answer, the answer of the group applies.

A list can hold 10,000 names. The page draws only the rows near the view, so a long list scrolls
without delay.

## When there is nothing to show

- "No blocked names yet.", "No allowed names yet." or "No patterns yet.": the list of the tab is
  empty.
- "No entry holds ads.": no row of the open tab holds the text of "Find a name".

## Errors

When the page cannot read `blocking.toml`, it shows the error of the server in red, with "Try
again". Click "Try again" to read the file again.

- The console cannot reach the server: check that the server runs and that your network works.
- Your session ended: the console opens the login page. Log in again.
