# The Rules

> This page is a first draft. The page and this text can change.

The rules page shows the names that the server blocks or allows, whatever the blocklists say. It
also shows the patterns that match a name by its shape. These are the `[[block]]`, `[[allow]]` and `[[regex]]`
entries of `blocking.toml`. Did a list block a name by mistake, or let a tracker through? Then use
this page to see your own rules first. To open the page, click "Rules" in the sidebar.

When you open the page, it reads `blocking.toml`. It does not read again by itself.

An `operator` and an `admin` can add, change and remove a blocked name, an allowed name and a
pattern. "Change the names" and "Change the patterns" below say how. A `viewer` reads the lists
only.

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

If the server refused a name or a pattern and the filter hides its row, the words of the server
show above the list, with the file and the setting that they name. Clear the field to see the row
with the words under it.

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

## Change the names

A change stays in your browser until you save it. One save sends every list that changed.

1. Open the tab "Blocked names" or "Allowed names".
2. To add a name, click "Add a blocked name" or "Add an allowed name". A panel opens at the right
   side of the page, beside the list. On a phone, it rises from the bottom. Type the name in
   "Name", and why you add it in "Note". Then click "Done".
3. To change a name, click the button with three dots at the end of its row, then "Edit".
4. To remove a name, click the button with three dots, then "Remove". The page asks "Remove
   ads.example.com?" first. Then the row stays, struck out, with "Undo", until the save. A name
   that you added after the last save goes at once, with no row.
5. Click "Review and save" in the bar at the bottom of the page. The review opens in a panel at
   the right side of the page. It lists each change, by list. Click "Save changes". Click "Back" to
   close the panel: your changes stay on the page.

A changed row has a line at its left edge and a word: "new", "changed" or "removed". A tab with a
change shows a pencil next to its count.

The panel refuses a name that its list holds already: "This list holds this name already." It
does not count a difference of upper and lower case, or a dot at the end. If the name is struck out
in the list, click "Undo" on its row to keep it. Where the other list
holds the name, the panel says which one wins. An allowed name wins over every block.

"Cancel" closes the panel. Escape, a click outside the panel, the close button at the top and a
swipe close it too. If you changed the form, the panel does not close at once. "Cancel" turns red
and says "Discard changes", and a line beside it says "Click again to close without your
changes.". Click it again, or press Escape again, to close the panel and drop what you typed. To
keep the form, click a field: the button says "Cancel" again. The pattern panel below works the
same way.

The [query log](query-log.md#allow-or-block-the-name) opens the same panel from the path of a
query, with the name filled in. There, the panel saves the name at once.

Did you change your mind? Click "Discard" in the bar. The page asks first, then drops every change
that you did not save.

### When the server refuses the change

The review checks the change with the server as it opens. When the server refuses the change, its
words show in red in the review.

- If the words are about one name, they show under the line of that name. Click "Back". The page
  opens the tab of the name and shows its row, with the words under it. The tab shows a red mark.
- Any other refusal shows above the changes in the review, such as a name that the server cannot
  read, or a list over the size that the server accepts. The file and the setting that the server
  names show under it, under "File" and "Setting", such as `blocking.toml` and `block`. If such
  words come after "Save changes", they also show above the tabs after you click "Back".

Change what the words name, then click "Review and save" again.

### When another change came first

Somebody can change `blocking.toml` while you edit the page. Your save then gets the newer
revision, and your changes stay.

- If the other change did not touch a list that you changed, the review says "Another change came
  first". Click "Save changes" again.
- If the other change touched a list that you changed, its tab shows a question mark. The tab says
  "Another change of blocking.toml came first, in revision 42.". Click "Keep your list" to save
  your list over the other change. Click "Take the list of revision 42" to drop your changes of
  that list. Each tab with a question mark waits for its own choice before the save.

## Change the patterns

A pattern goes into the same draft as the names, with the same review, save, refusals and choices
after another change.

1. Open the tab "Patterns".
2. To add a pattern, click "Add a pattern". To change one, click the button with three dots at the
   end of its row, then "Edit".
3. Fill in the panel, then click "Done":
   - "Pattern": a regular expression, a short text that describes the shape of a name. It matches
     anywhere in the name, in lower case and with no dot at the end. A dot alone matches any
     character, so write `\.` for a dot. So `ads\.` matches `img.ads.example.com`, and `^ads\.`
     matches only a name whose first label is `ads`, such as `ads.example.com`.
   - "What a match does": "Block" or "Allow". An allow pattern wins over every block, the same as
     an allowed name.
   - "Match the names that the pattern does not match": the pattern applies to every other name. An
     inverted block blocks every name that the pattern does not match. For example, an inverted
     block of `^school\.` for the group `kids` blocks every name whose first label is not `school`.
   - "Answer", for a block only: "The answer of the group", "The zero address", "No data",
     "NXDOMAIN", or "The addresses below". With the last one, give an "IPv4 address", an "IPv6
     address", or both.
   - "Types": the query types, one on each line, such as `A` or `AAAA`. Leave it empty for every
     type.
   - "Groups": a check box for each group of the Devices page. Leave all of them empty for every
     group.
   - "Note": why you add the pattern.
4. To remove a pattern, click the button with three dots, then "Remove". The page asks first. Then
   the row stays, struck out, with "Undo", until the save.
5. Click "Review and save", then "Save changes".

An allow pattern gives no answer, so "Allow" leaves the answer and the addresses out of the pattern.
An answer other than "The addresses below" leaves the addresses out. The panel keeps what you
typed, so a switch back loses nothing. When you save, the server checks the pattern and the types.
If it refuses them, its words show as "When the server refuses the change" above says.

A group that the pattern names stays in the list, checked, even where `clients.toml` no longer
holds it. The server refuses a save while a pattern names such a group. Check it off, or add the
group on the Devices page first. If the page cannot read the groups, the panel says "The groups did not load.", with the
words of the server. It then shows only the groups that the pattern names.

## When there is nothing to show

- "No blocked names yet.", "No allowed names yet." or "No patterns yet.": the list of the tab is
  empty.
- "No entry holds ads.": no row of the open tab holds the text of "Find a name".

## Errors

When the page cannot read `blocking.toml`, it shows the error of the server in red, with "Try
again". Click "Try again" to read the file again.

- The console cannot reach the server: check that the server runs and that your network works.
- Your session ended: the console opens the login page. Log in again.
