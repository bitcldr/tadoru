# The Cache

The cache page shows which names the server keeps in its DNS cache, and what it keeps for each one.
Did you change a record at its source? Then use this page to find the old answer that the server
still gives, and to remove it. To open the page, click "Cache" in the sidebar.

Under the title, a text says what the page is for. The line below it says how many names the cache
holds and how much memory they use, such as "2,424 names, 4 MB in memory". Under the header, the page
has two parts:

- On the left, the list of the cached names, with a search field and two filters.
- On the right, the open name: its answers, the names below it, and the buttons that flush it. While
  no name is open, this part shows the numbers of the whole cache.

On a phone or in a narrow window, the page shows one part at a time. Tap a name to open it, and tap
"Back to the list" to go back.

The page reads the cache when you open it, search, or open a name, when you click "Read again", and
after a flush. It does not read again by itself.

## Find a name

Type a part of the name in the field "Find a name", for example `cedar`. After a short pause, the
list shows every cached name that holds the text, from the whole cache. The line above the names
says how many there are. The list shows 100 names at first. To see more, click "Show more".

If you know the whole name, type it and press Enter, or click "Open". The page opens that name, also
when a filter hides it from the list. If the cache holds nothing for the name, the page says "The
cache holds nothing for this name.". The server puts an answer in the cache the next time a device
asks for the name.

To clear the search and keep the open name, click the cross in the field. To go back to the start,
click "Whole cache" above the names.

You can type a whole name with letters that are not ASCII, such as `bücher.example`. The page
changes it to the form that DNS uses, such as `xn--bcher-kva.example`, before it asks the server. A
part of such a name does not work, because DNS changes the whole label. If no name can hold the
text, for example because it has a space, the field turns red and says so.

## The filters

- "Failed" keeps the names with a type whose last lookup failed. The server remembers a failure for a
  short time only, so the number is often 0.
- "Stale" keeps the names with an answer whose time is over. The server keeps such an answer to give
  it when its sources do not answer. In normal use many names are stale, and that is not a problem.

The number on a filter counts the names. With a text in the field, it counts the names that hold the
text. Click the filter again to see every name.

## The list

The first row, "Whole cache", stays above the names. Click it to close the open name and to clear
the search and the filter. The row is marked while no name is open. On a phone or in a narrow
window, the row does not show. There, "Show all names" clears the search and the filter.

Without a search and a filter, the list shows the last part of each name, such as `com` and `org`.
Click one to see its domains, such as `cedar-news`. The number at the end of a row says how many
names the cache holds there. It counts the name itself and the names below it.

"Most names" puts the row with the most names first. "A to Z" sorts by name. One part of the list
shows at most 1,000 rows. When there are more, a line at the end says so. Use the search to find the
others.

A row says which types failed, such as "AAAA failed". It says which types are stale only while the
filter "Stale" is on.

For a name such as `www.example.co.uk`, the list shows `co` under `uk`. Click `co`, and the page
shows `example` under "Names below".

## The open name

The heading is the name. Above it, the page shows the names above it, such as "Whole cache" and
`com`. Click one to open it. "Whole cache" does the same as the row in the list.

To close the name and keep the search, click the cross in the corner. The address of the page keeps the open name, the search and the filter, so you
can send a link or keep a bookmark.

The page shows only the parts that the cache holds.

### Answers

The table has one row for each record type that the cache holds at the name:

- "Type": the record type, such as A, AAAA or MX. Click a type with a dotted line to see what it
  holds.
- "Answer": the data of each record. "No records of this type" means that the name has no such
  record. Click these words to see the SOA record that came with the answer. "The last lookup failed"
  means that the server got no answer.
- "Time left": the time before the answer ends, such as "56 min 32 s" or "5 d 23 h". "d" is days, "h"
  hours, "min" minutes and "s" seconds. "Over, sent with 30 s" means that the time is over. A device
  then gets the old answer with a time to live of 30 seconds.
- "State": "Live" while the answer has time left, "Stale" when its time is over, or "Failed".
- "DNSSEC": "Secure" in green, "Bogus" in red, or "Insecure", "Unchecked" or "Indeterminate". Click
  the word "DNSSEC" to see what each one means.

The page can also show the parts below:

- "The cache keeps names under ... apart.": a `[[forward]]` entry covers this name. The server keeps
  the answers of that forwarder in their own part of the cache. An answer from another part says so
  under its data, as "Kept for ..." or "Kept in the main cache".
- "The name does not exist, for any type.": the cache holds a denial of the whole name, with its time
  left, its DNSSEC state and the "Record of the zone (SOA)" that came with it. A stale denial says
  "Stale, sent with a TTL of 30 s".
- "The cache holds a denial of ..., which covers this name too.": a name above does not exist, so
  this name does not exist either.
- "Answers for client networks": an answer for each client network, with the labels "Network", "Type"
  and "TTL", and the records. When the privacy settings keep no client addresses, the network says
  "Hidden by privacy settings".

### Names below

This table lists each name directly below the open name, with its types and its state. A number after
a name, such as "3 names", means that more names are below it. Click a name to open it.

For a name of one part, such as `com`, the names below are in the list on the left. While the list
shows a search, this table shows them too.

### Servers of this zone

When the server knows the servers of the zone at this name, this line shows how many. Click it to see
the "Time left" and each server with its addresses. "Every server of this zone fails now." in red
means that the server cannot reach any of them, and the line then starts open.

## The numbers of the whole cache

While no name is open, the right side counts what the whole cache holds:

- "Names with a failed type" and "Names with a stale answer": the numbers of the two filters.
- "Answers for client networks": answers that the server keeps for one client network each.
- "Zones with known servers": zones whose servers the server knows.
- "Zones with proven gaps": zones where DNSSEC proved that some names do not exist.

When the cache holds something at the root of DNS itself, this side also shows it, under "The root of
DNS".

## Hidden names

When the privacy settings of the server keep no names, the page lists no name and has no search. You
can still type a whole name and open it. The page then shows its answers. "Names below" and the
servers of the zone say "Hidden by privacy settings".

## Flush the cache

A flush removes entries from the cache. The server then asks the sources again the next time a
device asks for the name. An operator, an administrator, and each account with the right
`modify` on `cache` can flush the cache. Another person does not see the flush buttons.

- "Flush all", next to "Read again" at the top of the page: removes everything that the cache
  holds.
- "Flush this name", under the open name: removes what the cache holds at that name, for every type.
- "Flush with names below", under the open name: removes the open name and every name below it. For
  `example.com.`, it also removes `www.example.com.` and `mail.example.com.`.

A button shows only when it has something to remove. At the root, "Flush with names below" does not
show, because it would remove the whole cache, as "Flush all" does.

To flush:

1. Open the name that you want to flush.
2. Click one of the flush buttons. The page asks a question first, for example "Flush
   example.com. from the cache?" or "Flush the whole cache? It holds 4,120 names.".
3. To flush, click the button in the question. To stop, click "Cancel".

After the flush, a message counts what went, for example "Cache flushed: 3 answers and 2 links of
trust". If the cache held nothing, the message says "The cache held nothing to flush.". The page
then reads the list and the name again.

The counts in the message:

- "answers": names that lost their answers, of any type.
- "answers for client networks": answers that the server keeps for one client network each.
- "zone cuts": the servers of a zone.
- "links of trust": DNSSEC keys and their proofs.
- "zones with proven gaps": zones where DNSSEC proved that some names do not exist.

### Flush errors

When a flush fails, a red message shows the words of the server: a title and a line under it.

- "Another request of this kind is running": the server runs one flush at a time, and another
  flush runs now. It can come from another tab or another user. Nothing changed. Wait a second,
  then flush again.
- "The memory is flushed, and the snapshot on disk is not": the server removed the entries from
  its memory. The copy of the cache on its disk can still hold them, so the next start of the
  server can load them again. Flush again. The page reads the name again.
- "That part of the server is not running": a 503. Read the line under the title:
  - "the flush outlasted the wait, so whether it ran is unknown": the flush took too long. A
    second flush is safe. The page reads the name again.
  - "nothing answers cache requests": the cache of the server does not run.
- The console cannot reach the server: check that the server runs and that your network works.

## Errors

When the page cannot read the list or the open name, that part shows the error of the server in red,
with "Try again". When the page already shows the names, it keeps them and shows the error above them.

- "Another browse of the cache runs. Wait, then read again.": the server looks into the cache for
  one request at a time, and another request runs now. It can come from another tab or another
  user. The page first waits one second and reads once more by itself. If the server is still
  busy, the page shows this error. Wait a moment, then click "Try again" or "Read again".
- If "Show more" fails, a message at the edge of the screen names the problem. The names that
  the page shows stay. Click "Show more" again.
- The console cannot reach the server: check that the server runs and that your network works.
- Your session ended: the console opens the login page. Log in again.
