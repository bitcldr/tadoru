# The Cache

> This page is a first draft. The maintainer has not yet approved the design of the cache page, so
> the page and this text can change.

The cache page shows what the server keeps in its DNS cache for one name, and the names below it.
Did you change a record at its source? Then use this page to see the old answer that the server
still gives. To open the page, click "Cache" in the sidebar.

From top to bottom, the page shows these parts:

1. The field "Look up a name".
2. The labels of the name.
3. The totals of the cache.
4. The entries of the name.
5. The list "Below this name".

The page reads the cache at three times: as you open it, as you look up a name, and as you click
"Read again". It does not read again by itself.

## Look up a name

1. In the field "Look up a name", type the name, for example `example.com`.
2. Click "Look up", or press Enter.

The page then shows what the cache holds for that name. If the field is empty, the page shows the
root of the DNS, `.`.

You can type a name with letters that are not ASCII, such as `bücher.example`. The page changes it
to the form that DNS uses, such as `xn--bcher-kva.example`, before it asks the server.

If the text is not a name, the field turns red and says "Type a valid domain name.". Some
examples:

- The text has a space, `/`, `?`, `#`, `@`, `:` or `%` in it.
- A label is empty, as in `example..com`, or has more than 63 characters.
- The name has more than 253 characters.
- The last label has digits only, as in `example.123`.

The page then reads nothing until you fix the name.

The address of the page keeps the name, for example `/cache/?name=example.com.`. A link or a
bookmark to that address opens the same name.

## The labels of the name

Under the field, the page shows the labels of the name from the root down, for example `.`,
`com` and `example`. Click a label to open that name. The last label is the name that is open.

On the right is "Read again". Click it to read the name again, for example after a change at the
source.

## The totals

The first line says how many names the cache holds, such as "4,120 names", and how much memory
they use, such as "3.2 MB". The line under it counts the other stores of the cache:

- "answers for client networks": answers that the server keeps for one client network each.
- "zone cuts": the servers that the server knows for each zone.
- "zones with proven gaps": zones where DNSSEC proved that some names do not exist.

## The entries of the name

The name that is open is the heading of this part. The table has one row for each record type that
the cache holds at the name:

- "Type": the record type, such as A, AAAA or MX.
- "What": what the entry holds.
  - "Records": the cache holds records of the type.
  - "No records": the name has no record of the type.
  - "Failed": the last lookup of the type failed.
- "TTL": the seconds left before the entry ends. "Stale" in yellow-brown means that the time is
  over, and the server keeps the entry to answer while its sources do not.
- "DNSSEC": "Secure" in green, "Bogus" in red, or "Insecure", "Unchecked" or "Indeterminate".
- "Records": the records, one line each. For "No records", the line is the SOA record that came
  with the answer.

The page can also show the parts below. The cache does not always hold them, and the page shows only the parts that it holds.

- "The name does not exist, for any type.": the cache holds a denial of the whole name.
- "The cache holds a denial of ..., which covers this name too.": a name above does not exist,
  so this name does not exist either.
- "Answers for client networks": an answer for each client network, with the network, the type,
  the seconds left and the records. When the privacy settings keep no client addresses, the
  network says "Hidden by privacy settings".
- "Zone cut": the servers of the zone at this name, and their addresses. "Every server of this
  zone fails now." in red means that the server cannot reach any of them.

When the cache holds nothing for the name, the page says "The cache holds nothing for this name.".

## Below this name

This list shows each label directly below the name, with how many names at or below it the cache
holds, such as "www 3 names". Click a label to open that name.

The page shows 100 labels at first. When there are more, click "Show more" to see the next 100.

When the privacy settings of the server keep no names, the list says "Hidden by privacy settings".

## Errors

When the page cannot read the cache, it shows the error of the server in red, with "Try again".
When the page already shows a name, it keeps the name on the screen and shows the error above the
totals.

- "Another browse of the cache runs. Wait, then read again.": the server looks into the cache for
  one request at a time, and another request runs now. It can come from another tab or another
  user. Wait a moment, then click "Try again" or "Read again".
- The console cannot reach the server: check that the server runs and that your network works.
- Your session ended: the console opens the login page. Log in again.
