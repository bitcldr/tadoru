# The Zones

> This page is a first draft. The maintainer has not yet approved the design of the Zones page, so
> the page and this text are not final.

The Zones page lists the local zones of the server. A local zone is a name that the server answers
for itself, such as `home.arpa` for the machines of a house. For each zone, the page shows its kind,
its state, how many records it holds and its serial. To open the page, click "Zones" in the
sidebar, under "Serve". Every role reads it.

The page reads the list at two times: when you open it, and after a click on "Read again". It does
not read again by itself. A freeze or a change that somebody made on the server shows at the next
read.

## The header

The header says "Zones" and "The names this server answers for itself." On the right is "Read
again". Click it to read the list again.

## The table

The table has one row for each zone, sorted by name. The sort ignores capital letters.

- "Name": the name of the zone, without its last dot. The name shows
  in a monospace font.
- "Kind": "Primary" or "Stub". A primary zone holds its own records. A stub zone takes its names
  from other servers and holds no records here. Another word is a kind that a newer server sent.
- "State": what the zone does now.
  - "Takes updates" in green: the zone answers from its records, and the server accepts changes to
    them.
  - "Serves its files" in green: the zone answers from its files.
  - "Frozen for 2 days" in yellow-brown: somebody froze the zone. The server takes no change to it
    until somebody thaws it.
  - "Stub" in gray: the zone is a stub.
  - "Off" in gray: somebody turned the zone off. The server keeps its records and answers no name
    from it.
  - "Stopped" or "Journal failed" in red: the server did not use the journal of the zone. The
    zone is not served as usual.
  - "Unsettled" in yellow-brown: the server is not sure about the zone yet.
  - A zone that is off, stopped, failed or unsettled and also frozen shows both, such as "Off,
    frozen for 2 days".
  - Another word in yellow-brown: a newer server sent a state that this console does not know.
- "Records": how many records the zone holds, such as "14". A zone with some records turned off
  shows "9, 1 off". A dash means the server gives no count. A stopped zone has no count until the
  server starts again.
- "Serial": the version number of the zone. A dash means the zone has none, as a stub has none.

When the server says why a zone is not served as usual, the words of the server show under the row.

A zone that is frozen for more than 24 hours shows one more line under its row: "A forgotten
freeze refuses every update of the zone." The page counts the 24 hours at the time of the read. So
the line shows after the page reads the list. Thaw the zone, or it keeps refusing changes.

On a phone, each row has two lines. The first line gives the name and the state. The second line
gives the kind, the records and the serial, each with its label.

## When the list does not load

If the page cannot read the list, it shows the words of the server and "Try again". Click "Try
again" to read the list again. Did the list load before? Then the page keeps it and shows the
error above it.

If the server has no zone yet, the page says "No zones yet. A zone holds the names of your network,
such as home.arpa."

## What the page cannot do yet

The page only reads. It has no button to add, remove, turn off or freeze a zone yet. Later
versions of the console add them.
