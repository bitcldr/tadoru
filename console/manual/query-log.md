# The Query Log

The query log lists the DNS queries that the server answered, newest first. Use it to find out
what a device asked, and what answer it got. To open it, click "Query log" in the sidebar.

From top to bottom, the page shows the time range, the filter bar, the poll bar and the rows.

## Choose the time range

Above the filter bar are four buttons: "Last hour", "Last 24 hours", "Last 7 days" and
"Everything". The page starts with "Last hour". Click a button to show the queries of that time
range. The button of the range that is open is shaded.

The page shows the newest 1,000 queries of the range.

## Show the queries of one device

1. In the field "Device", type the IP address of the device, for example `192.168.1.20` or
   `fd00::1`.
2. Click "Apply", or press Enter.

The page then shows only the queries that came from that address.

When you click in the field, the browser offers the 10 devices that sent the most queries in the
time range. Click one to put its address in the field.

To show the queries of all devices again, clear the field, and click "Apply".

The field takes one IPv4 or IPv6 address. It does not take a device name, a port or a network
such as `192.168.1.0/24`. If the text is not an address, the field turns red and says "Type one
IPv4 or IPv6 address.". The page then reads nothing until you fix the address.

The address of the page keeps the filters, for example `/queries/?range=24h&device=192.168.1.20`.
A link or a bookmark to that address opens the same filters. On the overview, a click on a device
in "Top devices" opens the query log with that device.

## Filters that arrive later

The filter bar also has "Name", "Type" and "Result". They are gray, with a dashed edge, and you
cannot use them yet. Put the pointer on one, or move to it with the Tab key, and it says "Arrives
with a later Tadoru release".

The server cannot filter by these yet. The console does not filter the rows in your browser
either. Such a filter sees only the 1,000 rows on the page, so it can miss queries and still look
complete.

## The rows

Each row is one query. The columns are:

- "Time": the time of day of the query, in the time zone of your browser. Put the pointer on it to
  see the date.
- "Device": the name of the device, or its IP address. Put the pointer on a name to see the
  address.
- "Name": the name that the device asked for.
- "Type": the type of the question, such as A, AAAA or HTTPS.
- "Result": what the server did, in a word, such as "Cached", "Blocked" or "Failed: SERVFAIL".
- "Time taken": how long the server took to answer.

A privacy setting of the server can stop it from keeping the name or the address of a query. The
row then says "Hidden by privacy settings" in that column.

If the range has no queries, the page says "No queries in this time range.".

## Dropped queries

If the server gets more queries than it can write, it drops rows of the log. If it dropped rows
in the time range, an orange line above the rows says so. For example: "The server dropped 120
queries in this time range.". The page then misses those queries.

## The reads of the page

The page reads the server again every 15 seconds while the browser tab shows it. When the tab is
hidden, the page stops reading. When you show the tab again, the page reads at once.

The poll bar shows the time of the last read, for example "Read at 21:40:12".

- To stop the rows from changing while you read them, click "Pause". The bar then says "Paused".
- To start the reads again, click "Resume". The page reads at once.
- To read at once, click "Read now".

## Errors

- While the page reads for the first time, the rows show gray bars.
- If the first read fails, the page names the problem and shows "Try again". Click it to read
  again.
- If a later read fails, the page keeps the last rows. The poll bar then says "The last read
  failed:" and names the problem.
- "The server is busy. Try again soon." The usual cause is a query log of the server that does
  not run. The line under it gives the words of the server.
- "The server cannot read this request." The server refused the time range or the address. Choose
  the range again, or check the address.
- "The console cannot reach the server." The network or the server is down. The page tries again
  at the next read.
- If your session ends, the console opens the "Log in to Tadoru" page.
