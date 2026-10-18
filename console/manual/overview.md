# The Overview

The overview is the first page after you log in. It tells you whether the server is healthy, and
how many queries it answered. To open it, click "Overview" in the sidebar.

From top to bottom, the page shows the time range, the poll bar, the health line and five cards.

## Choose the time range

Above the poll bar are three buttons: "24 hours", "7 days" and "30 days". The page starts with
"24 hours". Click a button to count the queries of that time range. The button of the range that
is open is shaded.

The server counts whole hours. So the range starts at the start of an hour, and ends now.

The address of the page keeps the range, for example `/?range=7d`. A link or a bookmark to that
address opens the same range.

## The health line

When the server has no problem, the health line says "All systems normal". It then has a green
check mark.

When the server has a problem, the line names each problem on its own row. The icon and the edge
of the line then change:

- A red cross means that a part of the server fails, for example "DNSSEC validation fails".
- An orange warning sign means that the server works, but a part needs your attention, for example
  "Blocking is off until 21:40".

| Problem                                                    | What it means                                         |
| ---------------------------------------------------------- | ----------------------------------------------------- |
| "2 of 3 blocklists serve no rules"                         | Some blocklists have no rules, so they block nothing  |
| "Blocking is off until 21:40"                              | Someone turned blocking off for a time                |
| "Blocking is off"                                          | Someone turned blocking off, with no end time         |
| "The certificate cert.pem expires in 6 days"               | Renew the TLS certificate soon                        |
| "The certificate cert.pem has expired"                     | Encrypted DNS clients refuse the server now           |
| "The certificate cert.pem could not be read again"         | The server kept the old certificate after a change    |
| "The certificate cert.pem could not be renewed"            | The automatic renewal failed                          |
| "The certificate cert.pem waits for its first ACME order"  | The server waits for its first certificate            |
| "DNSSEC validation fails"                                  | The server cannot check the signatures of DNS answers |
| "The clock of the server is wrong"                         | Signatures and certificates cannot be checked         |
| "Encrypted DNS is not advertised"                          | Devices cannot find the encrypted DNS of the server   |
| "The zone home.example takes no update: the file is wrong" | The server refuses changes to this zone               |
| "A change was refused"                                     | The server refused the last change of its settings    |

A problem with a link opens the page where you fix it. Click the words of the problem.

## The cards

The five cards count the queries of the time range:

- "Queries" is the number of DNS queries that the server answered.
- "Blocked" is the number of queries that a blocklist blocked, and their percent of all queries.
- "Answered from cache" is the percent of queries that the server answered from its cache.
- "Rules on lists" is the number of rules of all blocklists. A rule that is in two lists counts
  two times. If the server keeps no blocklists, the card says "No blocklists".
- "Slowest answers" is the time in which 95 of 100 queries got their answer, in the newest hour.
  Under it, "Worst hour" gives the slowest such time of the range. If the range has no queries,
  the card says "No queries in this range".

## The reads of the page

The page reads the server again every 15 seconds while the browser tab shows it. When the tab is
hidden, the page stops reading. When you show the tab again, the page reads at once.

The poll bar shows the time of the last read, for example "Read at 21:40:12".

- To stop the page from changing, click "Pause". The bar then says "Paused".
- To start the reads again, click "Resume". The page reads at once.
- To read at once, click "Read now".

## Errors

- While the page reads for the first time, the line and the cards show gray bars.
- If the first read of the health line fails, the line names the problem and shows "Try again".
  Click it to read again.
- If the first read of a card fails, the card names the problem in red, for example "The console
  cannot reach the server.". The next read tries again.
- If a later read fails, the page keeps the last numbers. The poll bar then says "The last read
  failed:" and names the problem.
- The cards of queries can say "The server is busy. Try again soon.". The usual cause is a query
  log of the server that does not run. The server then has no counts to give.
- If your session ends, the console opens the "Log in to Tadoru" page.
