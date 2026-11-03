# The Query Log

## What

The query log is a table of the queries that the server answered, newest first. The user filters
it by time and by device, loads older pages, and sees new rows arrive. A click on a row opens the
path of one answer: the device, its group and policy, the decision, and the answer. The page polls
with `01-polling.md`.

## Why

A user who asks "why did this name not load on my phone" needs the row of that query. Without the
log, the user cannot see what a device asked, what was blocked, or which rule blocked it.

## Routes

| Route                      | Role            | What the page does with the answer                           |
| -------------------------- | --------------- | ------------------------------------------------------------ |
| `GET /api/queries`         | Any role        | Fills the table, and the line of dropped rows                |
| `GET /api/clients`         | Any role        | Names the group of a query that no rule blocked, in the path |
| `POST /api/queries/redact` | Operator, admin | Clears the names or the devices of every row                 |
| `GET /api/blocking`        | Any role        | Gives the names and the tag for "Allow this name"            |
| `PATCH /api/blocking`      | Operator, admin | Adds the one name to the allowed or the blocked names        |

- `GET /api/queries?from&to&client&limit`: `from` is 0 by default, and `to` is the clock of the
  server. Both ends are inside the range. `client` is one IP address. `limit` is 1,000 at most.
  The server makes a larger value 1,000 with no sign. A bad parameter answers 400. A query log
  that does not run answers 503.
- It answers `{ rows, dropped_in_range }`. The rows come in the order `at DESC, rowid DESC`.
- A row has `at` in milliseconds, and the device in `client`, `client_name` and `via`. The
  question and its answer are in `name`, `qtype`, `rcode`, `answers`, `elapsed_us`, `source`,
  `upstream` and `policy`. A blocked row adds `block_group`, `block_origin`, `block_list`,
  `block_rule`, `block_name` and `chain`. Every row has `extended_errors` and `kind`.
- A privacy setting clears `client`, `client_name`, `via` or `name`. The field is then absent.
- The server does not fill `upstream` today.
- `GET /api/clients` answers `{ clients: [{ name, group }], groups: [...] }`.
- `POST /api/queries/redact` takes `{ column, purge }`. `column` is `name` or `client`. The name
  clears `name`, `block_rule`, `block_name` and `chain`. The client clears `client`,
  `client_name`, `via` and `block_group`. `purge` also drops the hourly lists that the column
  feeds: the top names and top blocked names, or the top devices. The answer is
  `{ column, rows, still_carried }`. `still_carried` counts the rows that the server wrote during
  the clear and that still hold the value. A clear that takes more than 20 seconds answers 503 of
  type `/problems/still-clearing`, and the clear goes on.

These do not exist yet. Each one has a row in `docs/99-reference/server-requests.md`:

- Filters by name, type and response code (D4).
- A cursor for the pages (D5). The server pages by moving `to`, and rows inside one millisecond
  can be lost.
- The servers that recursion asked, in each row. So the path of one answer ends at "resolved".

## Design

### The route functions

- `readQueries({ from, to, device, limit }, signal?, send?)` in `lib/api/queries.ts`. It sends
  `device` as `client`, and leaves out each parameter that the caller does not give.
- `readDevices(signal?, send?)` in `lib/api/devices.ts`.

### The layout

From top to bottom: the title with "Clear", the time range, one row with the device filter and
the poll bar, the line of dropped rows, and the rows. On that row, the device field, "Apply" and the waiting chips are at
the left, and the poll bar is at the right, as the range and the poll bar of the overview are.
The row wraps, so on a narrow screen the poll bar goes under the chips. The page does not scroll
to the side at 360 px.

```
+---------------------------------------------------------------------------------------+
| Query log                                                                     [Clear] |
| [Last hour] [Last 24 hours] [Last 7 days] [Everything]                                |
| Device                                                                                |
| [Any device   ] [Apply] (Name) (Type) (Result)    Read at 21:40:12 [Pause] [Read now] |
|                                                                                       |
| Time      Device          Name                     Type  Result          Time taken   |
+---------------------------------------------------------------------------------------+
```

- The poll bar belongs to the poll, and a new poll mounts for new filters and after a clear. So
  the filters keep an empty place at the end of the row, and the poll puts its bar there with a
  portal. The device field does not mount again, and a typed address that is not applied yet
  stays when the range changes.
- The place has the height of the field, so the buttons of the poll bar line up with the field.
- While the device is not an address, the page reads nothing, so the place stays empty. The
  error goes under the whole row.

### The filters

- `?range=` is `1h` (the default), `24h`, `7d` or `all`. Another value gives `1h`.
- `?device=` is one IP address. `isAddress(text)` in `features/query-log/address.ts` checks IPv4 and
  IPv6 before a read. An IPv6 address can end with an IPv4 address, but only at its end, never
  before its `::`. The device field offers the top devices of the range.
- `logSpan(range, now)` gives the span of the read of the top devices. The server counts whole
  hours, from the first bucket that starts at or after `from`. So `from` goes down to the start of
  its UTC hour, and the devices of the whole range count.
- The page reads the query string inside `<Suspense>`, as the login page reads `next`.
- The name, type and result filters wait for the server (D4). Each one keeps its place in the
  bar. It is not a control, and its tooltip says "Arrives with a later Tadoru release"
  (ADR-015). The console does not filter the loaded rows in the browser.
- `parseFilters(params)`, `logSpan` and `logHref(filters)` live in `lib/polling/log-filters.ts`.
- The probes of the waiting filters are data, in `lib/polling/log-filters.ts`. They use
  `hasParameter` of `02-overview.md`.

| Filter        | Probe                                          | Request |
| ------------- | ---------------------------------------------- | ------- |
| Name filter   | `hasParameter("GET", "/api/queries", "name")`  | D4      |
| Type filter   | `hasParameter("GET", "/api/queries", "qtype")` | D4      |
| Result filter | `hasParameter("GET", "/api/queries", "rcode")` | D4      |

### Paging

The rules live in `features/query-log/paging.ts`, and ADR-019 records them.

- The first page sends `{ from, device, limit: 1000 }`, with no `to`. The server then uses its
  own clock. So a browser clock that is behind the server does not hide the newest rows.
- `olderPage(rows)` gives the next read. It sets `to` to the `at` of the oldest row, with that
  millisecond inside. It also gives `skip`, the count of known rows at that millisecond. The
  server sends the rows of one millisecond in a fixed order. So the first `skip` rows of that
  millisecond are the rows that the console holds. This closes the gap of D5 in the console.
- A full page with no new row moves `to` one millisecond back on the next read.
- `newerRead(rows)` gives the poll for new rows. `from` is the `at` of the newest row, with no
  `to`. `skip` counts the known rows at that millisecond. Those rows come last in the answer.
- `takeOlder(answer, read)` and `takeNewer(answer, read)` drop the known rows from an answer.
- `firstPage(filters, now)` gives the first read of the filters that `parseFilters(params)` reads
  from `?range=`, `?device=`, `?sort=` and `?order=`.
- A slow answer that the server writes after a newer row can be missed until the next first page.
  A cursor (D5) ends this.

### New rows

`mergeNewRows(state, fresh, atTop)` puts the new rows above the others while the reader is at the
top. Further down, the new rows wait in `pending`, and a line says "3 new queries. Show them". The
table does not move under the reader. If a poll answers a full page, the line says "More than
1,000 new queries. Show the newest". That link reads the first page again. While it shows, the
poll reads nothing: rows can be missing between the poll and the table, and another poll would
read the same full page at each interval. At the top, a full page becomes the new first page.
`showPending(state)` puts the waiting rows on top. "Show the newest" is disabled while its read
runs, so a second click sends no second read.

`features/query-log/log.ts` holds the rows of the page and the three reads that change them:

- `firstLog(answer)` gives the rows of a first page. A page that is not full has every row of the
  range, so "Load older queries" goes away.
- `newerQuery(state, filters, now)` gives the poll after the newest row, pending rows included.
  With no row, the poll reads the first page again. `applyNewer` merges its answer. At the top,
  it also drops the rows that the range no longer holds. So an open page of the last hour does
  not keep rows of hours ago, and does not grow without end. Further down, those rows stay under
  the reader. The range "all" drops no row.
- `pollPlan(state, filters, now)` gives what the next poll reads: the first page, the newer rows,
  or nothing while the table is full. A failure keeps the rows, and the poll bar names it.
- `olderQuery(state, filters, now)` gives the read of "Load older queries". If the range now starts
  after the oldest row, it is null. `applyOlder` puts its answer below the rows.
- Each read keeps the row that it started from. If the rows changed before the answer came, such
  as by "Show the newest", the answer no longer fits, and it is dropped.
- The reader is at the top while less than half a row is above the view.
- The count of dropped rows comes from the first page. A poll does not change it.

`features/query-log/reads.ts` runs these reads on the cache of queries (`07-server-state.md`). The
first page is the query `logQuery(filters)`, under `["queries", filters]`. `pollLog`, `readOlder`
and `readNewest` read around it and merge their answer into it, so the older rows stay after a
poll. With no row, `pollLog` reads the first page through its query. A clear resets the query, so
the page shows its loading rows and reads the first page again.

### Sort

The server sorts the rows (10.06 of the server). `GET /api/queries` takes `sort`, `time` or
`duration`, and `order`, `desc` or `asc`. Its answer names both, and carries the cursors `before`
and `after`. A `before` of another sort is a 400 of type `/problems/bad-cursor`.

- `?sort=` and `?order=` hold the sort in the address, as `?sort=duration&order=desc` does.
  `parseFilters` gives `time` and `desc` without them, and `logHref` leaves the defaults out. A
  change of the range or the device keeps the sort.
- The heads "Time" and "Time taken" are buttons in their `<th>`, and the `<th>` of the column that
  sorts has `aria-sort`. `nextSort(filters, sort)` in `lib/polling/log-filters.ts` gives the sort
  after a click: the column that sorts turns its order round, and another column starts at `desc`.
  An arrow shows the order. No other head sorts. The phone table has no heads, so a phone cannot
  change the sort. On a phone, and on a wide screen with no row, a line above the rows names a
  sort other than newest first, such as "Sorted by time taken, slowest first.", with the link
  "Show newest first".
- Newest first sends no `sort` and no `order`, and pages and polls as above (ADR-019). Any other
  sort sends both, and `LogState.cursor` holds its cursors. A new sort mounts a new panel under a
  new key, so the cursor of the old sort goes, and the first page of the new sort loads.
- "Load more queries" sends the `before` of the last answer with the same sort. An answer without
  `before` is the last page. An answer can hold no row and still carry `before`, so the button
  stays while `before` does.
- A 400 of type `/problems/bad-cursor` from "Load more queries" or from the poll resets the query
  of the first page, so the page reads it again, with no toast and no failure in the poll bar.
- "Sort again" and "Show the newest" replace the rows of the first page that they started from.
  `LogState.origin` names that read, so a poll or a next page that lands in between does not
  throw the new first page away. A reset gives a new `origin`, so a late answer never replaces it.
- The poll sends `after` and counts the rows that it gives. The rows do not join the table,
  because their place in the sort can be anywhere. "3 new queries since this sort. Sort again"
  reads the first page again.

### The table

- Columns: time, device (its name, and the address on hover), name, type, result, time taken.
  Names and addresses use the mono face.
- The table is TanStack Table over TanStack Virtual, in a real `<table>`. Spacer rows above and
  below the visible rows hold the scroll height.
- `useDomHeight(height)` in `hooks/use-dom-height.ts` gives a ref callback. It sets the height
  of each spacer row through the DOM. No `style` prop is written (ADR-017). `spacerHeights` in
  `lib/virtual.ts` gives the two heights. The scroll box has a fixed largest height of 70% of the
  screen, in a class.
- The scroll box sets `overflow-anchor: none`. So the browser itself never moves the view for
  new rows above it. The page decides that, with `mergeNewRows`.
- A row is 40 px high. On a phone, a row is 56 px high and shows two lines: the name and the
  result on top, and the device, the type and the time below. The phone table has no column
  names, so each value of the second line has its label: "Device laptop", "Type AAAA",
  "Time 18:56:07".
- The sticky header of the wide table is one row high. The virtual table counts it as a margin
  above the first row, so the drawn rows match the view.
- `timeOf(at, range)` in `lib/query-rows.ts` gives the time column. The last hour gives
  "21:40:12". A longer range holds rows of more than one day, so it gives "10-18 21:40:12", and
  its column is wider. The full date and time are on hover.
- "Load older queries" reads the page of `olderPage`.
- An absent `name` or `client` shows "Hidden by privacy settings".
- If `dropped_in_range` is above 0, an `ochre` line says "The server dropped 120 queries in this
  time range."

### The result of a row

`resultOf(row)` in `lib/query-rows.ts` gives `{ key, values, color }`. The first row of this
table that matches wins:

| Row                                   | Word     | Color     |
| ------------------------------------- | -------- | --------- |
| `kind` is `update`                    | Update   | none      |
| `source` is `blocked`                 | Blocked  | `crimson` |
| `rcode` other than 0 and 3            | Failed   | `crimson` |
| `source` is `stale`                   | Stale    | `ochre`   |
| `source` is `cache`                   | Cached   | `pine`    |
| `source` is `local` or `synthesized`  | Local    | `pine`    |
| `source` is `forwarded` or `recursed` | Answered | `pine`    |

- A failed row names its code, such as "Failed: SERVFAIL". Its `values` hold the code.
- An NXDOMAIN from upstream is an answer, not a failure. The server counts every other code as
  failed, so FORMERR, NOTIMP and a code that the console does not know are failures too.
- A source that the console does not know gives "Answered" with no color.
- The device label is the name of the device, with its address on hover. A device that
  `clients.toml` does not name (`default`) shows its address.
- `typeName(qtype)` and `rcodeName(rcode)` give the names. An unknown number gives `TYPE65280`
  or `RCODE23`.
- The page map lists five result words. "Stale" and "Update" are two more. The server marks a
  stale answer and a dynamic update apart, and the console names each one.

### The path of one answer

`pathOf(row, devices, lang)` in `features/query-log/path.ts` gives four stops: the device, the group
and policy, the decision, and the answer. Each stop is `{ key, values, details }`. The `details`
are the lines under the stop, and each line is `{ key, values }`. A part that the log does not hold
gives no line. `devices` is `null` if the read of `GET /api/clients` failed. `lang` gives the form
of the time taken.

- The group comes from `block_group`. Without it, the group comes from the device name in
  `GET /api/clients`.
- A relayed query names its proxy, from `via`.
- A blocked row gives the rule, the list, the origin and the alias chain.
- A cached, forwarded, recursed or local row gives its decision. A recursed row ends at
  "resolved". If the row has `upstream`, the decision names it.
- The answer gives the response code, the count of records, the time taken, and the names of the
  extended DNS errors that the log keeps. The names come from the IANA registry, codes 0 to 35,
  and are the same in every language. A later code gives its number only.
- A policy or an origin that the console does not know gives its own word in `values`.
- A dynamic update has no policy. Its group stop gives the group alone.

- The answer says what its response code means, as its first line. `answerMeaning(row)` gives it.
  The first rule that matches wins:
  - A blocked query with NXDOMAIN: "This server answered that the name does not exist, to block
    it." A blocked query with another code gives no line, because its code says nothing true of
    the name.
  - A query with extended error 15, 16 or 17 (Blocked, Censored, Filtered): "An upstream filter
    refused this name."
  - A query with NOERROR and no record, from the cache, an upstream server, a recursion or a
    local zone: "The name exists, but has no record of this type." The same empty answer from
    another source, such as a synthesized one, gives no line.
  - A query with YXDOMAIN: "An alias rewrite (DNAME) made a name that is too long."
  - Else the description of the code, such as "The name does not exist." for NXDOMAIN. A code
    that `rcodeInfoKey` does not know gives no line. An update keeps the meaning of RFC 2136.
- `typeInfoKey(qtype)` gives the plain description of a record type, such as "IPv6 address" for
  AAAA. A type that it does not know gives `null`, and the panel shows the type alone.

`features/query-log/path-panel.tsx` opens a sheet at the right of the table on a click or on Enter.
On a wide screen the sheet is 32rem wide. On a phone, it takes the full width. Under the title, a
list of labeled facts says what the query was: "Name", "Type" with its description, "Time" with
how long ago, such as "2 minutes ago", and "Result" with the dot of its color. Under the facts, the
stops of the path run from top to bottom, on every screen. Each stop has its label: "Device",
"Group and policy", "Decision" and "Answer". The maintainer asked for this on 2026-11-01, in
place of a line of stops from left to right, under a bare line of the name, the type and the
time. Names and addresses are in the mono face. Escape, the close button and a click outside the
sheet close it. Under the path, "Show queries of this device" sets the device filter. The dot of
the decision has the color of the result. The panel reads `GET /api/clients` at its first open.
If that read fails, the next open of the panel reads again, until a read works. `markValues` and
`splitMarks` in `features/query-log/path.ts` find the names and addresses in a text, for the mono
face. `formatAgo(ms, now, lang)` in `lib/format.ts` gives how long ago, with
`Intl.RelativeTimeFormat`. The sheet has a description for a screen reader: "The query for {{name}}, record type {{type}}".
Focus goes into the sheet when it opens, and back to the row when it
closes.

### Clear names or devices

An operator or an admin sees "Clear" at the right of the title. A viewer does not, because the
server refuses a viewer. The button opens a menu with two items: "Clear the names" and "Clear the
devices". Both are in the color of an action that removes.

- Each item asks first, with the focus on Cancel. The question names what goes: "Clear the name
  from every row of the query log?"
- The description says what each row keeps and what it loses. It says that the clear cannot be
  undone, and that new rows hold the value again while "Store the names" or "Store the clients"
  is on, in the DNS settings.
- A box below adds `purge`: "Also clear the top lists of names on the overview". It starts off
  each time, as the server does.
- The button says what it does: "Clear names" or "Clear devices". The dialog closes, and the
  request runs.
- After a clear, a toast counts the rows: "Names cleared from 1,204 rows". If `still_carried` is
  more than 0, a second toast counts the newer rows that still hold the value.
- After a clear, and after a failure of the server or of the network, the page reads the rows
  again, because the rows on the page can be old. A refusal (4xx) changed nothing, so the rows
  stay.
- After a 503 of type `/problems/still-clearing`, a read gives the old rows, and the poll reads
  only newer rows. So the page does not read, and a toast says "The server still clears the rows.
  Reload in a minute."
- The question is `Ask` of `components/feedback/ask.tsx`, with the box as its child.
- The helpers are `clearWords`, `clearedPhrases`, `isStillClearing` and `readsAgain` in `features/query-log/clear.ts`, and
  `clearColumn` in `lib/api/queries.ts`. The clear is the mutation `clearChange` of
  `features/query-log/reads.ts`. A clear that answers after its session ended reads nothing.

### Allow or block the name

An operator or an admin sees one more button under the path. A viewer does not (ADR-007). A
blocked row has "Allow this name", and every other query row has "Block this name". An update,
a row whose name a privacy setting cleared, the root name `.`, and a block of a built-in name
(`block_origin` is `canary` or `private-relay`) have none. A query that blocking did not test
(`policy` is `bypassed`, `disabled` or `group-off`) has no "Block this name". In an alias chain,
the form takes the name that matched (`block_name`), because allowing the name that was asked
for does not clear a block further along the chain. `ruleActionOf(row, role)` in
`features/query-log/rule-add.ts` holds the rule, with the role.

- The button opens the name form of the Rules page, `components/forms/name-dialog.tsx`, with
  the name in "Name". The form moved to the core for this (ADR-048). It opens in the form drawer
  (ADR-049), and its first field holds the name (`nameOpened`). The name in "Name" is no change,
  so a close with no edit closes at once. While the save of this open runs, nothing but the back
  gesture of a phone closes the form. A save of an earlier open does not hold a new open
  (`ruleSending`). A click on the button while the form slides out does nothing (`ruleAddStep`,
  over `takesDone` of `lib/form-close.ts`). The form reads
  `GET /api/blocking` as it opens. Only a read at or after the open counts, so the tag is never
  one that another page left in the cache. After a 409, only a read after the conflict counts.
  While a read runs, the button of the form waits. A failed read shows its problem in the
  form, and the next click reads again. `ruleRead` holds the rule.
- The form refuses a name that its list holds, and says which name wins where the other list
  holds it, as on the Rules page. Its button says what it does: "Add to allowed names" or "Add to
  blocked names". It saves at once, with no review.
- The save is the mutation `listsSave` of `lib/drafts/lists-save.ts`, with the body that
  `startRuleAdd` builds through the draft of `lib/drafts/lists-draft.ts`: the list of the read
  with the name at its end, the tag of the read in `If-Match`, and the key of a save with no
  answer where the body is the same (ADR-023). `afterRuleAdd` gives the step after the outcome.
- A saved name closes the form. The toast names the list: "ads.example.com added to the allowed
  names, as revision 42", with "Show in Rules", which opens the tab of that list.
- A save that ends after its form closed, by the back gesture of a phone, still shows its toast,
  but changes nothing in a form opened after it.
- A 409 reads the file again, and the form says so. The next click sends the name on top of the
  new read. A refusal and a body over the limit show the words of the server in the form. A
  failure shows a toast. A save with no answer says so, and the next click asks again with the
  same key.
- The form shows alone (ADR-050). A click on "Allow this name" or "Block this name" hides the
  sheet of the path, and the form opens in the form drawer at its normal width, on a wide screen
  and on a phone. The sheet stays open under it, only out of sight (`invisible`), so it keeps its
  scroll and its row. Its state is `pathView(rowOpen, formShown)` of
  `features/query-log/path-view.ts`: `none`, `path` or `form`, and the form wins over the row. A
  sheet that closes while the form is still on screen (a second Escape, or a second back gesture)
  slides out hidden. `RuleButton` reports `formShown` to the panel (`onShown`): true at the open,
  and the result of `slidOutStep` when the drawer has slid out (`onClosed` of the form drawer):
  false, unless the form opened again meanwhile. A button that unmounts reports false. So the
  sheet shows again at the end of the slide, never under the form. The focus goes back to the
  button one frame later, and only where the sheet is open: a closing sheet gives it to its row. Cancel, Discard changes, Escape, a click outside, the close button, a swipe, the back
  gesture and a saved add all close the form in the same way. Escape on the path with no form open
  still closes the sheet.

### Words on the screen

| Key                                 | Text                                                     |
| ----------------------------------- | -------------------------------------------------------- |
| `queries.range.label`               | Time range                                               |
| `queries.range.1h`                  | Last hour                                                |
| `queries.range.24h`                 | Last 24 hours                                            |
| `queries.range.7d`                  | Last 7 days                                              |
| `queries.range.all`                 | Everything                                               |
| `queries.device`                    | Device                                                   |
| `queries.deviceAny`                 | Any device                                               |
| `queries.deviceInvalid`             | Type one IPv4 or IPv6 address.                           |
| `queries.deviceApply`               | Apply                                                    |
| `queries.name`                      | Name                                                     |
| `queries.type`                      | Type                                                     |
| `queries.resultLabel`               | Result                                                   |
| `queries.time`                      | Time                                                     |
| `queries.elapsed`                   | Time taken                                               |
| `queries.waiting`                   | Arrives with a later Tadoru release                      |
| `queries.hidden`                    | Hidden by privacy settings                               |
| `queries.dropped`                   | The server dropped {{count}} queries in this time range. |
| `queries.dropped_one`               | The server dropped {{count}} query in this time range.   |
| `queries.newRows`                   | {{count}} new queries. Show them                         |
| `queries.newRows_one`               | {{count}} new query. Show it                             |
| `queries.newRowsFull`               | More than 1,000 new queries. Show the newest             |
| `queries.older`                     | Load older queries                                       |
| `queries.more`                      | Load more queries                                        |
| `queries.newSorted`                 | {{count}} new queries since this sort. Sort again        |
| `queries.newSorted_one`             | {{count}} new query since this sort. Sort again          |
| `queries.sorted.time.desc`          | Sorted by time, newest first.                            |
| `queries.sorted.time.asc`           | Sorted by time, oldest first.                            |
| `queries.sorted.duration.desc`      | Sorted by time taken, slowest first.                     |
| `queries.sorted.duration.asc`       | Sorted by time taken, fastest first.                     |
| `queries.sorted.reset`              | Show newest first                                        |
| `queries.empty`                     | No queries in this time range.                           |
| `queries.result.answered`           | Answered                                                 |
| `queries.result.cached`             | Cached                                                   |
| `queries.result.local`              | Local                                                    |
| `queries.result.blocked`            | Blocked                                                  |
| `queries.result.failed`             | Failed: {{code}}                                         |
| `queries.result.stale`              | Stale                                                    |
| `queries.result.update`             | Update                                                   |
| `queries.clear.menu`                | Clear                                                    |
| `queries.clear.names`               | Clear the names                                          |
| `queries.clear.devices`             | Clear the devices                                        |
| `queries.clear.namesQuestion`       | Clear the name from every row of the query log?          |
| `queries.clear.devicesQuestion`     | Clear the device from every row of the query log?        |
| `queries.clear.*Description`        | What a row keeps and loses, no undo, the setting         |
| `queries.clear.namesPurge`          | Also clear the top lists of names on the overview        |
| `queries.clear.devicesPurge`        | Also clear the top list of devices on the overview       |
| `queries.clear.namesButton`         | Clear names                                              |
| `queries.clear.devicesButton`       | Clear devices                                            |
| `queries.clear.namesDone`           | Names cleared from {{count, number}} rows                |
| `queries.clear.devicesDone`         | Devices cleared from {{count, number}} rows              |
| `queries.clear.namesStill`          | {{count, number}} newer rows still hold a name.          |
| `queries.clear.devicesStill`        | {{count, number}} newer rows still hold a device.        |
| `queries.clear.stillClearing`       | The server still clears the rows. Reload in a minute.    |
| `queries.path.title`                | Path of this answer                                      |
| `queries.path.byDevice`             | Show queries of this device                              |
| `queries.path.close`                | Close                                                    |
| `queries.rule.allow`                | Allow this name                                          |
| `queries.rule.block`                | Block this name                                          |
| `queries.rule.add.allow`            | Add to allowed names                                     |
| `queries.rule.add.block`            | Add to blocked names                                     |
| `queries.rule.show`                 | Show in Rules                                            |
| `queries.rule.about.*`              | What the dialog does, for each list                      |
| `queries.rule.saved.*`              | The toast of a saved name, which names its list          |
| `queries.rule.unknown.*`            | A save with no answer, for each list                     |
| `queries.rule.line.*`               | A line of the dialog: a newer read, or no revision       |
| `queries.path.description`          | The query for {{name}}, record type {{type}}             |
| `queries.path.meaning.*`            | The meaning of a code, for the rows of `answerMeaning`   |
| `queries.path.stop.device`          | Device                                                   |
| `queries.path.stop.group`           | Group and policy                                         |
| `queries.path.stop.decision`        | Decision                                                 |
| `queries.path.stop.answer`          | Answer                                                   |
| `queries.path.typeInfo.*`           | What a record type holds, such as "IPv6 address"         |
| `queries.path.rcodeInfo.*`          | What a response code means, for each code                |
| `queries.path.device.named`         | {{device}} ({{address}})                                 |
| `queries.path.device.name`          | {{device}}                                               |
| `queries.path.device.address`       | {{address}}                                              |
| `queries.path.via`                  | Relayed by {{via}}                                       |
| `queries.path.group.applied`        | Group {{group}}. Blocking ran                            |
| `queries.path.group.bypassed`       | Group {{group}}. The device skips blocking               |
| `queries.path.group.disabled`       | Group {{group}}. Blocking was off                        |
| `queries.path.group.group-off`      | Group {{group}}. The group blocks nothing                |
| `queries.path.group.other`          | Group {{group}}. Policy {{policy}}                       |
| `queries.path.group.update`         | Group {{group}}                                          |
| `queries.path.groupUnknown.*`       | Without the group. Update: Group not known               |
| `queries.path.decision.blocked`     | Blocked                                                  |
| `queries.path.decision.cache`       | Answered from the cache                                  |
| `queries.path.decision.stale`       | Answered from the cache, past its time to live           |
| `queries.path.decision.forwarded`   | Forwarded to an upstream server                          |
| `queries.path.decision.recursed`    | Resolved                                                 |
| `queries.path.decision.local`       | Answered from a local zone                               |
| `queries.path.decision.synthesized` | Made by this server                                      |
| `queries.path.decision.update`      | Dynamic update                                           |
| `queries.path.decision.other`       | Source {{source}}                                        |
| `queries.path.upstream`             | Upstream {{upstream}}                                    |
| `queries.path.origin.source`        | A rule on a list                                         |
| `queries.path.origin.baseline`      | A rule of `blocking.toml`                                |
| `queries.path.origin.group`         | A rule of the group                                      |
| `queries.path.origin.regex`         | A pattern rule                                           |
| `queries.path.origin.canary`        | The Firefox canary name                                  |
| `queries.path.origin.private-relay` | A Private Relay name                                     |
| `queries.path.origin.other`         | Origin {{origin}}                                        |
| `queries.path.rule`                 | Rule {{rule}}                                            |
| `queries.path.list`                 | List {{list}}                                            |
| `queries.path.blockName`            | Matched name {{name}}                                    |
| `queries.path.chain`                | Alias chain {{chain}}                                    |
| `queries.path.answer`               | {{code}}, {{count}} records, in {{elapsed}}              |
| `queries.path.answer_one`           | {{code}}, {{count}} record, in {{elapsed}}               |
| `queries.path.extendedError`        | Extended error {{code}}: {{name}}                        |
| `queries.path.extendedErrorUnknown` | Extended error {{code}}                                  |

## Tasks

- [x] Write `readQueries` and `readDevices`, with their tests.
- [x] Write the probes of the waiting filters, with their tests.
- [x] Write `resultOf`, `typeName`, `rcodeName` and the device label, with their tests.
- [x] Write the paging rule and `mergeNewRows`, with their tests. Append the ADR for the paging
      rule with its overlap of one millisecond.
- [x] Write `pathOf`, with its tests.
- [x] Write the page and its filters. Write `manual/query-log.md`.
- [x] Write the virtual table, "Load older queries" and the line of new rows.
- [x] Write the path panel and the layout on a phone.
- [x] Clear the names or the devices of every row, with a question first.
- [x] Put the device filter and the poll bar on one row, at the request of the maintainer.
- [x] Show the path in a sheet at the right, from top to bottom, with a label on each fact and
      each stop, and a plain description of the record type and the response code, at the request
      of the maintainer.
- [x] Add "Allow this name" to a blocked row of the path panel, and "Block this name" to the
      other rows, with the name dialog of the Rules page moved to the core, at the request of the
      maintainer.
- [x] The headers "Time" and "Time taken" of the query log sort on the server: a click sends
      `sort=time|duration` and `order=desc|asc`, the URL keeps them (`?sort=duration&order=desc`),
      a change of sort drops the held cursor and loads the first page, `before` loads the next page
      in that order, and under a sort other than newest first the poll shows a count of new rows
      instead of merging them. Other headers do not sort. (needs server 10.06 sort)

## Testing

- `tests/lib/api/queries.test.ts` and `devices.test.ts`: the parameters sent, and the problem of
  a 400 and of a 503. The body and the forgery token of `clearColumn`.
- `tests/features/query-log/clear.test.ts`: the words of each column, the toast with and without newer
  rows, and when the page reads the rows again.
- `tests/lib/polling/log-filters.test.ts`: each probe answers "waiting" for the fixture, and "ready"
  for a copy of the fixture with its parameter added. The filters of the query string, `logSpan`
  and `logHref`.
- `tests/features/query-log/address.test.ts`: `isAddress` with IPv4, IPv6 and text that is not one
  address.
- `tests/lib/query-rows.test.ts`: each row of the result table, the names of known and unknown
  numbers, and a row that a privacy setting cleared.
- `tests/features/query-log/paging.test.ts`: the first page and the poll send no `to`. `olderPage` keeps
  the oldest millisecond inside and skips the known rows. `mergeNewRows` at the top, further
  down, and with a full page.
- `tests/features/query-log/log.test.ts`: the first page, the poll at the top, further down and with a
  full page, the older read inside the range, and an answer that no longer fits. The rows that the
  range no longer holds, and `pollPlan`.
- Sort: `tests/lib/polling/log-filters.test.ts` reads and writes `?sort=` and `?order=`, and
  `nextSort`. `tests/features/query-log/paging.test.ts` and `tests/lib/api/queries.test.ts` check
  the words of the request. `log.test.ts` checks the cursor pages and the count of the poll.
  `reads.test.ts` checks that a change of sort reads a first page with no `before`, and the poll
  under a sort.
- `tests/features/query-log/reads.test.ts`: the older rows stay after a poll. A poll with no row
  joins the read of the first page, a failed poll keeps the rows, and a full table stops the poll.
  A poll that answers after a reset changes nothing and stops no read. "Load older queries" with
  no older read marks the log complete. "Show the newest" replaces the rows, and its late answer
  after a clear keeps the rows of the reset. A clear reads the
  first page again, and a refusal or a clear of an old session reads nothing.
- `tests/lib/virtual.test.ts`: the heights of the spacer rows, with and without the header.
- `tests/features/query-log/path.test.ts`: a blocked, a cached, a forwarded, a recursed and a local row,
  a row with `upstream`, the group from the devices, and a relayed query. The description of a
  response code under the answer, and the keys of `typeInfoKey` and `rcodeInfoKey`.
- `tests/features/query-log/words.test.ts`: each description of a record type and a response code
  has a text, and each text is one that the panel can give.
- `tests/lib/format.test.ts`: `formatAgo` in each unit, and a time after now.
- `tests/features/query-log/rule-add.test.ts`: which row offers which button, the names of the
  dialog, the body and the tag of the save, the key after a save with no answer, and the step
  after each outcome. `tests/lib/blocking/names.test.ts`: the entry of the name dialog.
- By hand: load 10,000 rows from a stub, and check that the scroll stays smooth. Check the page at
  360 px and wide, in both themes. With the keyboard, Tab reaches the rows, Enter opens the
  panel, and Escape closes it. Check the loading, empty, error and paused states.
- Check in Chrome on 2026-10-18 (task 24 of the plan): headless Chrome read a fresh
  Tadoru of its own (DNS on port 5399, metrics off, one block rule, the accounts `admin`,
  `keeper` as `operator` and `watcher` as `viewer`, queries sent with `dig`). `pnpm serve:csp`
  served `out/` with the policy and sent `/api` to the server through `TADORU_API_URL`. The
  screenshots are in `screens24/` of the scratch folder of the run, with names that start with
  `c24-`. The browser console showed no violation of the policy and no error.
  - At 1280 px and 360 px, in light and dark: the rows show, the phone rows have two lines, and
    the page does not scroll to the side.
  - Loading: with `/api/queries` held for 8 seconds, the table shows gray rows.
  - Error: a 503 shows the words of the server and "Try again".
  - Empty: the device 10.9.9.9 gives "No queries in this time range."
  - Paused: see `01-polling.md`.
- Check in Chrome on 2026-10-24 (the one row of the device filter and the poll bar): headless
  Chrome read a scratch Tadoru. At 1280 px and 360 px, in light and dark, the row holds the
  filter at the left and the poll bar at the right, and at 360 px the poll bar wraps under the
  chips with no sideways scroll. A typed address that is not applied stays across a change of
  the range, the tab order is as before, and an address that does not parse shows its error
  with no poll bar. The screenshots are in `console-querylog-shots/` of the scratch folder.
