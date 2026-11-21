# Server Log

The Server log page (`/logs/`) of the Monitor group shows the recent lines of the server log, by
level and by time. It reads `GET /api/logs` of server feature 11.04. Task 8b2 of
`11-console-parity/04-logs-and-stats.md` of the server added the route, in commit 3c658871b. The
page polls while the tab is visible (ADR-009). The server filters the lines, and the console never
filters them in the browser (ADR-015.2). ADR-073 records how the page pages and polls. "Decisions"
at the end of this file gives what the maintainer decided about the design.

## What

The page is a table of the lines that the server keeps in memory, newest first. The user picks a
level, such as Warning, and a time range, such as the last hour. The server gives the lines of
that level and of each more serious level, in that range. The table shows one page of lines at a
time, with "Newer" and "Older" as the query log has. While the user reads the top of the newest
page, new lines come on top. Elsewhere, a line counts the new lines and offers to show them. Only
an operator and an administrator can read the page. A line can name an account, the address of a
device and the path of a file. The page writes nothing.

## Why

An operator needs the server log to learn why the server refused a change, or why a list did not
load. Today that takes a shell on the machine and `journalctl` or the output of the container. A
server that a person starts by hand keeps no log past its terminal. With this page, the operator
reads the lines in the console, next to the page that the problem concerns.

## Routes

| Route           | Role            | What the page does with the answer                                  |
| --------------- | --------------- | ------------------------------------------------------------------- |
| `GET /api/logs` | Operator, admin | Fills the table, the line of new lines and the notes about the ring |

`GET /api/logs` reads the ring of the server. The ring is the set of recent lines in memory: the
last 10,000 lines, or 4 MiB of them, from the last start. A restart empties it. The generated
function is `logs` of `lib/api/gen/sdk.gen.ts`, with the types `LogsData`, `LogPage`, `LogLine`
and `LogLevel`. `pnpm api:types` writes them from main a076befee or later.

The query parameters of today:

- `level`: the quietest level to give, `error`, `warn`, `info`, `debug` or `trace`. `warn` gives
  the warnings and the errors. `info` by default.
- `since` and `until`: the oldest and the newest time to give, in seconds since 1970. `until`
  leaves its own second out.
- `before`: a cursor. The answer holds the lines older than it, newest first. It reads a page of
  the past.
- `after`: a cursor. The answer holds the lines newer than it, oldest first. It reads a poll.
- `limit`: the most lines of a page, 1 to 1000, and 200 by default. A page also stops at the
  first line that takes its JSON to 1 MiB or past it, and holds that line.

The route takes no other filter, and no later task of server feature 11.04 adds one. Tasks 9 to
19 add the log file and the settings of the Logging and clock tab. Task 12 changes the text of a
line with `log_local_time`, and task 13 lets `log_resolution_errors` drop the lines about one
failed resolution. Neither changes a parameter. So the page offers a level and a time range
(ADR-007). A filter by text and a filter by source, the part of the server that wrote the line,
wait for the server. `docs/99-reference/server-requests.md` has their row.

The answer `LogPage`:

- `lines`: each `LogLine` has `seq`, `at_ms`, `level`, `target` and `line`. `line` is the line as
  the log wrote it, in the form of `log_format`: text, or a JSON object. It has no line end at
  its end, but it can hold one inside. A line longer than 64 KiB is its first 64 KiB, with the
  mark `[cut at 64 KiB]`. `seq` grows by one with each line of one run of the server, from 1.
- `older`: the cursor of the oldest line of the page, where older lines match. Absent where none
  does.
- `newer`: the cursor to send in `after` at the next poll. A read with no cursor gives the newest
  line of the ring, and none where the ring is empty.
- `more_newer`: for `after`, more new lines match than the page holds.
- `reset`: the cursor was of another run of the server. The page then holds the newest lines.
- `gap`: for `after`, the lines that left the ring between the cursor and its oldest line.
- `lost`: the lines that never reached the ring since the start.
- `oldest_at_ms`: the time of the oldest line of the ring. Absent where the ring is empty.
- `stopped`: the thread of the log ended in a panic, so no new line comes until a restart.

The refusals:

- 400: a parameter that does not read. The console sends only what it built, so a 400 is a fault,
  and it shows as any other problem.
- 401 ends the session, as on every page. 403: a viewer. The sidebar does not show the page to a
  viewer, so a 403 comes only from an old tab whose role changed.
- 429 `logs-busy`, with `Retry-After: 1`: two reads of the log run already, for the whole server.
  A 429 of the guard has another type.
- 500: the read failed. 503 `logs-unavailable`: the server keeps no ring, or the connection cannot
  watch the delivery of a page. 503 `accounts-busy`: the read of the accounts did not end in time.

The types are `/problems/logs-busy` and `/problems/logs-unavailable`. The server builds this
console from `console/` (ADR-071), so the route is always there, and the page needs no probe of
the OpenAPI document.

The server keeps a page for 30 seconds from its build (decisions 473, 474 and 521 of the
server). A page that the client does not take in that time loses its bytes, and the connection
closes. The console then gets `console/network`, and the next poll or "Try again" reads again. A
smaller page size does not make the worst page smaller: a page stops at 1 MiB of JSON and one more
line, about 1.38 MiB.

An operator can learn the names of accounts from the lines, such as from the line of a failed
login. `manual/accounts.md` of the server says so (decision 527). A failed login names a name only
where an account has it. The manual page of this page says so too.

## Design

### The layout

From top to bottom, the page holds these parts:

- The title and its intro, and the time range.
- One row with the level and the poll bar, and the line about the log level under it.
- The notes, the line of new lines, the lines, and the pager.

The row of the level wraps, so on a narrow screen the poll bar goes under the level, as on the
query log.

```
+------------------------------------------------------------------------------------------+
| Server log                                                                               |
| The recent lines of the log of this server, newest first, from its last start.           |
| [Last 15 minutes] [Last hour] [Last 24 hours] [Everything]                                |
| Level                                                                                    |
| [Info          v]  Info and the more serious levels.                                     |
|                       (Read now) Next read in 12 s  Read at 10:02:11  [Pause]            |
| The server keeps only the lines that its log writes. ...   Log level on This node         |
| 3 new lines. Show the newest                                                             |
| Time (i)  Level (i)  Line                                                                |
| 10:02:03  Warning    2026-11-12T09:02:03.120Z  WARN tadoru::lists: a list did not load   |
|                      from https://lists.example: the server answered 404                 |
| 10:01:58  Info       2026-11-12T09:01:58.004Z  INFO tadoru::api: a login failed ...      |
| ...                                                                                      |
| Lines per page [200 v]                            [Back to newest] [< Newer] [Older >]   |
+------------------------------------------------------------------------------------------+
```

The page stays quiet. The bold element of the console is the path of one answer, and this page
has none. The one mark is the level word of each row, in the state color of its level. The text of
the lines is in Atkinson Hyperlegible Mono, so `l`, `1` and `I` never look alike in a path or a
name.

### The address

- `?level=` is `error`, `warn`, `info` (the default), `debug` or `trace`. Another value gives
  `info`. `serverLogHref` leaves `info` out.
- `?range=` is `15m`, `1h`, `24h` or `all` (the default). Another value gives `all`. The ring holds
  10,000 lines at most, so "Everything" is the newest page of the ring, and opens fast.
- `?size=` is `100`, `200` (the default) or `500`. Another value gives `200`. The server gives 200
  by default.
- A new level, range or size mounts a new panel, so the walk and the pause start again, as on the
  query log. The page has no draft, so `lib/leave-guard.ts` does not change.
- The rules of the address are in the core, in `lib/polling/server-log-filters.ts`, beside
  `log-filters.ts` of the query log. `RangeControl` of the core links to each range, so its type
  names the target of this page. The core never names a type of a feature (ADR-048).
- That file holds `serverLogSearch`, `parseServerLog` and `serverLogHref`. It also holds the types
  `ServerLogLevel`, `ServerLogRange`, `ServerLogSize` and `ServerLogFilters`. The lists are
  `SERVER_LOG_LEVELS`, `SERVER_LOG_RANGES`, `SERVER_LOG_RANGE_MS` and `SERVER_LOG_SIZES`.
- `validateSearch: serverLogSearch` reads the three keys in `app/router.tsx`.

### The filters

- The time range is `RangeControl` of `components/polling/range-control.tsx`, with "Last 15
  minutes", "Last hour", "Last 24 hours" and "Everything". Its type of target gains
  `ReturnType<typeof serverLogHref>`.
- A range sends `since`: the clock of the browser at the read, less the range, in whole seconds,
  rounded down. "Everything" sends no `since`. The page never sends `until`, so the server reads up
  to its own clock. A browser clock behind the server then does not hide the newest lines.
- The level is a native select (`components/ui/native-select.tsx`) with the label "Level" and the
  five levels, from Error to Trace. A pick applies at once. The text beside it says what it gives,
  such as "Info and the more serious levels.". "Error" says "Errors only.", and "Trace" says "Every
  level.".
- Under the row, one line says that the server keeps only what its log writes: "The server keeps
  only the lines that its log writes. The setting Log level of This node sets them, unless the
  environment variable TADORU_LOG sets them.", with the link "Log level on This node". The link
  opens `/settings/node/` at the setting `log_level` (ADR-064). The page does not read the value
  of the setting, because `TADORU_LOG` wins where it is set, and the console cannot see it.
- The console never filters the loaded lines in the browser (ADR-015.2). The browser's own find
  searches the page that shows, folded parts included ("The table").

### The table

- Columns: Time, Level and Line. A real `<table>` with `table-fixed`, the text size of the query
  log, and no virtual rows: a page holds 500 lines at most, and a line of text wraps, so the height
  of a row is not fixed. Each row has the key of its `seq`. The walk holds lines of one run of the
  server only (ADR-073.4), so two rows of one page never share a key.
- Time: `lineTime(at_ms, range)` in `features/server-log/lines.ts`, in the zone of the browser.
  "Last 15 minutes" and "Last hour" give `10:02:03`. "Last 24 hours" and "Everything" give
  `11-12 10:02:03`, because the ring can hold lines of more than one day. The full date and time,
  with the milliseconds, are on hover. Tabular figures. The head "Time" is a tip (`CodeTip`):
  "The time in the time zone of this browser. The line shows the time as the log wrote it, which
  can be UTC."
- Level: the word of the level. Error is `crimson`, and Warning is `ochre`. Info is
  `foreground`, and Debug and Trace are `muted-foreground`. The word carries the level, so the
  color is never alone. The head "Level" opens a popup of help (`LevelTip`): it lists each level
  with its plain description. A tap, a click, Enter or Space opens it, and a resting pointer opens
  nothing, as for every popup of help (decision 536).
- Line: the line as the server gives it, in the mono face, with `whitespace-pre-wrap` and
  `[overflow-wrap:anywhere]`, so a long path or address breaks inside the cell. The cell is
  `dir="ltr"`. React writes it as text, never as HTML. The console never reads the line, because
  its form can be text or JSON, and the time in it can be UTC or local. So the time and the level
  show twice: once as the console writes them, and once as the log wrote them.
- The fold: a line of more than 600 characters, or of more than 5 lines inside, shows its first
  600 characters or its first 5 lines, whichever is shorter. The cut of 600 characters goes back
  to the last space, so no word is split. Where the part has no space, the cut stays at 600.
  `foldOf(line)` gives the two parts. The button "Show the whole line" under the line unfolds
  it, and turns into "Show less".
- Where the browser knows `hidden="until-found"` (it has `onbeforematch`), the rest is in the DOM
  with it, so the find of the browser still finds it, and a find that opens it unfolds the row
  (the event `beforematch`). The rest is a block while it is folded, because the browser hides
  content of `until-found` only in a box that is not inline. A layout effect sets the attribute
  before the browser paints. Elsewhere, such as in an older Safari, the rest has a plain `hidden`
  and no block, and a find does not reach it (SL4-A-001).
- The rows that the user unfolded are a set of `seq` in the state of the panel. A new read of the
  same page keeps the set: a poll, and "Show the newest" or "Back to newest" while the newest page
  shows. A move of the walk, a new run of the server and a new panel empty it (`keepsFolds`). The
  key of a row holds the count of the runs that the panel saw. So a row of a new run never
  reuses the row of an old line with the same `seq` (SL4-A-002).
- A row of one short line is 36 px high. The scroll box has the largest height of 70% of the
  screen, and `overflow-anchor: none`, as the query log has, so the browser never moves the view
  for new lines above it.
- On a phone, the head row hides, and each row has two lines: the time and the level on top, and
  the line under them, at the full width of the row. Each of the three values has its label
  (`PhoneLabel`): "Time", with the tip of the head "Time", "Level" and "Line". The phone table has
  no head row, so the labels are not hidden from a screen reader. The word of the level is a
  `CodeTip` with the plain description of its level, because a phone has no head "Level".
- The region of the rows has the label "Lines of the server log" and `tabIndex={-1}`, so the focus
  can go to it after a move of the pager.

### Pages

The pages follow ADR-053 of the query log, with one sort, newest first (ADR-073.1).

- The walk is the list of the cursors of the older pages, from the page under the newest one to
  the page that shows. "Older" adds the `older` of the page that shows, "Newer" takes the last
  cursor off, and "Back to newest" empties it. The walk is in the state of the panel, not in the
  address, because a cursor of a restart reads as the newest page.
- "Older" from the newest page first stops a read of the newest page in flight (`leaveNewest`,
  with `cancelQueries`), as the query log does. So the newest page keeps the copy whose `older`
  the walk took, and no line falls between the newest page and the older one.
- Each page is a query under `["logs", { level, range, size, before }]`, with `before: null` for
  the newest page. `lib/api/keys.ts` gains `logs: ["logs"]` and `logPage(filters)`, as `queries`
  and `queryPage`, and the family `["logs"]` of the kind `pages`. No change of the console marks
  it. A rollback resets it, as it resets each family of pages (ADR-046). Only the newest page and
  the page that shows are enabled. A page with a cursor has `staleTime: Infinity`, because the
  lines older than a cursor do not change while the ring holds them.
- A page with a cursor whose answer has `reset` is not a page of the walk: the server gave the
  newest lines of a new run. The panel then ends the walk, and removes the pages with a cursor from
  the cache with no read. It reads the newest page again, and shows the note of a restart
  (`afterReset` in `features/server-log/lines.ts`, ADR-073.4). So no line of the new run shows as
  an older page under lines of the old run.
- The pager is the pager of the query log, under the table, in a `<nav>` with the label "Pages of
  the server log". "Lines per page" is at the left, and "Back to newest", "Newer" and "Older" are
  at the right. The rules of off buttons, of the focus and of the scroll are those of the query
  log.
- The page does not use `gap`. A poll at the top reads the newest page again, and does not add the
  new lines to the page that shows. So no line is missing between two pages that the console
  shows. A line that left the ring is gone from every page.

### New lines

Only the newest page takes new lines, and only while the reader sees its top: less than half a
row is above the view.

- At the top of the newest page, the poll reads that page again through its query. New lines come
  on top, and the lines past the size go to the next page, where "Older" finds them.
- Anywhere else the lines do not move, and the poll counts the new lines (ADR-073.2). The first
  count sends the `newer` of the newest page in `after`. Each next count sends the `newer` of the
  count before, so the counts add up. Each count sends `limit` of the size less the count so far.
  The count lives in the state of the newest page, so it starts again at 0 each time that page
  reads.
- A count that the bound of 1 MiB cut has `more_newer` and fewer lines than its `limit`. The next
  poll goes on from its `newer`. When the count reaches the size of a page, the next poll is a
  probe: it asks for one line after the cursor, and adds nothing to the count. A line back says
  that more lines wait, and the poll then reads nothing until the newest page reads again. With no
  line back, the next poll probes again.
- A line above the table counts them: "3 new lines. Show the newest". Where the last count had
  `more_newer` and the count reached the size, it says "More than 200 new lines. Show the newest".
  The line is one button. It sends the walk to the newest page, reads that page again, and scrolls
  the box to its top.
- The newest page of an empty ring has no `newer`. The poll then reads the newest page again,
  wherever the reader is.
- `pollPlan(newest, filters, place, now)` in `features/server-log/lines.ts` gives `first`,
  `count` or `wait`, as the plan of the query log does. `applyCount(page, step, answer)` adds a
  count to the newest page. A count that started before a new read of that page no longer fits,
  so it changes nothing.
  `pollServerLog` of `features/server-log/reads.ts` runs the plan.

### The notes

Each note is one line of body text above the table. The notes of `lost` and `stopped` come from
the newest page wherever the reader is. Each count carries the largest `lost` and a `stopped` of
its answer into the newest page (SL4-A-007). The line of new lines is a button in a live region
that stays in the page. So a screen reader hears the first count too.

- `lost` above 0: an `ochre` line, "12 lines of the log never reached the recent lines since the
  server started. Standard output or the log file can still hold some of them." The server counts
  four causes there, and a line names none of them.
- `stopped`: a `crimson` line, "The log of the server stopped after a fault, so no new line comes
  until the server restarts." The poll goes on, because the route still answers.
- A restart: "The server started again, so the lines from before its start are gone." It shows
  until the panel mounts again. Three cases give it:
  - A count whose answer has `reset`: the walk goes to the newest page, as "Pages" says.
  - A page with a cursor whose answer has `reset` ("Pages").
  - A new read of the newest page whose newest `seq` is below the newest `seq` that the page held
    before. In one run a `seq` only grows, so a lower one is a new run.
    `restartedAt(before, after)` in `features/server-log/lines.ts` gives it. Each new read of the
    newest page checks it: the poll at the top gives `newRun`, and `readNewest` of "Back to
    newest" and "Show the newest" gives true (SL3B-A-001). `pollOutcome` of `lines.ts` says what
    the panel does with a poll. A new run that
    already passed the old `seq` gives no note, and its new lines show on top as any others. A
    new newest page with no line gives no note either. An example is a new run that wrote no line
    at the level of Error or Warning yet. The console reads a cursor as opaque, so it cannot tell
    that run from the old one.
- The last page, with no `older`: a line under the last row. Where the range starts before
  `oldest_at_ms`, or is "Everything", it says "No older lines. The oldest line that the server
  keeps is from 11-12 08:14:09.". So the user knows that the ring, and not the range, ends the
  list. Else it says "No older lines in this time range."

### The states

- Loading: gray rows take the place of the table, and the pager stays under them.
- Empty newest page, with `oldest_at_ms`: "No lines of this level in this time range.", and under
  it "A quieter level can show more lines, where the log writes them.". Trace gives the first line
  alone.
- Empty ring, with no `oldest_at_ms`: "The server has no recent lines yet."
- Empty older page with no `older`: under "Everything", "The server no longer keeps these
  lines.", because the ring dropped them after the cursor was read. Under a range, "No older lines
  in this time range.", because the range starts later at each read. "Back to newest" stays in
  the pager.
- 429 `logs-busy`: the read tries once more after one second. The retry of the query checks the
  type first, `isLogsBusy(problem) && busyRetryMs(problem, failures) !== null`, as Search lists
  does, because `busyRetryMs` of `lib/busy-retry.ts` reads any 429. A second one shows "The server
  already runs two reads of its log. Try again in a moment.", with "Try again". A 429 of the guard
  shows at once.
- 503 `logs-unavailable`: "The server cannot give its recent lines now. Read its log on the
  machine, such as with journalctl.", the words of the server, and "Try again".
- Any other problem: `Failure`, with the words of the server and "Try again".
- A failed poll keeps the lines, and the poll bar names the problem (`01-polling.md`).
- A viewer who opens `/logs/` sees `EmptyPage` with "Only an operator or an administrator can read
  the server log.", as the Accounts page does for a user who is not an administrator. The page
  reads nothing then.

### The sidebar

- Monitor gets "Server log" after Cache, with `roles: ["operator", "admin"]` in
  `lib/navigation.ts`. So a viewer sees no item. The search box of the shell offers the page to
  an operator and an administrator alone (`canOpen`).
- Its icon is `RiTerminalBoxLine` in `components/nav/page-icons.ts`.
- The row of the page moves from "Not in the map yet" to the sidebar table of `05-page-map.md`.

### The code

- `lib/api/logs.ts`: `readLogs(ask, signal?, send?)` with `call` and the generated `logs`. It
  leaves out each parameter that the caller does not give.
- `lib/polling/server-log-filters.ts`: the rules of the address ("The address").
- `features/server-log/lines.ts`: `logRead(filters, before, now)` gives the query of one page.
  `levelWord(level)` gives the key and the color of a level. The file also holds these rules:
  `firstPage(answer)`, `pageParts(page, newest, range)`, `lastLine(page, range, now)`, `lineTime`,
  `foldOf`, `foldTo`, `freshLine`, `pollPlan`, `applyCount`, `afterReset`, `restartedAt`,
  `pollOutcome` and `shownPollProblem`. `pagerOf` gives the moves of the pager from the walk and
  the page that shows.
- `features/server-log/reads.ts`: `pageQuery`, `pollServerLog`, `readNewest`,
  `restartServerLog`, `leaveNewest`, `shownProblem`, `emptyText`, and `isLogsBusy`, which reads
  the type of a 429.
- `features/server-log/page.tsx`: the page, its panel and its states. `table.tsx`: the rows,
  `LevelTip` and the fold. `filters.tsx`: the level, the range and the place of the poll bar.
- `eslint.config.mjs` gains `server-log` in `FEATURES`, so the rules of ADR-048 hold the folder.
- The walk and the pager go to the core first, so this feature imports no other feature
  (ADR-048): `Walk`, `NEWEST`, `olderWalk` and `newerWalk` move from
  `features/query-log/paging.ts` to `lib/page-walk.ts`, and `Pager` moves from
  `features/query-log/pager.tsx` to `components/tables/pager.tsx`. The pager takes the label of
  its `<nav>`, the label of its select and its sizes. Its buttons take the keys `pages.newest`,
  `pages.newer`, `pages.older`, `pages.first`, `pages.previous` and `pages.next`, which the keys
  `queries.pages.*` of these words become.

### Words on the screen

| Key                         | Text                                                                                                                                                     |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nav.serverLog`             | Server log                                                                                                                                               |
| `serverLog.title`           | Server log                                                                                                                                               |
| `serverLog.intro`           | The recent lines of the log of this server, newest first, from its last start.                                                                           |
| `serverLog.closed`          | Only an operator or an administrator can read the server log.                                                                                            |
| `serverLog.range.label`     | Time range                                                                                                                                               |
| `serverLog.range.15m`       | Last 15 minutes                                                                                                                                          |
| `serverLog.range.1h`        | Last hour                                                                                                                                                |
| `serverLog.range.24h`       | Last 24 hours                                                                                                                                            |
| `serverLog.range.all`       | Everything                                                                                                                                               |
| `serverLog.level.label`     | Level                                                                                                                                                    |
| `serverLog.level.error`     | Error                                                                                                                                                    |
| `serverLog.level.warn`      | Warning                                                                                                                                                  |
| `serverLog.level.info`      | Info                                                                                                                                                     |
| `serverLog.level.debug`     | Debug                                                                                                                                                    |
| `serverLog.level.trace`     | Trace                                                                                                                                                    |
| `serverLog.gives.error`     | Errors only.                                                                                                                                             |
| `serverLog.gives.warn`      | Warning and the more serious levels.                                                                                                                     |
| `serverLog.gives.info`      | Info and the more serious levels.                                                                                                                        |
| `serverLog.gives.debug`     | Debug and the more serious levels.                                                                                                                       |
| `serverLog.gives.trace`     | Every level.                                                                                                                                             |
| `serverLog.levelInfo.error` | A part of the server failed, and needs a look.                                                                                                           |
| `serverLog.levelInfo.warn`  | Something is wrong, and the server goes on.                                                                                                              |
| `serverLog.levelInfo.info`  | A normal event, such as a start, a change or a failed login.                                                                                             |
| `serverLog.levelInfo.debug` | Detail that helps to find a fault.                                                                                                                       |
| `serverLog.levelInfo.trace` | Each step of the server, with each query.                                                                                                                |
| `serverLog.levelTip`        | What each level means                                                                                                                                    |
| `serverLog.timeInfo`        | The time in the time zone of this browser. The line shows the time as the log wrote it, which can be UTC.                                                |
| `serverLog.kept`            | The server keeps only the lines that its log writes. The setting Log level of This node sets them, unless the environment variable TADORU_LOG sets them. |
| `serverLog.keptLink`        | Log level on This node                                                                                                                                   |
| `serverLog.column.time`     | Time                                                                                                                                                     |
| `serverLog.column.level`    | Level                                                                                                                                                    |
| `serverLog.column.line`     | Line                                                                                                                                                     |
| `serverLog.rows`            | Lines of the server log                                                                                                                                  |
| `serverLog.whole`           | Show the whole line                                                                                                                                      |
| `serverLog.less`            | Show less                                                                                                                                                |
| `serverLog.newLines`        | {{count}} new lines. Show the newest                                                                                                                     |
| `serverLog.newLines_one`    | {{count}} new line. Show the newest                                                                                                                      |
| `serverLog.newMore`         | More than {{size}} new lines. Show the newest                                                                                                            |
| `serverLog.lost`            | {{count}} lines of the log never reached the recent lines since the server started. Standard output or the log file can still hold some of them.         |
| `serverLog.lost_one`        | {{count}} line of the log never reached the recent lines since the server started. Standard output or the log file can still hold it.                    |
| `serverLog.stopped`         | The log of the server stopped after a fault, so no new line comes until the server restarts.                                                             |
| `serverLog.restarted`       | The server started again, so the lines from before its start are gone.                                                                                   |
| `serverLog.end`             | No older lines. The oldest line that the server keeps is from {{time}}.                                                                                  |
| `serverLog.endRange`        | No older lines in this time range.                                                                                                                       |
| `serverLog.empty`           | No lines of this level in this time range.                                                                                                               |
| `serverLog.emptyQuieter`    | A quieter level can show more lines, where the log writes them.                                                                                          |
| `serverLog.none`            | The server has no recent lines yet.                                                                                                                      |
| `serverLog.gone`            | The server no longer keeps these lines.                                                                                                                  |
| `serverLog.busy`            | The server already runs two reads of its log. Try again in a moment.                                                                                     |
| `serverLog.unavailable`     | The server cannot give its recent lines now. Read its log on the machine, such as with journalctl.                                                       |
| `serverLog.pages.label`     | Pages of the server log                                                                                                                                  |
| `serverLog.pages.size`      | Lines per page                                                                                                                                           |

The words of the pager, of the poll bar and of "Try again" are the shared keys `pages.*`, `poll.*`
and `feedback.tryAgain`. The manual names each control by these words.

## Tasks

- [x] 1. Move the walk and the pager of the query log to the core (ADR-048.3). `Walk`, `NEWEST`,
      `olderWalk` and `newerWalk` go to `lib/page-walk.ts`. `Pager` goes to
      `components/tables/pager.tsx`. It takes the label of its `<nav>`, the label of its select
      and its sizes. Six keys of `queries.pages.*` become `pages.*`, with the same words: `newest`,
      `newer`, `older`, `first`, `previous` and `next`. The change goes into `common.json` and the
      words table of `02-monitor/03-query-log.md`. `BUILT` of
      `tests/features/query-log/words.test.ts` gains `pages.`, so the words test still holds them.
      The tests move with the code, and the query log does not change. A `refactor` commit. About
      150 lines.
- [x] 2. Regenerate `lib/api/gen/` and `tests/fixtures/openapi.json` with `pnpm api:types` from a
      server of main a076befee or later. Write `lib/api/logs.ts` with `readLogs`. Add the keys
      `logs` and `logPage` with their family to `lib/api/keys.ts`. Write
      `lib/polling/server-log-filters.ts` and the pure rules of `features/server-log/lines.ts`.
      Write `pageQuery` and `pollServerLog` in `features/server-log/reads.ts`. Add `server-log` to
      `FEATURES` of `eslint.config.mjs`. Add the words of the table to
      `i18n/locales/en/common.json`, with the words test. No entry point. About 400 lines.
- [x] 3a. Build the page with its newest page. Add the route `/logs/` in `app/router.tsx` with
      `validateSearch`. Add the item and its roles in `lib/navigation.ts`, its icon, and the row in
      the sidebar table of `05-page-map.md`. Add the target of the page to `RangeControl`. Build
      the filters, the line about the log level, the table, the page for a viewer, and each state
      of the newest page. Write `manual/server-log.md`, add it to `manual/README.md`, and add the
      page to the table of `manual/the-console.md`. The manual says that a line can name an
      account, the address of a device and the path of a file. Remove the row "The recent lines
      of the server log, by level and by time (11.04)" from `server-requests.md`. About 350
      lines.
- [x] 3b. Build the pager and the walk, with the side of `reset` on a page with a cursor:
      `afterReset` ends the walk, removes the pages with a cursor with no read, and reads the
      newest page again. "Older" from the newest page calls `leaveNewest` first. Build the poll at
      the top of the newest page and the note of a restart. A restart shows from the `reset` of a
      count, and from each new read of the newest page that `restartedAt` finds. Add the pages
      and the note to `manual/server-log.md`. The manual names the restarts that give no note.
      About 300 lines. Task 3 was about 650 lines, so it is two steps.
- [x] 4. Build the count of new lines away from the top, and the line of new lines. Build the
      notes of `lost` and `stopped`, the last line with `oldest_at_ms`, and the fold of a long
      line. Update `manual/server-log.md`. Remove the row "The cursors of the server log" from
      `server-requests.md`, because its notes of `lost` and `stopped` land here. Tick the exit
      criterion of `00-phase.md`. About 300 lines.

## Testing

- `tests/lib/page-walk.test.ts` and the tests of the pager: the tests that move, with no change of
  what they hold. The words test of the query log still holds the keys `pages.*`.
- `tests/lib/api/logs.test.ts`: a read with no filter sends no parameter. A level, a `since`, a
  `before`, an `after` and a `limit` each go as given. `before` and `after` never go together.
- `tests/lib/polling/server-log-filters.test.ts`: `parseServerLog` gives `info`, `all` and `200`
  for an absent key and for a value that it does not know. `serverLogHref` leaves the defaults
  out, and keeps the other two keys on a change of one.
- `tests/features/server-log/lines.test.ts`:
  - At a fixed clock, `logRead` gives `since` in whole seconds, rounded down, for each range. It
    gives no `since` for "Everything", never `until`, and `limit` of the size.
  - `lineTime` for each range. `levelWord` for each level, with `crimson` for Error and `ochre` for
    Warning only.
  - `foldOf` at 599, 600 and 601 characters, at 5 and 6 lines inside, and with a character outside
    the basic plane at the cut.
  - `pageParts` gives `rows`, `empty`, `none`, `gone` and `endRange`. `gone` comes under
    "Everything" alone, and `endRange` for an empty older page under a range. `lastLine` gives
    `end` for "Everything" and for a range that starts before `oldest_at_ms`, and `endRange` for a
    range that starts after it. The empty text under Debug is the quieter level, not Debug.
  - `pollPlan` gives `first` at the top of the newest page and for an empty ring, `count`
    elsewhere, and `wait` after a full count. `applyCount` adds the lines of an answer and moves
    the cursor to its `newer`. A count that the bound of 1 MiB cut, with `more_newer` and fewer
    lines than its `limit`, goes on at the next poll. A count that started before a new read of
    the newest page changes nothing.
  - `afterReset` of an older page with `reset`: the walk is the newest page, and the restart
    shows. `restartedAt` is true for a newest `seq` below the one held, and false for a higher
    one and for a first read.
- `tests/features/server-log/reads.test.ts`: the key holds the level, the range, the size and the
  cursor. The first 429 `logs-busy` reads once more after one second. A second one gives the
  problem. A 429 of the guard gives the problem with no second read. A `reset` on a page with a
  cursor removes the pages with a cursor with no read, and reads the newest page. A `reset` on a
  count does the same.
- `tests/features/server-log/lines.test.ts` also holds `foldTo`, the set of the unfolded rows,
  `keepsFolds`, the events that fold each line again, and `freshLine`, the line of new lines. The
  tests of the console run in Node with no DOM, so the fold in the page is checked by hand in a
  browser. The plan was a test of `table.tsx`, which needs a DOM that the tests do not have.
- Checked by hand on 2026-11-12, in headless Chrome 150 over CDP against a scratch mock, with and
  without `onbeforematch`. These held:
  - An unfolded row stays unfolded after a new read of the newest page.
  - It folds again after "Older" and after "Back to newest".
  - Every row folds after a restart, where the new run has a long line at a seq that was short in
    the old run.
  - The folded part has `until-found` and a height of 0. Without `onbeforematch`, it has a plain
    `hidden` and `display: none`.
- A find of a person (Ctrl+F) in a folded part, and Safari, wait in
  `docs/99-reference/manual-tests.md`. The headless shell does not fire `beforematch` for
  `window.find`.
- `tests/features/server-log/words.test.ts`: holds `common.json` to the table above.
- `tests/lib/navigation.test.ts`: the item against the sidebar table, and `canOpen` false for a
  viewer and true for an operator and an administrator.
- By hand, against a server of main a076befee with `log_level = "debug"`:
  - Each level and each range. A failed login shows at Info. A change shows its line.
  - Pages: "Older" to the last page and its line with the oldest time, "Newer", "Back to newest",
    and each size.
  - New lines: at the top they come on top. Further down, and on an older page, the line counts
    them. More than a page of new lines stops the count.
  - A restart of the server while an older page shows, and while the top of the newest page
    shows: the newest page shows with the note.
  - Two slow reads that `curl --limit-rate` holds open: the page tries again, then shows the busy
    state.
  - As a viewer: no item in the sidebar, no result in the search box, and the closed page at
    `/logs/`.
  - A line longer than 600 characters, a line in the JSON form of `log_format = "json"`, and a
    line with line ends in it. The find of the browser finds a word in a folded part.
- Look at the page with the keyboard, in both themes, and at 360 px. Take the screenshots that
  "Change workflow" of `AGENTS.md` asks for.

## Decisions

The maintainer decided these on 2026-11-12, each with the option that this design recommended
(decision 533).

1. The table shows Time and Level in columns, and the line as the log wrote it. The head "Time"
   says that its time is in the zone of the browser.
2. The lines come newest first, as the route gives them and as the query log shows rows.
3. Every line wraps, and a long line folds with "Show the whole line", with its whole text still
   in the page for the find of the browser.
4. The page polls every 15 seconds, as ADR-009 says.
5. The time range has four presets, and no From and To pair.
6. A filter by text and a filter by source wait for the server, with a row in
   `server-requests.md`.
7. A help line with a link to the setting `log_level` says what the ring holds. The page does not
   read the value, because `TADORU_LOG` wins and the console cannot see it.
8. ADR-073 records the pages and the poll of this page, and amends ADR-046.11 and ADR-053.6.
9. The defaults are Info and Everything.
