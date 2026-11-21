# The Query Log

## What

The query log is a table of the queries that the server answered, newest first. The user filters
it by time, device, name, type, result, response code, blocking and group, moves through the
rows one page at a time, and sees new rows arrive. A click on a row opens the path of one answer:
the device, its group and policy, the decision, and the answer. The page polls with `01-polling.md`.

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

- `GET /api/queries?from&to&client&limit&before&after`: `from` is the oldest row by default, and
  with no `to` there is no upper end. Both ends are inside the range. `client` is one IP address.
  `limit` is 1,000 at most, and 1,000 by default. A bad parameter answers 400. A query log that
  does not run answers 503.
- The filters of the rows: `name_contains` finds each name that holds a text, in any case, as a
  plain substring with no wildcard. It takes 1 to 255 characters from `!` to `~`, and a bad text
  answers 400 of type `/problems/bad-request`. `name` with `subtree` is the exact match, which the console no longer sends. `qtype`, `rcode`,
  `source` and `policy` take a list with commas, and any value of the list matches. `group` is
  one group, as the row names it in `client_group`. `failure=true` finds the failed answers: a
  query, not blocked, with a code other than NOERROR and NXDOMAIN.
  `failure=false` finds every other row. Two filters match together.
- Some reads can pass over many rows that they do not give, so the server runs two of them at
  once (task 22 of server 11.04). Each one takes a place: a read with no cursor that has a filter
  other than `name` alone or `client` alone, every read sorted by duration with no `after`, every
  read with `before`, and a read with `after` that has a filter, a `from` above 0 or a `to` below
  the largest number. A read waits up to one second for a place, and then answers 429 of type
  `/problems/busy` with `Retry-After: 1`. For the console, that is a page with any filter but the
  device alone, a page sorted by duration, every older page, and a count with a filter, the
  device or a time range. The newest page with no filter or with the device alone, sorted by
  time, never waits. Its count over "Everything" with no filter and no device never waits either.
- `before` reads the next page of a walk, newest first the older rows. It holds the place that the
  walk reached and the newest row that it can give. So the same `before` gives the same rows, and
  each row comes once across the pages of one walk. `after` reads the rows written since an
  answer, a row that the server wrote late too. A cursor carries no filter.
- It answers `{ rows, dropped_in_range, before, after, caught_up, limit, sort, order, unreadable }`.
  An answer without `before` is the last page. One answer reads 65,536 rows of the log at most, so
  it can hold fewer rows than `limit`, or none, and still carry `before`.
- A row has `at` in milliseconds, and the device in `client`, `client_name` and `via`. The
  question and its answer are in `name`, `qtype`, `rcode`, `answers`, `elapsed_us`, `source`,
  `upstream`, `path` and `policy`. A blocked row adds `block_group`, `block_origin`, `block_list`,
  `block_rule`, `block_name` and `chain`. Every row has `extended_errors` and `kind`.
- A privacy setting clears `client`, `client_name`, `via` or `name`. The field is then absent.
- `path` holds each exchange that forwarding or recursion had with a server, in the order they
  started: `{ steps, left_out }`. A step holds `server`, `protocol`, `for`, `name`, `qtype`,
  `zone`, `answer`, `elapsed_us` and `queries`. `protocol` is `udp`, `tcp`, `tls`, `https`, `quic`
  or `h3`, DNS over HTTPS on HTTP/3. `answer` is `answer`, `referral`, `nodata`,
  `nxdomain`, `unusable`, `timeout`, `failed`, `lost`, or the name of a response code. `for` is
  `answer`, `lookup`, `chain` or `probe`. `zone` is absent in the forwarding mode. The log keeps the first steps: 64 at most,
  and no more than the 8192 bytes of its column. `left_out` counts the steps past either limit.
  A query that joined another query of the same question holds the path of the one resolution
  that answered both. A stale answer that went out because its refresh failed holds the path of
  that refresh. `path` is absent for an answer that no resolution sent anything for, such as one
  from the cache or a zone, and it follows `store_names`, as `upstream` does.
- `GET /api/clients` answers `{ clients: [{ name, group }], groups: [...] }`.
- `POST /api/queries/redact` takes `{ column, purge }`. `column` is `name` or `client`. The name
  clears `name`, `block_rule`, `block_name` and `chain`. The client clears `client`,
  `client_name`, `via` and `block_group`. `purge` also drops the hourly lists that the column
  feeds: the top names and top blocked names, or the top devices. The answer is
  `{ column, rows, still_carried }`. `still_carried` counts the rows that the server wrote during
  the clear and that still hold the value. A clear that takes more than 20 seconds answers 503 of
  type `/problems/still-clearing`, and the clear goes on.

These do not exist yet. Each one has a row in `docs/99-reference/server-requests.md`:

- A filter by the kind of a row, a query or a dynamic update. So "Local" holds the updates too.

## Design

### The route functions

- `readQueries({ from, to, device, nameContains, types, codes, failure, sources, policies, group,
limit }, signal?, send?)` in `lib/api/queries.ts`. It sends `device` as `client`, `nameContains`
  as `name_contains`, `types` as
  `qtype`, `codes` as `rcode`, `sources` as `source` and `policies` as `policy`, and leaves out
  each parameter that the caller does not give.
- `readDevices(signal?, send?)` in `lib/api/devices.ts`.

### The layout

From top to bottom: the title with "Clear", one row with the time range and the poll bar, the
row of the filters that have no column, the line of dropped rows, the line of new rows, the table,
and the pager. The range is at the left of its row, and the poll bar at the right, as on the
overview. Each row wraps, so on a narrow screen the poll bar goes under the range. The page does
not scroll to the side at 360 px.

```
+---------------------------------------------------------------------------------------+
| Query log                                                                     [Clear] |
| [Last hour] [Last 24 hours] [Last 7 days] [Last 30 days] [Everything]                 |
|                         (Read now) Next read in 12 s  Read at 21:40:12  [Pause]       |
| Blocking       Group                                                                  |
| [Any       v]  [Any group v]                                                          |
| 3 new queries. Show the newest                                                        |
| Time v   Device v      Name * v                 Type * v  Result v  Code v  Time taken |
| ...                                                                                   |
| Rows per page [100 v]                        [Back to newest] [< Newer] [Older >]     |
+---------------------------------------------------------------------------------------+
```

- The filters of the columns sit in the head of the table (decision 620, "The heads"). `*` is the
  dot of a filtered head.
- The poll bar belongs to the poll, and a new poll mounts for new filters and after a clear. So
  the filters keep an empty place at the end of the row of the range, and the poll puts its bar
  there with a portal. The bar of the filters does not mount again.
- The place has the height of the range, so the buttons of the poll bar line up with it.
- While the device or the name is refused, the page reads nothing, so the place stays empty.
  The table shows its head, and each error in the place of the rows.

### The filters

- `?range=` is `1h` (the default), `24h`, `7d` or `all`. Another value gives `1h`.
- `?device=` is one IP address. `isAddress(text)` in `lib/address-form.ts` checks IPv4 and IPv6
  before a read. An IPv6 address can end with an IPv4 address, but only at its end, never
  before its `::`. The device field offers the top devices of the range ("The device field").
- `?size=` is the count of rows on a page: `50`, `100` (the default) or `250`. Another value gives
  `100` ("Pages").
- `logSpan(range, now)` gives the span of the read of the top devices. The server counts whole
  hours, from the first bucket that starts at or after `from`. So `from` goes down to the start of
  its UTC hour, and the devices of the whole range count.
- `?name=` is a part of a name. `isNamePart(text)` in `lib/polling/log-filters.ts` checks it by
  the rules of the server before a read ("The name field"). An old `?subtree=` is dropped.
- `?type=` is one record type of `QUERY_TYPES` in `lib/query-rows.ts`, by its name, such as
  `AAAA`. `?result=` is one result word: `answered`, `cached`, `local`, `blocked`, `failed` or
  `stale`. `?code=` is one name of `LOG_CODES`, such as `NXDOMAIN`, and `?policy=` one of
  `applied`, `bypassed`, `disabled` and `group-off`. Another value gives any ("The choices").
  `?group=` is one group, as typed in `clients.toml`.
- The page reads the query string inside `<Suspense>`, as the login page reads `next`.
- The server filters the rows. Each read of a page and each count of new rows sends every filter
  (`pageRead` in `features/query-log/paging.ts`), so the count holds only rows that the page can
  show. The console never filters the loaded rows in the browser (ADR-015).
- `parseFilters(params)`, `logSpan` and `logHref(filters)` live in `lib/polling/log-filters.ts`.
  A change of the range, a filter or the sort keeps the size, and `logHref` leaves `100` and each
  "Any" out.
- Each filter is in the key of the panel and of each page, so a new filter mounts a new panel and
  reads the newest page of its rows.

### The heads

The maintainer chose this on 2026-11-14 (decision 620). Each filter that has a column is in the
head of that column, as the shadcn guide of the data table puts the controls of a column in its
head. `ColumnHead` and `PhoneHeads` of `features/query-log/heads.tsx` draw them.

- The head of a filter is a button with the name of the column and the arrow of a list, in the
  look of the button of a sort: gray, and in the color of the text where its filter holds a value.
  A small dot after the name marks a filtered head (`headFiltered` in
  `features/query-log/choices.ts`). The dot is `bg-foreground`, not a state color, because it
  marks no state of a query. The name of the button says it too, such as
  "Type, filtered".
- "Device", "Type", "Result" and "Code" are the combobox of shadcn in its pattern "Popup": the
  head is the trigger, and the search field is at the top of the list (`ComboboxInput` with
  `showTrigger={false}` in `ComboboxContent`). "Name" is a popover with a text field.
- "Code" is the response code, in a column of its own after Result. Each row names its code,
  such as NOERROR or NXDOMAIN, in the mono face, as "Type" names the record type. Its button says
  "Code", and its name is "Response code".
- "Time" and "Time taken" sort, and have no filter.
- A popup opens on a click, a tap, Enter or Space, never on a resting pointer. Escape closes it and
  gives the focus back to the head.
- A pick that gives new filters mounts a new panel, because the page keys its panel by the
  filters. So the head that the user used takes the focus once the new panel mounts, and the
  focus does not fall to the body (`HeadFocus` of `heads.tsx`, kept in `FilteredLog`, as `sizing`
  keeps "Rows per page"). A pick of the value that applies already moves nothing
  (`movesFilters` of `choices.ts`), and the closed list gives the focus back to its head. The
  same holds for a move between a refused and a valid text, because the refused table has the
  heads too.
- Each head holds one button, so the header cell takes its name from the name of its button, such
  as "Response code" for Code.
- The table shows its head in every state: loading, empty, failed and refused. So a filter that
  leaves no row can change again. The state fills one row under the head.
- A phone has no head, so the five filters are small outline buttons in one row over the rows,
  with the same lists, in the order of the columns. The row is a group named "Filters of the
  columns".
- Each popup is at most as wide as the screen (`max-w-(--available-width)`), so it works at
  360 px.

### The name field

- The head "Name" opens a popover with the field "Name", the placeholder "Any name", the mono
  face, the line "Shows each name that holds this text, in any case. For example, ads finds
  ads.example.com and myads.example.net." and "Apply". Enter in the field and "Apply" apply the
  text. An empty field applies "Any name". A close without "Apply" drops what the popover holds,
  and the next open shows the applied filter.
- The text is a part of a name (decision 620). Each page, each count with `after` and each page
  after "Older" sends it as `name_contains` (`pageRead`, plan finding NC-P-002), so the count holds
  only rows that the page can show. The text is in the key of the panel and of each page, so a new
  text starts a new walk, and a count of the old text that ends late fills only the old page.
- The text goes to the server as typed, without the spaces around it. The server folds the case.
- `isNamePart` takes 1 to 255 letters, digits and signs of ASCII, with no space, as the server
  does. Another text marks the field invalid, and the error "Type part of a name with no space,
  255 characters at most, such as ads. Write letters outside ASCII as the log shows them: in the
  xn-- form, or as escapes such as \195." shows in the place of the rows, as the error of the
  device does. The log writes a name with letters outside ASCII as the device sent it: in its
  `xn--` form, or with each byte outside ASCII as an escape, such as `m\195\188nchen.de.`. The
  field finds either text, and neither text finds the other.
- A 400 of type `/problems/bad-request` of a read with a text is a refusal of that text, because
  the page checks every other filter itself (`nameRefused` in `features/query-log/paging.ts`).
  Its words show under the head in the place of the rows, as a refusal of the page does, and the
  field names them with `aria-describedby`.
- A 429 of type `/problems/busy` of any page reads that page once more after one second, the
  second of `Retry-After` (`busyRetryMs` of `lib/busy-retry.ts`). A second one shows "The server is
  busy with other searches of the query log. Try again in a moment." with "Try again"
  (`shownProblem` in `features/query-log/reads.ts`). The words name no filter, because a page of
  a type, an older page and a count get the same 429. A count that gets it reads no second time.
  It shows the same words in the poll bar, keeps its count, and the next poll counts again from the
  same `after`. A 429 of the guard of the credentials has another type, and shows as it comes.
- The page does not probe for `name_contains`. The server builds and embeds its console
  (ADR-071), so the console always runs with a server that has it. Only `pnpm dev` against an older
  server reads every row for a text.

### The choices

- "Type", "Result" and "Code" are in the heads ("The heads"). "Blocking" and "Group" have no
  column, so they stay in one row under the range, each the choice box of the console
  (`ChoiceBox` of `components/forms/choice-box.tsx`, ADR-076) with its label. A box is as wide as
  its longest choice. The row wraps on a narrow screen. No native select is left in the filters.
- A pick applies at once, with no "Apply". Each list starts with "Any", and the console sends one
  value of each, though the server takes 16.
- The search field of a head finds an item by its words or by its description, in any case
  (`itemMatches` in `features/query-log/choices.ts`). So "mail" finds MX. A text marks the first
  match, so Enter picks it, as in the choice box. The search field and the line where nothing
  matches, "No choice matches.", have the words of the choice box.
- "Type" offers "Any type", then the names of `QUERY_TYPES`, in the order of the alphabet, in the
  mono face. OPT is not one, because it carries the options of a message and no device asks for
  it. Under each type, a gray line gives its plain description, such as "IPv6 address", from
  `recordTypeInfoKey`. Each offered type has one. The read sends the type by its number
  (`typeNumber` in `lib/query-rows.ts`), such as `qtype=99` for SPF, because the server does not
  know each name of the table. The address and the list keep the name.
- "Result" offers "Any result", then the words of the table: Answered, Cached, Local, Blocked,
  Failed and Stale, each with what it means under it (`RESULT_INFO_KEYS`, decision 241). Local
  says that it holds the dynamic updates too. `RESULT_READS` in `features/query-log/paging.ts`
  gives what each word asks of the server, by the rules of `resultOf`:

| Word     | Sent                                      |
| -------- | ----------------------------------------- |
| Answered | `source=forwarded,recursed&failure=false` |
| Cached   | `source=cache&failure=false`              |
| Local    | `source=local,synthesized&failure=false`  |
| Blocked  | `source=blocked`                          |
| Failed   | `failure=true`                            |
| Stale    | `source=stale&failure=false`              |

- Update is not a word of the choice, because the server has no filter by the kind of a row. An
  update has the source `local`, so "Local" holds the updates too, and the table names each one
  "Update".
- "Code" offers "Any code", then the codes that the server names in their order: those
  of RFC 1035 and RFC 2136, NOERROR to NOTZONE, then BADVERS of RFC 6891, in the mono face
  (`LOG_CODES`). Under each code, a gray line gives its
  plain description, such as "The name does not exist.", from `codeInfoKey` of
  `features/query-log/choices.ts`. A code with "Result" Failed asks for both, so NXDOMAIN with
  Failed shows no row.
- "Blocking" offers "Any", then the four policies in the words of the path: "Blocking ran", "The
  device skips blocking", "Blocking was off" and "The group blocks nothing" (`POLICY_KEYS`). An
  update has the policy `applied`, so "Blocking ran" holds the updates too.
- "Group" offers "Any group", then the groups of `GET /api/clients`, `default` first, in the mono
  face (`groupNames`). The read is `devicesQuery()`, which the device field reads too. While it
  reads or after it fails, the choice offers the group of the query string alone. A group of
  the query string that the file no longer has stays in the list, so the choice shows it. A row
  written with "Store the clients" off holds no group, and the server does not find it. Neither
  does a row written before the column `client_group`, by an older build.

### The device field

The device field is the combobox of shadcn on Base UI (`components/ui/combobox.tsx`), which the
shadcn CLI adds. The maintainer asked for it on 2026-11-03, in place of a text field with a
`<datalist>`, whose list looks different in each browser.

- The head "Device" is the trigger of the combobox ("The heads"). Its list holds the field, with
  the placeholder "Any device" and the mono face, the offered devices, and "Apply" at the foot.
  A form holds the three, so Enter in the field applies the text. The field is not a child of the
  list, so it takes the margins and the gray of the search field of a list in its own classes.
- The list offers the 10 busiest devices of the range, as addresses, from the `ranks` of
  `GET /api/stats/top?kind=clients` over `logSpan`, through `offeredQuery(range)` under
  `["stats", "top", "devices", "log", range]`. Over the items, the label of the group says
  "Busiest devices in this range". The list is only an offer: a failed read leaves it empty. A
  new range keeps the offer of the range before until its own read comes.
- The top list gives addresses only, so the names come from `GET /api/clients`, through
  `devicesQuery()` under `["settings", "clients"]`, which the devices page and the path panel read
  too. The maintainer asked for this on 2026-11-07. `offeredDevices(addresses, policy)` in
  `features/query-log/address.ts` gives each address its name with `nameAt`, by the first two
  ranks of the server: an `addresses` entry that is the address (in the form of `addressForm`),
  then the narrowest `subnets` entry that holds it. The third rank, `arrived_on`, picks by the
  address of this server that a query came to, so an address alone cannot tell it. Such a device,
  `default`, and every device while the read of the devices fails or is in flight, show the
  address alone. The names are those of the running `clients.toml`, not those of the time of the
  queries. The name is that of the device of the address that asked. Behind a sender that
  `ecs_trust` lists, while `ecs_accept` is "trusted", the server names each query by the subnet of
  its client subnet option, so the rows of that address can carry other names than the list.
- Each item shows the name of the device, and the address under it as its description, in
  `text-xs` and `muted-foreground` (`offerLines`). Both lines are in the mono face, as the device
  column of the table shows the name and the address. A device with no name shows its address
  alone, on one line.
- The text of the field is free. The user can type any address, and the list shows only the
  devices whose name, in any case, or whose address holds the text (`offerMatches`, the `filter`
  of the combobox). Where no device matches, the list says "No busy device matches." The field
  keeps the text that the user typed while the list is open. A close with no pick and no "Apply"
  drops the typed text, and the next open shows the applied device.
- The combobox holds no value. Base UI puts the text of the value back into the field when the
  list closes, so the field takes only the text of a typed key and of a pick (`takesText` in
  `features/query-log/address.ts`). `deviceOf` trims the text, and gives null for an empty field.
- A pick of a device applies it at once, with no "Apply". It applies the address, and the field
  holds the address (`offerText`, the `itemToStringLabel` of the combobox), because the server
  filters the log by the address, and the query string keeps it. Enter in the field, with no item
  highlighted, and "Apply" apply the text of the field. An empty field applies "Any device".
- Where the text, trimmed and in any case, is the name of exactly one offered device, "Apply" and
  Enter apply its address and put the address in the field (`appliedText`). Where two offered
  devices have the name, such as one device with an IPv4 and an IPv6 address, or none has, the
  text goes through as typed, and the check of `isAddress` refuses it.
- The field holds the address in mono after a pick, and not the name, because the query string
  and the server filter by the address. The table and the path panel name the device of each row.
- The page checks `?device=` with `isAddress`. A text that is not one address marks the field
  invalid, and the error "Type one IPv4 or IPv6 address." shows in the place of the rows, named
  by `aria-describedby` of the field. The page reads nothing until the user fixes it.
- Keyboard: Tab reaches the head, and Enter or Space opens the list with the focus in the field.
  The down arrow moves through the devices. Enter picks the device that is highlighted. With no
  device highlighted, Enter applies the text, through `appliedText`. Escape closes the list.
- The head mounts again for each new filter, so it shows the device of the address after a move,
  such as "Show queries of this device" in the path panel.

### Pages

The table shows one page of rows at a time. The maintainer asked for pages on 2026-11-03, because a
read of 1,000 rows made the page slow to open. ADR-053 records the rules, and supersedes the paging
rule of ADR-019.

- The size of a page is in `?size=`. `PAGE_SIZES` in `lib/polling/log-filters.ts` lists 50, 100
  and 250. Each read sends `limit` of the size.
- `pageRead(filters, before, now)` in `features/query-log/paging.ts` gives a read. The newest page
  sends no cursor and no `to`, so the server reads up to its own clock, and a browser clock that is
  behind the server does not hide the newest rows. A read of an older page sends the `before` of
  the page above it, with the same filters, sort and size. Each read sends the `from` of the range
  at the time of the read.
- The walk is the list of the cursors of the older pages, from the page under the newest one to the
  page that shows (`Walk` in `lib/page-walk.ts`). The newest page has no cursor, so on
  the newest page the walk is empty (`NEWEST`). "Older" adds the `before` of the page that shows
  (`olderWalk`). "Newer" takes the last cursor off (`newerWalk`). "Back to newest" empties it. The
  walk is in the state of the panel, not in the address. A reload opens the newest page, and so do a
  new range, device, sort or size, because each one mounts a new panel.
- Each page is a query under `["queries", { ...filters, before }]` (`pageQuery` in
  `features/query-log/reads.ts`), with `before: null` for the newest page. The panel watches the
  query of each page of the walk with `useQueries`. Only the newest page and the page that shows are
  enabled. So the cache keeps the pages between them, and "Newer" shows such a page again with no
  read. A page with a cursor has `staleTime: Infinity`, because its `before` gives the same rows at
  each read. A page that the walk drops goes from the cache, as each query of the console does when
  no component watches it.
- "Older" from the newest page stops a read of the newest page that is in flight (`leaveNewest`,
  with `cancelQueries`). So the newest page keeps the copy whose `before` the walk took, and
  "Newer" comes back to the rows just above the older page.
- `firstLog(answer)` in `features/query-log/log.ts` gives the state of a page: its rows, its
  `before`, the count of dropped rows, and the count of new rows. `pageParts(page, newest)` gives
  what the page shows: `rows`, or for a page with no row `empty`, `next` or `end`.

The pager sits under the table, in a `<nav>` with the label "Pages of queries". It is `Pager` of
`components/tables/pager.tsx`, and it follows the pager of the records of a zone
(`docs/06-serve/01-zones.md`).

- At the left, "Rows per page" with 50, 100 and 250, in the choice box of the records of a zone
  (ADR-076). A new size puts `?size=` in the address, with `resetScroll: false`, and opens the
  newest page. The new size mounts a new panel, so the box of the new panel takes the focus when it
  mounts, and the keyboard stays on "Rows per page".
- At the right, "Back to newest", then "Newer" and "Older" with their arrows. The buttons stay in
  place on every page.
- "Back to newest" and "Newer" are off on the newest page, and "Back to newest" also while the
  newest page reads. "Older" is off on the last page, and while the page that shows has no answer.
  A button that is off keeps the focus (`focusableWhenDisabled` of Base UI) for one frame, until
  the focus goes to the rows.
- Under a sort other than newest first, the buttons say "Previous", "Next" and "Back to the first
  page", because "newer" and "older" do not fit an order by the time taken. They do the same.
- There are no page numbers. The server gives no count of the rows, and a cursor cannot jump to a
  page further on.
- A move to another page scrolls the box of the table to its top. The page itself does not scroll,
  so the pager stays under the pointer.
- After "Newer", "Older" and "Back to newest", the focus goes to the region of the rows, one frame
  later, as the pager of the records of a zone does. A screen reader then hears the rows of the new
  page, or the loading state while it reads. The region has the label "Query log" and
  `tabIndex={-1}`, so Tab does not stop on it.
- The pager hides only while the newest page has no row and no `before`.

The states of a page:

- Loading: while a page reads for the first time, the gray rows take the place of the table, and
  the pager stays under them.
- Error: a failed read of a page shows its problem and "Try again" in the place of the table.
  "Newer" and "Back to newest" still work.
- Empty: the newest page with no row and no `before` says "No queries in this time range.". A page
  with no row that still carries `before` says "No queries on this page. Try the next page.". One
  answer reads 65,536 rows of the log at most, so a device that sent few queries can give such a
  page. An older page with no row and no `before` says "No more queries in this time range.". The
  range starts later at each read, so an old page can fall out of it.
- Refused cursor: a 400 of type `/problems/bad-cursor`, such as after a restore of the query log,
  ends the walk. `afterProblem(walk, problem)` in `features/query-log/paging.ts` gives the walk
  that shows, the newest page, and whether the log restarts. A count of new rows that gets it
  gives `refused` from `pollLog`. Either way, the panel sets the walk to the newest page, and then
  `restartLog` removes the pages with a cursor, with no read, and reads the newest page again, so
  it gives a new `before`. The refused cursor is sent once. Neither gives a toast or a failure in
  the poll bar.
- The line of dropped rows comes from the answer of the page that shows.

### New rows

Only the newest page takes new rows, and only while the rows come newest first and the reader
sees the top of the table. The reader is at the top while less than half a row is above the view.

- At the top of the newest page, the poll reads that page again, through its query. New rows come
  on top, and the rows past the size go to the next page, where "Older" finds them. So the page
  loses no new row, and the newest page never holds more rows than its size.
- Anywhere else the rows do not move: further down the newest page, on an older page, and on each
  page of another sort. The poll then reads with the `after` of the newest page, and only counts
  the rows (`applyCount`). The count lives in the state of the newest page, so it starts again at
  0 each time that page reads.
- A line above the table counts them: "3 new queries. Show the newest", or "3 new queries. Sort
  again" under another sort. The line is one button.
- A count read sends `limit` of the size. If its answer is full, more rows can wait. The line then
  says "More than 100 new queries. Show the newest", and the poll reads nothing until the newest
  page reads again. So a busy server does not get a read of a full page at each interval.
- "Show the newest", "Sort again" and "Back to newest" do one thing: the walk goes back to the
  newest page, that page reads again, and the box of the table scrolls to its top. Each one is off
  while that read runs.
- The server gives a row that it wrote late to `after`, whatever its `at`. So the count holds it,
  and the next read of the newest page shows it in its place.
- `pollPlan(newest, filters, place, now)` in `features/query-log/log.ts` gives what the next poll
  does: `first` reads the newest page, `count` reads after it, and `wait` reads nothing after a full
  count. `place` says whether the newest page shows and whether the reader is at the top. `pollLog`
  of `features/query-log/reads.ts` runs the plan. A read of the newest page goes through
  `refetchQueries` with `cancelRefetch: false`, so it joins a read in flight. A count merges into
  the newest page with `setQueryData`, and a count that started before a new read of that page no
  longer fits, so it changes nothing.
- A failed poll keeps the rows, and the poll bar names the problem. A clear resets every query of
  the log, so the newest page and the page that shows read again.

### Sort

The server sorts the rows (10.06 of the server). `GET /api/queries` takes `sort`, `time` or
`duration`, and `order`, `desc` or `asc`. Its answer names both. A `before` of another sort is a
400 of type `/problems/bad-cursor`.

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
- Newest first sends no `sort` and no `order`. Any other sort sends both, on each page and each
  count. A new sort mounts a new panel under a new key, so the walk of the old sort goes, and the
  newest page of the new sort loads.
- The pages of a sort walk with `before`, as "Pages" says. The poll only counts new rows, because
  their place in the sort can be anywhere.

### The table

- Columns: time, device (its name, and the address on hover), name, type, result, code, time
  taken. Names, addresses, types and codes use the mono face. The table is at least `min-w-4xl`
  wide, so the name keeps room beside the fixed widths of the other columns.
- The table is TanStack Table over TanStack Virtual, in a real `<table>`. Spacer rows above and
  below the visible rows hold the scroll height.
- `useDomHeight(height)` in `hooks/use-dom-height.ts` gives a ref callback. It sets the height
  of each spacer row through the DOM. No `style` prop is written (ADR-017). `spacerHeights` in
  `lib/virtual.ts` gives the two heights. The scroll box has a fixed largest height of 70% of the
  screen, in a class.
- The scroll box sets `overflow-anchor: none`. So the browser itself never moves the view for
  new rows above it. The page decides that, with `pollPlan`.
- A row is 40 px high. On a phone, a row is 56 px high and shows two lines: the name and the
  result on top, and the device, the type and the time below. The phone table has no column
  names, so each value of the second line has its label: "Device laptop", "Type AAAA",
  "Time 18:56:07".
- The sticky header of the wide table is one row high. The virtual table counts it as a margin
  above the first row, so the drawn rows match the view.
- `timeOf(at, range)` in `lib/query-rows.ts` gives the time column. The last hour gives
  "21:40:12". A longer range holds rows of more than one day, so it gives "10-18 21:40:12", and
  its column is wider. The full date and time are on hover.
- An absent `name` or `client` shows "Hidden by privacy settings".
- The first cell of each row holds `OpenButton`, the button that opens the path panel (UI-19, task
  14 of `docs/07-parity/07-audit-fixes.md`). It shows what the cell shows, the time, or the two
  lines of a phone. After it, a screen reader hears "Show the path of the answer to example.com",
  or "Show the path of this answer" where the name is hidden. The button is the stop of the
  keyboard, and Enter or Space on it opens the panel. The row is no stop of its own. A click
  anywhere on the row opens the panel too, and the focus comes back to the button when the panel
  closes. While the button has the focus of the keyboard, the whole row shows the ring
  (`has-focus-visible:`).
- If `dropped_in_range` is above 0, an `ochre` line says "The log is missing 120 queries of this
  time range.", and why: a burst filled the queue of the log, and the answers still went out
  (decision 241), as the server manual says of the queue of the log.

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

`pathOf(row, devices, lang)` in `features/query-log/path.ts` gives the stops: the device, the group
and policy, the decision, one stop in `servers` for each step of `path`, and the answer. Each stop is `{ key, values, details }`. The `details`
are the lines under the stop, and each line is `{ key, values }`. A part that the log does not hold
gives no line. `devices` is `null` if the read of `GET /api/clients` failed. `lang` gives the form
of the time taken.

- The group comes from `block_group`. Without it, the group comes from the device name in
  `GET /api/clients`.
- A relayed query names its proxy, from `via`.
- A blocked row gives the rule, the list, the origin and the alias chain.
- A cached, forwarded, recursed or local row gives its decision. If the row has `upstream`, the
  decision names it. Where `path` left steps out, the decision says how many, and how many the log
  keeps.
- Each step of `path` is a stop "Server asked", between the decision and the answer, in the order
  of the path. Its text is the server and its transport, with a short gloss of the transport, such
  as "192.0.2.1:853 over DoT (DNS over TLS, encrypted)". A transport of a later server gives its
  own word in upper case. Its lines follow the exchange: the name and the record type that went
  out, the plain description of the type where `typeInfoKey` has one, why the server asked where it
  was not for the answer (`lookup`, `chain` or `probe`), the zone of a walk, what came back, and the
  time taken, with the count of queries where the exchange sent more than one. A reply word has
  its own text, such as "Replied with a referral to the name servers of a zone further down". A
  response code gives "Replied SERVFAIL" and its plain description, where `rcodeInfoKey` has one.
  A word or a purpose of a later server gives itself. A row with no `path` has no such stop.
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
  - A query with extended error 15, 16 or 17 (Blocked, Censored, Filtered): "The upstream
    server, the server that this one asks, blocks this name itself."
  - A query with NOERROR and no record, from the cache, an upstream server, a recursion or a
    local zone: "The name exists, but has no record of this type." The same empty answer from
    another source, such as a synthesized one, gives no line.
  - A query with YXDOMAIN: "A DNAME record, which renames a whole branch of names, made a name
    that is too long."
  - Else the description of the code, such as "The name does not exist." for NXDOMAIN. A code
    that `rcodeInfoKey` does not know gives no line. An update keeps the meaning of RFC 2136.
- `rcodeExample(row)` gives the second line under the answer, an example of when its code comes
  (decision 241). A query with FORMERR, SERVFAIL, NXDOMAIN, NOTIMP or REFUSED gets the example of
  its code, but only where the first line is the description of the code, so a block or a filter
  gets none. An update with a code other than NOERROR gets one line that says what a dynamic
  update is, whatever its code. Each example comes from the server: FORMERR for a query whose
  question count is not one, SERVFAIL for no reply in time or a failed DNSSEC check, REFUSED for a
  device outside `allow_recursion` or `encrypted_allow_recursion`, and NOTIMP for a request of another kind.
- The result word has a plain description, `resultInfoKey(result)` in `lib/query-rows.ts`, the
  key of the word under `queries.resultInfo` (decision 241). The path panel shows it in gray under
  the result. The filter in the head of the column Result lists each word that it offers with its
  description (`RESULT_INFO_KEYS`, "The heads"). Until decision 620, a popover on the name of the
  column did it. A phone has the same filter over the rows, and its path panel reads the meaning
  of a row, Update too. A tip on each result cell was rejected: the first cell of the row holds the button
  that opens the path panel, and a second button in each row would put two stops of the keyboard in it.
- Each type that the type filter offers has a description, so AXFR, DNAME, HINFO, IXFR, NAPTR,
  NSEC, NSEC3, NSEC3PARAM, RRSIG, SPF and TLSA have one too.
- The short descriptions of the types SOA, SVCB, CAA, DS and DNSKEY say more in the same few
  words, because they show beside the code in the query log, the donut of record types, the Cache
  page and the zones.
- `typeInfoKey(qtype)` in `lib/path-line.ts` gives the plain description of a record type, such as
  "IPv6 address" for AAAA. A type that it does not know gives `null`, and the panel shows the type
  alone.

`features/query-log/path-panel.tsx` opens a sheet at the right of the table on a click, on Enter or on Space.
On a wide screen the sheet is 32rem wide. On a phone, it takes the full width. Under the title, a
list of labeled facts says what the query was: "Name", "Type" with its description, "Time" with
how long ago, such as "2 minutes ago", and "Result" with the dot of its color. Under the facts, the
stops of the path run from top to bottom, on every screen. Each stop has its label: "Device",
"Group and policy", "Decision", "Server asked" for each step of the path, and "Answer". The maintainer asked for this on 2026-11-01, in
place of a line of stops from left to right, under a bare line of the name, the type and the
time. Names and addresses are in the mono face. Escape, the close button and a click outside the
sheet close it. Under the path, "Show queries of this device" sets the device filter. "Search lists
for this name" opens Search lists with the name, the device and the type of the row (decision 181).
`searchTargetOf(row, devices)` in `features/query-log/search-link.ts` gives its address. A row of a
device that its own address does not pick, such as one that only its listening address picks,
searches the device by its name with `?client=`. Every other row searches with `?device=` and the
address (decision 192). A row whose name or address privacy hides has no such link. The dot of the
decision has the color of the result. The panel reads `GET /api/clients` at its first open.
If that read fails, the next open of the panel reads again, until a read works. `Stop` and `Line`
of `components/path/stops.tsx` draw the stops. `markValues` and `splitMarks` in
`lib/path-line.ts` find the names and addresses in a text, for the mono face.
`formatAgo(ms, now, lang)` in `lib/format.ts` gives how long ago, with `Intl.RelativeTimeFormat`.
The sheet has a description for a screen reader: "The query for {{name}}, record type {{type}}".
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
| `queries.range.30d`                 | Last 30 days                                             |
| `queries.range.all`                 | Everything                                               |
| `queries.device`                    | Device                                                   |
| `queries.deviceAny`                 | Any device                                               |
| `queries.deviceInvalid`             | Type one IPv4 or IPv6 address.                           |
| `queries.deviceApply`               | Apply                                                    |
| `queries.name`                      | Name                                                     |
| `queries.nameAny`                   | Any name                                                 |
| `queries.type`                      | Type                                                     |
| `queries.typeAny`                   | Any type                                                 |
| `queries.resultLabel`               | Result                                                   |
| `queries.resultAny`                 | Any result                                               |
| `queries.resultFailed`              | Failed                                                   |
| `queries.code`                      | Response code                                            |
| `queries.codeShort`                 | Code                                                     |
| `queries.codeAny`                   | Any code                                                 |
| `queries.head.label`                | Filters of the columns                                   |
| `queries.head.filtered`             | {{name}}, filtered                                       |
| `queries.policyLabel`               | Blocking                                                 |
| `queries.policyAny`                 | Any                                                      |
| `queries.policy.applied`            | Blocking ran                                             |
| `queries.policy.bypassed`           | The device skips blocking                                |
| `queries.policy.disabled`           | Blocking was off                                         |
| `queries.policy.group-off`          | The group blocks nothing                                 |
| `queries.group`                     | Group                                                    |
| `queries.groupAny`                  | Any group                                                |
| `queries.time`                      | Time                                                     |
| `queries.elapsed`                   | Time taken                                               |
| `queries.hidden`                    | Hidden by privacy settings                               |
| `queries.openPath`                  | Show the path of the answer to {{name}}                  |
| `queries.openPathHidden`            | Show the path of this answer                             |
| `queries.fresh.newest`              | {{count}} new queries. Show the newest                   |
| `queries.fresh.newest_one`          | {{count}} new query. Show the newest                     |
| `queries.fresh.newestMore`          | More than {{size}} new queries. Show the newest          |
| `queries.fresh.sorted`              | {{count}} new queries. Sort again                        |
| `queries.fresh.sorted_one`          | {{count}} new query. Sort again                          |
| `queries.fresh.sortedMore`          | More than {{size}} new queries. Sort again               |
| `queries.pages.label`               | Pages of queries                                         |
| `queries.pages.size`                | Rows per page                                            |
| `pages.newer`                       | Newer                                                    |
| `pages.older`                       | Older                                                    |
| `pages.newest`                      | Back to newest                                           |
| `pages.previous`                    | Previous                                                 |
| `pages.next`                        | Next                                                     |
| `pages.first`                       | Back to the first page                                   |
| `queries.pages.empty`               | No queries on this page. Try the next page.              |
| `queries.pages.end`                 | No more queries in this time range.                      |
| `queries.sorted.time.desc`          | Sorted by time, newest first.                            |
| `queries.sorted.time.asc`           | Sorted by time, oldest first.                            |
| `queries.sorted.duration.desc`      | Sorted by time taken, slowest first.                     |
| `queries.sorted.duration.asc`       | Sorted by time taken, fastest first.                     |
| `queries.sorted.reset`              | Show newest first                                        |
| `queries.empty`                     | No queries in this time range.                           |
| `queries.offered.label`             | Busiest devices in this range                            |
| `queries.offered.none`              | No busy device matches.                                  |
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
| `queries.path.searchLists`          | Search lists for this name                               |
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
| `queries.path.decision.forwarded`   | Forwarded to an upstream server                          |
| `queries.path.decision.local`       | Answered from a local zone                               |
| `queries.path.decision.update`      | Dynamic update                                           |
| `queries.path.decision.other`       | Source {{source}}                                        |
| `queries.path.upstream`             | Upstream {{upstream}}                                    |
| `queries.path.origin.source`        | A rule on a list                                         |
| `queries.path.origin.baseline`      | A rule of `blocking.toml`                                |
| `queries.path.origin.group`         | A rule of the group                                      |
| `queries.path.origin.regex`         | A pattern rule                                           |
| `queries.path.origin.private-relay` | A name that Apple devices ask for to start Private Relay |
| `queries.path.origin.other`         | Origin {{origin}}                                        |
| `queries.path.rule`                 | Rule {{rule}}                                            |
| `queries.path.list`                 | List {{list}}                                            |
| `queries.path.blockName`            | Matched name {{name}}                                    |
| `queries.path.chain`                | Alias chain {{chain}}                                    |
| `queries.path.answer`               | {{code}}, {{count}} records, in {{elapsed}}              |
| `queries.path.answer_one`           | {{code}}, {{count}} record, in {{elapsed}}               |
| `queries.path.extendedError`        | Extended error {{code}}: {{name}}                        |
| `queries.path.extendedErrorUnknown` | Extended error {{code}}                                  |

The words of each server that forwarding or recursion asked:

| Key                                 | Text                                                                                               |
| ----------------------------------- | -------------------------------------------------------------------------------------------------- |
| `queries.path.stop.server`          | Server asked                                                                                       |
| `queries.path.step.server.udp`      | {{server}} over UDP (plain DNS)                                                                    |
| `queries.path.step.server.tcp`      | {{server}} over TCP (plain DNS)                                                                    |
| `queries.path.step.server.tls`      | {{server}} over DoT (DNS over TLS, encrypted)                                                      |
| `queries.path.step.server.https`    | {{server}} over DoH (DNS over HTTPS, encrypted)                                                    |
| `queries.path.step.server.quic`     | {{server}} over DoQ (DNS over QUIC, encrypted)                                                     |
| `queries.path.step.server.h3`       | {{server}} over HTTP/3 (DNS over HTTPS on HTTP/3, encrypted)                                       |
| `queries.path.step.server.other`    | {{server}} over {{protocol}}                                                                       |
| `queries.path.step.question`        | Asked for {{name}}, record type {{type}}                                                           |
| `queries.path.step.zone`            | In the zone {{zone}}                                                                               |
| `queries.path.step.for.lookup`      | To find the address of a name server                                                               |
| `queries.path.step.for.chain`       | To check the chain of trust, the DNSSEC signatures that prove that the answer is real              |
| `queries.path.step.for.probe`       | A check of an upstream server that this server stopped using for a while, to see if it works again |
| `queries.path.step.for.other`       | Purpose {{purpose}}                                                                                |
| `queries.path.step.answer.answer`   | Replied with the answer                                                                            |
| `queries.path.step.answer.referral` | Replied with a referral to the name servers of a zone further down                                 |
| `queries.path.step.answer.nodata`   | Replied that the name has no record of this type                                                   |
| `queries.path.step.answer.nxdomain` | Replied that the name does not exist                                                               |
| `queries.path.step.answer.unusable` | Replied with an answer that this server refused to use                                             |
| `queries.path.step.answer.timeout`  | Gave no reply in time                                                                              |
| `queries.path.step.answer.failed`   | The connection failed                                                                              |
| `queries.path.step.answer.lost`     | Not read, because another server replied first                                                     |
| `queries.path.step.answer.code`     | Replied {{code}}                                                                                   |
| `queries.path.step.answer.other`    | Reply {{answer}}                                                                                   |
| `queries.path.step.took`            | {{count}} queries, in {{elapsed}}                                                                  |
| `queries.path.step.took_one`        | Took {{elapsed}}                                                                                   |
| `queries.path.leftOut`              | {{count}} more exchanges are not in the log. It keeps the first {{kept}}.                          |
| `queries.path.leftOut_one`          | {{count}} more exchange is not in the log. It keeps the first {{kept}}.                            |

The lines that say what a result, a code or a step of the path means, with an example where it helps (decision 241):

| Key                                  | Text                                                                                                                                                                             |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `queries.nameHelp`                   | Shows each name that holds this text, in any case. For example, ads finds ads.example.com and myads.example.net.                                                                 |
| `queries.nameInvalid`                | Type part of a name with no space, 255 characters at most, such as ads. Write letters outside ASCII as the log shows them: in the xn-- form, or as escapes such as \195.         |
| `queries.busy`                       | The server is busy with other searches of the query log. Try again in a moment.                                                                                                  |
| `queries.dropped`                    | The log is missing {{count}} queries of this time range. A burst filled the queue of the log, so their rows were not written. The devices still got their answers.               |
| `queries.dropped_one`                | The log is missing {{count}} query of this time range. A burst filled the queue of the log, so its row was not written. The device still got its answer.                         |
| `queries.resultInfo.answered`        | Another server gave the answer: an upstream server that this server asks, or the name servers that it walks to from the root.                                                    |
| `queries.resultInfo.cached`          | From the cache, the answers that this server got before, with no question to another server.                                                                                     |
| `queries.resultInfo.local`           | This server answered from its own data: a zone of yours, its own names such as localhost, or signed proofs that it checked before, such as a proof that the name does not exist. |
| `queries.resultLocalFilter`          | This server answered from its own data: a zone of yours or its own names, such as localhost. The dynamic updates show here too.                                                  |
| `queries.resultInfo.blocked`         | A blocklist or a rule matched the name, so the device got the blocked answer.                                                                                                    |
| `queries.resultInfo.failed`          | The answer holds the code of an error, so the device got no records.                                                                                                             |
| `queries.resultInfo.stale`           | From the cache, past its time to live (TTL), because no new answer came in time. Many of them can show that your internet link was down.                                         |
| `queries.resultInfo.update`          | A dynamic update: a program asked to change a zone, such as a DHCP server, the program that gives each device its address that adds the name of a new device.                    |
| `queries.path.rcodeExample.FORMERR`  | For example, a program sent one query with two questions.                                                                                                                        |
| `queries.path.rcodeExample.SERVFAIL` | For example, no server that this one asks replied in time, or the answer failed the DNSSEC check, the check of the signatures that prove that an answer is real.                 |
| `queries.path.rcodeExample.NXDOMAIN` | For example, the name has a typo, such as exmaple.com.                                                                                                                           |
| `queries.path.rcodeExample.NOTIMP`   | For example, a program sent a kind of request that this server does not take.                                                                                                    |
| `queries.path.rcodeExample.REFUSED`  | For example, a device outside "Who can use the resolver" in This node, or "Who can use the encrypted resolver" for DoT, DoH or DoQ, asked for a name on the internet.            |
| `queries.path.rcodeExample.update`   | This code answers a dynamic update: a change of a zone that a program sends over DNS, such as a DHCP server, the program that gives each device its address.                     |
| `queries.path.decision.synthesized`  | Made by this server from signed proofs that it checked before, with no question to another server                                                                                |
| `queries.path.decision.recursed`     | Resolved from the root servers down                                                                                                                                              |
| `queries.path.decision.stale`        | Answered from the cache, past its time to live, because no new answer came in time                                                                                               |
| `queries.path.origin.canary`         | The canary name, whose answer keeps Firefox on the DNS of this network                                                                                                           |
| `queries.path.meaning.filtered`      | The upstream server, the server that this one asks, blocks this name itself.                                                                                                     |
| `queries.path.meaning.nameTooLong`   | A DNAME record, which renames a whole branch of names, made a name that is too long.                                                                                             |

## Tasks

- [x] Write `readQueries` and `readDevices`, with their tests.
- [x] Write the probes of the waiting filters, with their tests. (The probes went with the filters
      of the server, below.)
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
- [x] Pick 50, 100 or 250 rows a page in "Rows per page", at the request of the maintainer: the
      size lives in `?size=`, and each read sends it as `limit`.
- [x] Show the rows one page at a time, at the request of the maintainer (ADR-053): "Newer",
      "Older" and "Back to newest" under the table on the cursor `before`, the walk of cursors
      kept in memory, and the count of new rows with `after` where the rows do not move.
- [x] Pick the device in the combobox of shadcn, at the request of the maintainer: it offers the
      busiest devices of the range, takes a typed address, and keeps the check and its error.

- [x] Add Last 30 days and preserve the range from Overview links, including slowest-first and device links.
- [x] Say what each result word, each response code and each line of the path means, with an
      example where it helps: a tip on the name of the column Result, a line under the result and
      under the code in the path panel, and the reason of dropped rows (the maintainer,
      2026-11-06, decision 241).
- [x] Name the devices of the Device filter, at the request of the maintainer (2026-11-07): each
      item shows the name from `GET /api/clients` and the address under it, the typed text
      matches the name or the address, a pick still applies the address, and "Apply" with the
      name of one offered device applies its address.
- [x] Open the tip of the column Result on a tap, a click or a key alone, and no longer on a
      resting pointer, as for every popup of help (the maintainer, decision 536).
- [x] Filter the log on the server by name, type and result, with the controls in the filter bar,
      the filters in the address, and each filter sent with each page and each count (request
      #340 of server phase 10).
      As built: "Name" is a text field beside "Device", with the box "And the names under it",
      because a name is typed, as an address is, and both apply with one "Apply". "Type" and
      "Result" are native selects in a row under them, because each takes one word of a short
      list, and they apply at once, as "Rows per page" does. Result offers the words of the table,
      not the sources of the server, so the filter and the column say the same thing: each word
      sends its sources and `failure`. The console sends one type and one result, though the
      server takes lists, because one value is the plainest form. The poll bar moved to the row of the range,
      because the fields and the bar did not fit on one row. The waiting chips and their probes
      went: the server of this console has the filters, and it builds the console (ADR-071).
- [x] Filter the log on the server by response code, blocking and group, in the row of the
      choices (request #340 of server phase 10).
      As built: each one is a native select beside "Type" and "Result", because each takes one
      word of a short list. "Blocking" uses the words of the path of one answer, so the choice
      and the panel say the same thing. "Group" offers the groups of `GET /api/clients`, and keeps
      a group of the query string that the file no longer has. The selects take the width of their
      longest option, so the five fit on one row of a wide screen. The filter by `client_name`
      is not built, because "Device" filters by the address and offers the names already.
- [x] Show each server that forwarding or recursion asked in the path of one answer, from `path`
      of `GET /api/queries` (issue #341 of the server). As built: each step is a stop "Server asked"
      between the decision and the answer, with the same dot as the other stops, because a word
      says the state of each reply. Its lines follow the exchange, and `left_out` is a line of the
      decision. The upstream line of the decision stays: where a hedge or a retry asked more
      than one server, it names the server whose reply the device got.
- [x] Put each filter that has a column in the head of that column, at the request of the
      maintainer (decision 620), in four commits:
  - [x] Type, Result and Code in the heads of the table, and over the rows on a phone. As built:
        each one is the combobox of shadcn in its pattern "Popup", with the head as the trigger,
        because each one picks from a list and the search field finds a type by what it holds.
        "Code" shares the head of Result, because the code has no column and Result names the
        code of a failure. The list of Result says what each word means, so the tip of the column
        went (decision 241 stays met). The table shows its head in every state that reads, so a
        filter that leaves no row can change again.
  - [x] Device in its head, with the errors of a refused text in the place of the rows. As
        built: "Device" is the combobox with its field inside the list, so the busiest devices
        and a typed address stay one control, with "Apply" at the foot for a touch screen. A
        close with no pick and no "Apply" drops the typed text, because the list shows the
        applied device. A refused device or name shows its error in the place of the rows,
        under the head, so the filter can change there.
  - [x] Name in its head, with the box "Include subdomains (www.example.com for example.com)".
        As built: "Name" is a popover with the field, the box and "Apply", because a name is
        typed. The box keeps its job under plainer words, because the name stays an exact match
        until the server has a match of a part (`server-requests.md`). A close without "Apply"
        drops what the popover holds, as the list of Device does.
  - [x] Blocking and Group in the bar as the choice box of the console, so no native select is
        left in the filters. As built: each one is `ChoiceBox` with its label, "Any" first and the
        groups in the mono face, as every other choice of the console is (ADR-076). The heads take
        the words of its search field and its first match on Enter, so the page has one way to
        pick from a list.
- [x] Show the response code of each row in the column Code, at the request of the maintainer
      (2026-11-15: "on the Query log page Code column is empty all the time"). As built: the
      server sent `rcode` in every row, and the console read it, but no cell drew it. The head
      "Code" was the filter of the code alone, beside "Result" in its head, so it stood over the
      empty right part of the column Result, and an NXDOMAIN or a NOERROR row showed no code at
      all. Code is now a column of its own, `w-28`, with `rcodeName(rcode)` in each row, and its
      head holds the filter. Result goes to `w-36` and Device to `w-40`, and the table to
      `min-w-4xl`, so the name keeps room. A failure still says its code in Result, because the
      phone shows Result and no column Code.
- [x] Find each name that holds a text in "Name", with `name_contains` of `GET /api/queries`, in
      place of the box "Include subdomains" (decision 620, task 21 of server 11.04). As built: the
      field keeps its place in the popover of the head, and a line under it says what it finds,
      because the box went and a user who knew the exact match needs to learn the new one. The
      address keeps `?name=`, now the part of a name, and drops an old `?subtree=`, because a part
      finds every name that the old name and box found. The page checks the text by the rules of
      the server and refuses it in the place of the rows. A 400 of the server shows there too, and
      a 429 busy reads once more after its second. There is no probe of the parameter, because
      the server builds and embeds its console (ADR-071), so an older server exists only under
      `pnpm dev`. A probe would also read every row when the OpenAPI document does not load.
- [x] Give the busy answer of `GET /api/queries` its own words, after task 22 of server 11.04: since
      that task, every read with a filter other than a name or a client, every sort by duration with no
      `after`, and every older page (`before`) can answer 429 `/problems/busy` with `Retry-After: 1`.
      The page says that the server is busy with other searches, not that two searches by part of a
      name run. A page reads once more after its second, and the count of newer rows waits for its
      next poll. Tests: busy for a page with a filter that is not a name, for an older page and for
      the count (review RL-A-002). As built: the reads already read once more after any busy page
      and showed the words for any busy count, so only the words, the comments and the API types
      changed. The words name no filter and no count of searches, because the user cannot tell
      which other reads held the places.
- [x] Give a step over `h3` its own words in the path of one answer, after task 17 of server 11.05:
      `QueryStepProtocol` of `GET /api/queries` gains `h3`, DNS over HTTPS on HTTP/3, for a step
      to an `h3://` forwarder. Run `pnpm api:fetch` and `pnpm api:types` against a server of main.
      Tests: a step over `h3` gives `queries.path.step.server.h3`, a transport that the console does
      not know still gives `queries.path.step.server.other`, and each word of the schema has its own
      key. As built: the stop says "over HTTP/3", with the gloss "DNS over HTTPS on HTTP/3,
      encrypted", the name of the transport in the server manual and in the picker of public forwarders. Before this task,
      such a step said "over H3", the words of a transport that the console does not know.

## Testing

- `tests/lib/api/queries.test.ts` and `devices.test.ts`: the parameters sent, and the problem of
  a 400 and of a 503. The body and the forgery token of `clearColumn`.
- `tests/features/query-log/clear.test.ts`: the words of each column, the toast with and without newer
  rows, and when the page reads the rows again.
- `tests/lib/polling/log-filters.test.ts`: the filters of the query string, `logSpan` and
  `logHref`. `?name=`, `?type=`, `?result=`, `?code=`, `?policy=` and `?group=` read
  and write back, a value that the
  page does not offer gives any, an old `?subtree=` goes, `isNamePart` at 255 and 256
  characters and `nameOf`, and the order of `QUERY_TYPES` and `LOG_CODES`.
- Filters: `tests/lib/api/queries.test.ts` checks the words of the request, with commas in a
  list. `tests/features/query-log/paging.test.ts` checks the part of the name on each page,
  `nameRefused`, the type, the request of each result word, and the code, the policy and the
  group. `tests/features/query-log/choices.test.ts` checks `groupNames`, `codeInfoKey` and the
  words of each result and policy.
  `choices.test.ts` also checks `itemMatches`, `movesFilters` and the meaning of each result of the
  head Result.
  `tests/features/query-log/heads.test.ts` reads the source: the head Name with no box and its
  help line, the refusal of the server under the head, the busy words in the place of the rows
  and in the poll bar, the filters in the heads and over the
  rows of a phone, the dot and the name "filtered", the popups that open on a click, and no native
  select of a column filter, the focus of a head after a move, the column Code with the code of each row, and
  the state under the head. `choices.test.ts` checks `headFiltered` for each head.
  `tests/features/query-log/log.test.ts` checks that a count sends the filters, and
  `tests/features/query-log/reads.test.ts` that a page and its count send them and that each
  filter has its own keys.
- `tests/lib/address-form.test.ts`: `isAddress` with IPv4, IPv6 and text that is not one address.
- `tests/features/query-log/address.test.ts`: `deviceOf` with spaces and an empty field. `takesText`
  with each reason of Base UI that the field takes, and with the reasons of a close, of Escape and
  of a move in the list. `nameAt` with an address entry over two subnets, the narrowest subnet in
  any order of the file, another form of an IPv6 address, a prefix of one address, and a device
  that only `arrived_on` picks. `offeredDevices` with and without the devices. `offerLines` of a
  named and of a bare device, `offerMatches` on the name in any case and on the address, and
  `offerText`, which gives the address of a named device. `appliedText` with one match, a name
  in another case, a name that two devices share, an address, and a name of no device.
- `tests/lib/query-rows.test.ts`: each row of the result table, the names of known and unknown
  numbers, and a row that a privacy setting cleared.
- `tests/features/query-log/paging.test.ts`: `pageRead` of the newest page sends no `to` and no
  cursor, and an older page sends its `before` with the size, the range, the device and the sort.
  `afterProblem`, with a refused cursor and with another problem. `tests/lib/page-walk.test.ts`
  holds `olderWalk` and `newerWalk`.
- `tests/features/query-log/log.test.ts`: `firstLog` and `pageParts` on the newest page, a page
  that carries `before` with no row, and the last page. `pollPlan` at the top of the newest page,
  further down, on an older page, under a sort, and after a full count. `applyCount` with a count
  that no longer fits.
- Sort: `tests/lib/polling/log-filters.test.ts` reads and writes `?sort=` and `?order=`, and
  `nextSort`. `tests/features/query-log/paging.test.ts` and `tests/lib/api/queries.test.ts` check
  the words of the request.
- `tests/lib/polling/log-filters.test.ts`: `?size=` with each size, a value that is not one, and
  `logHref` with and without the default.
- `tests/features/query-log/reads.test.ts`: a page with a cursor shows again with no read. The poll
  at the top reads the newest page and joins a read in flight. The poll further down counts, and a
  full count stops the next read. A count after a new read of the newest page changes nothing. A
  refused cursor of a count gives `refused` and reads nothing more. A count of a part of a name
  moves `after` past the rows that miss and counts a match once. A new part reads its own newest
  page, and a late count of the old part stays out. The first busy reads once more after a second,
  a second busy and a 429 of the guard give the problem, and `shownProblem` gives the busy words.
  The first busy of a page of a type reads it once more. An older page reads once more after a
  busy, and a second busy gives the problem of that page, and `afterProblem` keeps the walk for
  a busy. A busy count gives its problem,
  keeps the count, and the next poll counts from the same `after`. `restartLog`, with the page of
  the refused cursor still enabled, reads the newest page again and never sends that cursor
  again, and the next "Older" sends the new `before`. `leaveNewest`
  keeps the newest page that the walk started from. A clear reads the newest page again, and a
  refusal or a clear of an old session reads nothing.
- `tests/lib/virtual.test.ts`: the heights of the spacer rows, with and without the header.
- `tests/features/query-log/path.test.ts`: a blocked, a cached, a forwarded, a recursed and a local row,
  a row with `upstream`, the group from the devices, and a relayed query. A row with `path`: a stop
  for each step in order, each transport, each reply word, a response code with and without a
  description, a later word, each purpose, an exchange of two queries, steps left out, and a row
  with no path. The description of a
  response code under the answer, and the keys of `rcodeInfoKey`. `tests/lib/path-line.test.ts`:
  the keys of `typeInfoKey`, and `markValues` and `splitMarks`.
- `tests/features/query-log/words.test.ts`: each description of a record type and a response code
  has a text, and each text is one that the panel can give.
- `tests/lib/format.test.ts`: `formatAgo` in each unit, and a time after now.
- `tests/features/query-log/rule-add.test.ts`: which row offers which button, the names of the
  dialog, the body and the tag of the save, the key after a save with no answer, and the step
  after each outcome. `tests/lib/blocking/names.test.ts`: the entry of the name dialog.
- By hand: check the page at 360 px and wide, in both themes. With the keyboard, Tab reaches the
  rows, Enter opens the panel, and Escape closes it. Check the loading, empty, error and paused
  states.
- By hand, the pages: 50, 100 and 250 rows, "Older" to the last page, "Newer" back with no read in
  the network tab, "Back to newest", and the keyboard on the pager, with the focus on the rows after
  each move. On the newest page at the top, new rows come on top. Further down and on an older page,
  the rows stay, and the line counts. A page with no row and `before`, the last page with no row, a
  failed read of a page, and a refused cursor after a restore of the query log.
- By hand, the filters: a part of a name, a whole name, a text in other letters, a text of 256
  characters, Enter in the
  name field, each of the five choices, the search of a head, a group that the file does not hold,
  a close of a popup with a text that is not applied, and a filter that leaves no row, with its
  head still there. Each one at 360 px and wide, in both themes.
- By hand, the device field: the list of the busiest devices, a typed address that the list does
  not hold, a pick with the pointer and with the keyboard, Escape with typed text, and an address
  that does not parse, with its error in the place of the rows. A named device shows its name over
  its address, a typed part of a name keeps it in the list, and its pick applies the address.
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
