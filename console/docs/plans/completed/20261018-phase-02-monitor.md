# Phase 02: Monitor

## Overview

- Build the three Monitor pages of the page map: the overview, the query log and the cache.
- At the end, the first screen says whether the server is healthy. A user can then find out what a
  device asked, what was blocked, and why. The user can also look into the cache and flush it.
- The overview and the query log read again every 15 seconds while the tab is visible. The user
  can pause the reads (ADR-009).
- The exit criteria are in `docs/02-monitor/00-phase.md`. This plan is the order of the work.

## Context (from discovery)

- Phase 01 is done on the branch `phase-01-foundation`. This branch, `phase-02-monitor`, starts
  from it. The three pages are empty: `app/(dashboard)/page.tsx`, `queries/page.tsx` and
  `cache/page.tsx` each show `EmptyPage`.
- Code to reuse:
  - `request(method, path, options, send)` in `lib/api/client.ts` gives a `Result`. Its options
    take a `signal`. With it, a page stops a read that it no longer needs.
  - `hasRoute` and `hasField` in `lib/api/capabilities.ts` read the OpenAPI document.
    `useApi()` in `contexts/api.tsx` gives that document.
  - `useSession()` in `contexts/session.tsx` gives the identity with its role.
  - `Loading`, `Empty` and `Failure` in `components/feedback/states.tsx`, and `Ask` in
    `components/feedback/ask.tsx`.
  - `saved`, `failed` and `info` in `lib/feedback/toast.ts`, and `problemMessage` in
    `lib/feedback/problem-message.ts`.
  - `latest()` in `lib/latest.ts` drops an answer that came after a newer request.
  - `useIsMobile()` in `hooks/use-mobile.ts`, and the shadcn `sheet`, `tooltip` and `skeleton`.
  - `sourceFiles()` in `tests/helpers.ts` lists the source files for a scan test.
- The generated types in `lib/api/schema.d.ts` hold `Health`, `Hour`, `Rank`, `TopKind`,
  `Queries`, `Query`, `ClientPolicy`, `SourceReport`, `CacheView`, `FlushCache` and
  `CacheFlushed`. The fixture `tests/fixtures/openapi.json` has every route below, with
  `info.version` `"1"`.
- Server routes used in this phase. They were read in `crates/api/src/routes.rs`,
  `crates/api/src/cache.rs` and `manual/api.md` of the server:
  - `GET /api/health`: open, no session needed. It answers `Health`: `live`, `revision`,
    `listen`, `upstreams`, and the optional parts `last_failure`, `blocking`,
    `blocking_disabled`, `dnssec`, `clock`, `certificates`, `discovery` and `zones`. Each part
    that can fail has an `ok` or a `state`. A part is absent in the normal case. In
    `blocking_disabled`, `remaining_seconds` can be `null`, and blocking is then off with no end.
  - `GET /api/stats/hourly?from&to`: any role. `from` and `to` are milliseconds since the Unix
    epoch. It answers the hours that have a bucket, oldest first:
    `{ hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us }`. `hour` is the start of
    a UTC hour in epoch milliseconds. A `from` after `to` answers 400. A query log that does not
    run answers 503.
  - `GET /api/stats/top?kind&from&to&limit`: any role. `kind` is `domains` or `clients`. `limit`
    is 100 by default and 1,000 at most. It answers `[{ key, queries, blocked }]`, busiest first.
    One last row with the key `other` sums the rest.
  - `GET /api/queries?from&to&client&limit`: any role. `from` is 0 by default, and `to` is the
    clock of the server. Both ends are inside the range. `client` is one IP address. `limit` is
    1,000 at most, and a larger value becomes 1,000 with no sign. It answers
    `{ rows, dropped_in_range }`. The rows come in the order `at DESC, rowid DESC`. A row has
    `at` in milliseconds, and the device in `client`, `client_name` and `via`. The question and
    its answer are in `name`, `qtype`, `rcode`, `answers`, `elapsed_us`, `source`, `upstream`
    and `policy`. A blocked row adds `block_group`, `block_origin`, `block_list`, `block_rule`,
    `block_name` and `chain`. Every row has `extended_errors` and `kind`. A privacy setting
    clears `client`, `client_name`, `via` or `name`, and the field is then absent. The server
    does not fill `upstream` today.
  - `GET /api/clients`: any role. It answers `{ clients: [{ name, group }], groups: [...] }`.
    The path of one answer uses it to name the group of a query that no rule blocked.
  - `GET /api/blocking/sources`: any role. Each source has `serving.rules`. The card "Rules on
    lists" sums them. A server that keeps no lists answers 503.
  - `GET /api/cache?name&limit&after`: any role. `name` is ASCII, and the root `.` by default.
    `limit` is 1 to 1,000, and 100 by default. `after` is the `more` of the page before. It
    answers `CacheView`: `name`, `entries`, `does_not_exist`, `denied_by`, `tailored`,
    `delegation`, `below`, `more`, `names_hidden` and `totals`. A second browse while one runs
    answers 429.
  - `POST /api/cache/flush`: `operator` or `admin`, with `x-csrf-token`. The body is
    `{ name }`, `{ name, below: true }` or `{ all: true }`. It answers
    `{ flushed: { answers, tailored, delegations, links, spans } }`. A second flush while one runs
    answers 429. The type `snapshot-not-removed` with status 500 means that the memory is flushed
    and the file on disk is not. 503 means that the outcome is not known, and a second flush is
    safe.
- Gaps that shape this phase (`docs/99-reference/server-requests.md`):
  - D4: the query log filters by time and device only. Name, type and result filters wait.
  - D5: the server pages by moving `to`, and rows inside one millisecond can be lost. No cursor.
  - D7: no top list of blocked names. D8: no count of active devices per hour. D9: no split by
    record type.
  - No split by transport, and no split of answers by source (authoritative, resolved,
    forwarded).
  - The log does not record the servers that recursion asked. So the path of one answer ends at
    "resolved".
- The decisions are ADR-001 to ADR-017 in `docs/00-project/02-decisions.md`. ADR-009, ADR-013,
  ADR-014, ADR-015 and ADR-017 shape this phase the most.
- `docs/02-monitor/00-phase.md` still says "the status cards" for feature 2. ADR-014 replaced
  them with the health line. Task 1 fixes the text.
- The page map has no design of the cache page. The maintainer is away and asked the run to go on
  through every task. So the cache tasks build a small draft design, and the maintainer reviews it
  later.

## Development Approach

- Testing approach: TDD. Write the test, see it fail, then write the code (AGENTS.md).
- Complete each task before the next. All five checks pass before the next task:
  `pnpm type-check`, `pnpm lint`, `pnpm format:check`, `pnpm test:run` and `pnpm build`. If a
  tool is not on the path, run it with `mise exec --`. The last checkbox of every task runs all
  five.
- One task is one commit, in the format of `04-doc-style.md`. Use the scope of the area:
  `overview`, `queries`, `cache`, `api`. No `Co-Authored-By` line, and no generated-by line.
- In the commit of each change, follow "Keep the docs up to date" in AGENTS.md. Tick the task in
  its feature file. Write the ADR of a new decision. Write or update the manual page of each
  screen that the change builds or alters.
- Keep a pull request to about 400 changed lines, tests included. The suggested pull requests
  hold the tasks 1, 2 to 3, 4 to 6, 7 to 8, and 9 to 11. The next ones hold 12 to 14, 15 to 17,
  18 to 20, 21 to 23, and 24 to 26.
- Every task with code includes its tests, for the success cases and the error cases.
- Each feature starts with its feature file in `docs/02-monitor/`. Tick its tasks in the same
  commit as the code.
- Never change `~/Projects/tadoru`. Never edit `components/ui/` by hand. Add a primitive with
  `pnpm dlx shadcn@latest add <name>`.
- Every string on the screen comes from i18next, in `i18n/locales/en/common.json`. A helper in
  `lib/` never gives words. It gives `{ key, values }`, and the component calls `t`
  (`06-typescript-style.md`). Docs follow `04-doc-style.md` and the `simple-english` skill.
- Code in `lib/` imports with relative paths that end in `.ts`, and uses no `enum` and no
  parameter property ("Code that Node runs" in `06-typescript-style.md`).

## Testing Strategy

- Unit tests with `node:test` for every function in `lib/`: the poll scheduler, the route
  functions, the format helpers, the shaping of the overview, the rules of the query log, and the
  helpers of the cache page.
- The network is mocked at the API client. A route function takes `send` as its last parameter,
  and a test gives its own `fetch`.
- Logic stays out of React. A component calls a pure function in `lib/` and draws its answer. So
  a test reaches each rule without a browser.
- Time zones: `pnpm test:run` sets `TZ=UTC`, so a test gives the same answer on every machine. One
  test of the range sets `process.env.TZ` to `Asia/Kolkata` (UTC+5:30), and checks that the hours
  still meet the buckets of the server. It sets the old zone back at the end.
- Tests that hold two sources together:
  - Each waiting panel and each waiting filter answers "waiting" for the fixture, and "ready" for
    a copy of the fixture with its probe added (ADR-013).
  - A scan finds no `style=` and no `<style` in `app/`, `components/` and `hooks/`, outside
    `components/ui/` (ADR-017). It uses `sourceFiles()` of `tests/helpers.ts`.
  - The scan of `tests/lib/api/client.test.ts` still finds no `fetch(` outside `lib/api/`, and
    `scripts/` is part of that scan.
- After `pnpm build`, a search of `out/**/*.html` finds `style=` only in the markup of the
  sidebar. So no chart writes a style attribute into the prerendered HTML.
- At the end, a check in headless Chrome against a live Tadoru, with a script that drives Chrome
  through the DevTools protocol (CDP). The phase 01 run used the same kind of script in its
  scratchpad after task 14. It covers each page at 360 px and 1280 px, both themes, the keyboard,
  each state, and the browser console under the content security policy. If Chrome is not on the
  machine, the task is marked skipped with a note.

## Progress Tracking

- When an item is done, mark it `[x]`.
- Add a new task with the ➕ prefix, and a blocker with the ⚠️ prefix.
- If the scope changes, change this plan.

## Solution Overview

- Polling is a pure scheduler in `lib/polling/scheduler.ts` and a thin hook in
  `hooks/use-polling.ts`. The scheduler reads four facts: the visibility of the tab, the pause,
  the read in flight and the time of the last read. It answers "read now", "wait this long" or
  "stay idle". The hook feeds it the events of the browser.
- One poll cycle reads every route of a page in parallel. Each panel keeps its own `Result`, so a
  failed route fails only its panel.
- The route functions live in `lib/api/`, one per route. They map the words of the API to the
  words of the interface: `client` becomes `device`, and `domains` becomes `names`.
- The overview is a set of pure shaping functions in `lib/overview/`. They give the problems of
  the health line, the cards, the chart series, the top rows, the donut parts and the probes. The
  components in `components/overview/` only draw.
- The query log keeps its rules in `lib/queries/`: the key and color of a result, the names of
  record types and response codes, the paging rule, the merge of new rows, and the stops of the
  path of one answer. The table is TanStack Table over TanStack Virtual.
- The cache page keeps its rules in `lib/cache/`: the A-label of a name, the labels of the
  breadcrumb, the keys of an entry, and the question before a flush.
- Charts use Recharts directly, with colors from the CSS tokens. The shadcn `chart` component is
  not added, because it writes a `<style>` element (ADR-017). A chart draws only in the browser,
  after its data arrives. So no prerendered HTML holds a style attribute of Recharts.
- The time range of the overview and the filters of the query log live in the query string. So a
  link keeps them, and a static export can serve them (ADR-001).

## Technical Details

### Polling

- `PollState`: `{ visible, paused, reading, lastReadAt }`. `lastReadAt` is a time in milliseconds
  or `null`.
- `decide(state, now, intervalMs)` answers `{ kind: "read" }`, `{ kind: "wait", ms }` or
  `{ kind: "idle" }`.
  - Hidden, paused or reading: idle.
  - No read yet, or the last read is at least `intervalMs` old: read.
  - Otherwise: wait for the rest of the interval.
- The interval counts from the end of the last read, so two reads never overlap.
- When the tab becomes visible, the hook asks `decide` again. A read older than 15 seconds then
  runs at once.
- "Resume" and "Read now" read at once.
- `usePolling(read, { intervalMs = 15_000 })` gives
  `{ lastReadAt, reading, paused, pause, resume, readNow }`. The hook passes an `AbortSignal` to
  `read`. On unmount, it stops the read.
- The poll bar shows "Read at 21:40:12", a "Pause" or "Resume" button, and "Read now". While
  paused, it says "Paused".

### Route functions

Every read takes its parameters, then an optional `AbortSignal`, then `send`. Each one returns a
`Result`. The query string is built by `withQuery(path, params)` in `lib/api/query-string.ts`. It
leaves out an `undefined` value and encodes the rest.

`readTop` takes `list` as `names` or `devices`, and sends it as `domains` or `clients`. The
overview sends `limit: 10`, so the server sends no more rows than the page shows.

| Function                                        | Route                                    |
| ----------------------------------------------- | ---------------------------------------- |
| `readHealth(signal?, send?)`                    | `GET /api/health`                        |
| `readHourly({ from, to }, signal?, send?)`      | `GET /api/stats/hourly`                  |
| `readTop({ list, from, to, limit }, ...)`       | `GET /api/stats/top`                     |
| `readBlocklists(signal?, send?)`                | `GET /api/blocking/sources`              |
| `readQueries({ from, to, device, limit }, ...)` | `GET /api/queries`. `device` is `client` |
| `readDevices(signal?, send?)`                   | `GET /api/clients`                       |
| `browseCache({ name, after, limit }, ...)`      | `GET /api/cache`                         |
| `flushCache(target, send?)`                     | `POST /api/cache/flush`                  |

`flushCache` takes `{ kind: "name"; name }`, `{ kind: "below"; name }` or `{ kind: "all" }`.
It builds the body that the server accepts, so the console never sends `name` with `all`.

### Format helpers

`lib/format.ts` takes the language as a parameter and uses `Intl.NumberFormat`. The forms are
those that `Intl` gives for English. The page map sketch shows "48 210" and "18.0 %", and
`Intl` cannot give those for English without a custom format. So `02-overview.md` pins the forms
of `Intl`.

- `formatCount(n, lang)`: "48,210".
- `formatShare(part, whole, lang)`: "18.0%". A whole of 0 gives "0%".
- `formatDuration(microseconds, lang)`: "0.1 ms", "14 ms", "1.2 s".
- `formatClock(ms)` and `formatDateTime(ms)` use `date-fns` in the zone of the browser. The tests
  run with `TZ=UTC`.

### The overview

- The range is `24h`, `7d` or `30d`, from `?range=`. Another value gives `24h`.
- `rangeOf(range, now)` gives `{ from, to }`. `to` is `now`. `from` is `now` floored to a whole
  hour in epoch milliseconds, `Math.floor(now / 3_600_000) * 3_600_000`, minus 23, 167 or 719
  hours. So `from` is a UTC hour, as each `Hour.hour` of the server is. The local `startOfHour` of
  `date-fns` is not used, because in a zone such as UTC+5:30 it misses every bucket.
- One poll cycle reads health, hourly, top names, top devices and blocklists.
- `healthProblems(health, now)` in `lib/overview/health.ts` gives a list of
  `{ key, level, values, href? }`. An empty list means "All systems normal".

| Part of `Health`                     | Problem                            | Level    | Link                 |
| ------------------------------------ | ---------------------------------- | -------- | -------------------- |
| `blocking.ok` false                  | "2 of 3 blocklists serve no rules" | failing  | `/blocklists/`       |
| `blocking_disabled` with a time      | "Blocking is off until 21:40"      | degraded | none until phase 03  |
| `blocking_disabled` with no time     | "Blocking is off"                  | degraded | none until phase 03  |
| `certificates[]` with `ok` false     | Its `state` and the days left      | by state | `/settings/node/`    |
| `dnssec.ok` false                    | "DNSSEC validation fails"          | failing  | `/settings/dns/`     |
| `clock.state` is `wrong`             | "The clock of the server is wrong" | failing  | none                 |
| `discovery.ok` false                 | "Encrypted DNS is not advertised"  | degraded | `/settings/node/`    |
| `zones[]` not empty                  | The zone and its `reason`          | degraded | none                 |
| `last_failure.revision` > `revision` | "A change was refused"             | degraded | `/settings/history/` |

- A certificate that is `expired` is failing. `expires_soon`, `reload_failed`,
  `renewal_failing` and `waiting_for_acme` are degraded.
- The line takes the color of the worst level: `crimson` for failing, `ochre` for degraded,
  `pine` for normal. It always has an icon and words too.
- The cards, from `overviewCards(hours, sources)`:
  - Queries: the sum of `queries`.
  - Blocked: the sum of `blocked`, and its share of the queries.
  - Answered from cache: the sum of `cached` over the sum of `queries`.
  - Rules on lists: the sum of `serving.rules`. A 503 gives "No blocklists".
  - Slowest answers: the `p95_us` of the newest hour, and the highest `p95_us` of the range as
    "Worst hour".
- `hourlySeries(hours, from, to)` gives one point per hour, in steps of 3,600,000 ms from `from`.
  An hour without a bucket gives 0. Each point has `cached`, `answered`, `blocked` and `failed`.
  `answered` is `queries - cached - blocked - failed`, and never below 0.
- `topRows(ranks, 10)` leaves out the `other` row and keeps the first 10. Each row has the key,
  the queries, and the blocked share.
- `donutParts(parts, 6)` gives at most 6 parts, biggest first. If there are 6 parts or fewer, it
  keeps them all. If there are more than 6, it keeps the top 5 and folds the rest into one
  "Other" part. Each part has its number and its percent for the legend. A part of 0 is left out.
- The "How answered" donut today has four parts: Cached, Answered, Blocked and Failed. Under it, a
  line names the parts that wait: "Authoritative, resolved and forwarded arrive with a later
  Tadoru release."
- Colors of the series:
  - Answered and Cached: two steps of `muted-foreground`. They are the normal mass.
  - Blocked and Failed: two steps of `crimson`. Failed is the full color.
- Each chart has a legend with words, so a color is never alone.
- Deferred: a "Show as table" switch, and the colors `chart-1` to `chart-5` for the donuts of
  record types and transports. Those donuts wait for the server, and the approved design does not
  have the switch.

### Waiting panels and filters

`hasParameter(spec, method, path, name)` joins `hasRoute` and `hasField` in
`lib/api/capabilities.ts`. It reads the `parameters` of the operation and the `parameters` of the
path. The probes are data, in `lib/overview/waiting.ts` and `lib/queries/filters.ts`.

| Panel or filter         | Probe                                          | Request |
| ----------------------- | ---------------------------------------------- | ------- |
| Top blocked names       | `hasRoute("GET", "/api/stats/top-blocked")`    | D7      |
| Active devices per hour | `hasField("Hour", "devices")`                  | D8      |
| Record types            | `hasField("Hour", "qtypes")`                   | D9      |
| Transports              | `hasField("Hour", "transports")`               | none    |
| Parts of How answered   | `hasField("Hour", "forwarded")`                | none    |
| Name filter             | `hasParameter("GET", "/api/queries", "name")`  | D4      |
| Type filter             | `hasParameter("GET", "/api/queries", "qtype")` | D4      |
| Result filter           | `hasParameter("GET", "/api/queries", "rcode")` | D4      |

A waiting panel keeps its title and place, and says "Arrives with a later Tadoru release". A
waiting filter keeps its place in the bar, is not a control, and says the same in its tooltip.

### The query log

- Filters from the query string: `?range=` is `1h` (default), `24h`, `7d` or `all`, and
  `?device=` is one IP address. `isAddress(text)` checks IPv4 and IPv6 before a read.
- The first page: `{ from, device, limit: 1000 }`, with no `to`. The server then uses its own
  clock. A browser clock behind the server does not hide the newest rows.
- `olderPage(rows)` gives the next read. It sets `to` to the `at` of the oldest row, with that
  millisecond inside. It also gives `skip`, the count of known rows at that millisecond. The
  server sends rows of one millisecond in a fixed order, so the first `skip` rows of that
  millisecond are the ones the console holds. This closes the gap of D5 in the console.
- If a full page gives no new row, the next read moves `to` one millisecond back.
- `newerRead(rows)` gives the poll for new rows: `from` is the `at` of the newest row, with no
  `to`. `skip` counts the known rows at that millisecond. Those rows come last in the answer.
- `mergeNewRows(state, fresh, atTop)`: at the top, the new rows go above the others. Further
  down, they wait in `pending`, and a line says "3 new queries. Show them". If a poll answers a
  full page, the line says "More than 1,000 new queries. Show the newest". That link reads the
  first page again.
- `resultOf(row)` gives `{ key, values, color }`. The first row of the table that matches wins:

| Row                                   | Word     | Color     |
| ------------------------------------- | -------- | --------- |
| `kind` is `update`                    | Update   | none      |
| `source` is `blocked`                 | Blocked  | `crimson` |
| `rcode` 2 (SERVFAIL) or 5 (REFUSED)   | Failed   | `crimson` |
| `source` is `stale`                   | Stale    | `ochre`   |
| `source` is `cache`                   | Cached   | `pine`    |
| `source` is `local` or `synthesized`  | Local    | `pine`    |
| `source` is `forwarded` or `recursed` | Answered | `pine`    |

- A failed row names its code, such as "Failed: SERVFAIL". Its `values` hold the code.
  `typeName(qtype)` and `rcodeName(rcode)` give the names, and `TYPE65280` or `RCODE23` for an
  unknown number.
- An absent `name` or `client` shows "Hidden by privacy settings".
- `dropped_in_range` above 0 shows an `ochre` line: "The server dropped 120 queries in this time
  range."
- `pathOf(row, devices)` in `lib/queries/path.ts` gives four stops: device, group and policy,
  decision, answer. Each stop is `{ key, values }`. The group comes from `block_group`, or from
  the device name in `GET /api/clients`. If the row has `upstream`, the decision names it.
- The table is a real `<table>`. Spacer rows above and below the visible rows hold the scroll
  height. Their heights, and the size of the scroll box, are set through the DOM in a ref
  callback. No `style` prop is written (ADR-017).
- A row is 40 px high, and 56 px on a phone, where it shows two lines.

### The cache page

No design of this page is approved yet. This plan proposes a small one, and `04-cache.md` marks
it as a draft for the review of the maintainer. The page map does not change. The design stays
small, so a change after the review is cheap.

```
+----------------------------------------------------------------------------+
| Cache       4,120 names, 3.2 MB            [Flush all]  (operator, admin)  |
+----------------------------------------------------------------------------+
| [Look up a name: example.com      ] [Look up]                              |
| . / com / example                                                          |
+----------------------------------------------------------------------------+
| example.com.                          [Flush this name] [Flush with below] |
| Type   What        TTL     DNSSEC    Records                               |
| A      Records     212 s   Secure    example.com. 212 IN A 93.184.215.14   |
| AAAA   No records  40 s    Insecure  (SOA ...)                             |
+----------------------------------------------------------------------------+
| Below this name                                                            |
| www   3 names                                                              |
| mail  1 name                                                               |
| [Show more]                                                                |
+----------------------------------------------------------------------------+
```

- `?name=` holds the name. The root `.` is the default.
- `toAsciiName(text)` turns a Unicode name into its A-label with the `URL` API. An empty or
  broken name gives an error under the field, and no read. The tests cover these edges:
  - `_dns.resolver.arpa`, with its label that starts with `_`.
  - A trailing dot, which stays.
  - The root `.`, which stays the root.
  - A last label of digits only, such as `example.123`. `URL` parses that host as IPv4, so the
    helper refuses it or keeps it as typed, and the test pins the choice.
- `crumbsOf(name)` gives the labels from the root down, each with its own name, for the links.
- The entries table: type, what (Records, No records, Failed), time to live, a "Stale" word in
  `ochre`, DNSSEC (Secure in `pine`, Bogus in `crimson`, the rest as words), and the records in
  the mono face.
- A denial of the whole name, `denied_by`, the answers for client networks, and the zone cut are
  short sections. Only a part that the answer holds shows.
- "Below this name" lists each label with its count. A click opens that name. "Show more"
  reads the next page with `after`. If `names_hidden` is true, the list says "Hidden by privacy
  settings".
- The totals line uses `totals.answers`. The other three stores show as small text under it.
- The page reads on open, on "Read again", and after a flush. It does not poll.
- The flush buttons show only for `operator` and `admin`. The server refuses the flush for any
  other role (`manual/api.md` of the server).
- `flushQuestion(target, view)` gives `{ key, values }` for the question and the button:
  - "Flush example.com. from the cache?"
  - "Flush example.com. and every name below it from the cache?"
  - "Flush the whole cache? It holds 4,120 names."
- `flushSummary(counts)` gives a list of `{ key, values }` for the toast: "Cache flushed: 3
  answers, 1 zone cut". A part of 0 is left out.
- A 500 of type `snapshot-not-removed` and a 429 each give the `failed` toast with the words of
  the server.

## What Goes Where

- Implementation Steps: code, tests, the feature files, the ADRs and the manual pages in this
  repository.
- Post-Completion: work in the server repository, and checks that need the maintainer.

## Implementation Steps

### Task 1: Write the feature files of phase 02

**Files:**

- Create: `docs/02-monitor/01-polling.md`
- Create: `docs/02-monitor/02-overview.md`
- Create: `docs/02-monitor/03-query-log.md`
- Create: `docs/02-monitor/04-cache.md`
- Modify: `docs/02-monitor/00-phase.md`
- Modify: `docs/README.md`, `AGENTS.md`

- [x] write each file from the template of `04-doc-style.md`, with the routes, states and words
      of this plan
- [x] put a line at the top of `04-cache.md`: the design is a draft for the review of the
      maintainer, and the page map does not change until the maintainer approves it.
- [x] in `02-overview.md`, pin the number forms of `Intl` for English ("48,210" and "18.0%"), and
      say why they differ from the page map sketch.
- [x] in `02-overview.md`, note that the stacked bars and the donut say "Answered" where the page
      map says "resolved". The server cannot split resolved from forwarded yet
- [x] in `03-query-log.md`, note that "Stale" and "Update" are result words that the page map
      does not list. Note that clearing names from the log (`POST /api/queries/redact`) is
      deferred, with its reason.
- [x] in `00-phase.md`, change feature 2 to "the health line, the cards, the charts, the top
      lists" (ADR-014)
- [x] set phase 02 to `docs written` in `docs/README.md`, and the current phase in `AGENTS.md`
      to 02
- [x] run the plain-English lint on each file and fix every hit
- [x] run all five checks, which must pass before task 2

### Task 2: The poll scheduler

**Files:**

- Create: `lib/polling/scheduler.ts`
- Create: `tests/lib/polling/scheduler.test.ts`

- [x] write tests: a first call reads, and a read 15 seconds old reads again
- [x] write tests: a read 5 seconds old waits 10 seconds, and a read in flight stays idle
- [x] write tests: a hidden tab and a paused poll stay idle. A tab that turns visible after 20
      seconds reads at once
- [x] write `PollState` and `decide` as pure functions with the time as a parameter
- [x] run all five checks, which must pass before task 3

### Task 3: The polling hook and the poll bar

**Files:**

- Create: `hooks/use-polling.ts`
- Create: `components/polling/poll-bar.tsx`
- Modify: `i18n/locales/en/common.json`

- [x] write `usePolling`. It feeds `decide` the visibility, the pause and the end of each read.
      On unmount, it stops the read.
- [x] write the poll bar: "Read at 21:40:12", "Pause" or "Resume", and "Read now"
- [x] add the strings, and make sure each button has a visible focus
- [x] run all five checks, which must pass before task 4

### Task 4: The format helpers and the query string

**Files:**

- Create: `lib/format.ts`
- Create: `lib/api/query-string.ts`
- Create: `tests/lib/format.test.ts`
- Create: `tests/lib/api/query-string.test.ts`
- Modify: `package.json`
- Modify: `components/polling/poll-bar.tsx`

- [x] set `TZ=UTC` in the `test:run` script, so the tests do not depend on the zone of the
      machine
- [x] write tests: "48,210", "18.0%", a whole of 0 as "0%", and durations from 80 microseconds
      to 3 seconds
- [x] write tests: `formatClock` and `formatDateTime` of a fixed time give the UTC clock
- [x] write tests: `withQuery` leaves out an `undefined` value and encodes an IPv6 address
- [x] write the helpers
- [x] ➕ make the poll bar take its time from `formatClock`. Task 3 used `format` of
      `date-fns` in its place, because `lib/format.ts` did not exist yet
- [x] run all five checks, which must pass before task 5

### Task 5: The reads of health, statistics and blocklists

**Files:**

- Create: `lib/api/health.ts`
- Create: `lib/api/stats.ts`
- Create: `lib/api/blocklists.ts`
- Create: `tests/lib/api/health.test.ts`
- Create: `tests/lib/api/stats.test.ts`
- Create: `tests/lib/api/blocklists.test.ts`

- [x] write tests: each function calls its method and path with the query string, and gives the
      data of the answer
- [x] write tests: `readTop` sends `names` as `domains` and `devices` as `clients`, sends the
      `limit` it gets, and a 503 gives its problem
- [x] write `readHealth`, `readHourly`, `readTop` and `readBlocklists`, typed from `schema.d.ts`
- [x] run all five checks, which must pass before task 6

### Task 6: The reads of the query log and the devices

**Files:**

- Create: `lib/api/queries.ts`
- Create: `lib/api/devices.ts`
- Create: `tests/lib/api/queries.test.ts`
- Create: `tests/lib/api/devices.test.ts`

- [x] write tests: `readQueries` sends `device` as `client`, and leaves out what the caller does
      not give, `to` included
- [x] write tests: a 400 and a 503 each give the problem of the server
- [x] write `readQueries` and `readDevices`
- [x] run all five checks, which must pass before task 7

### Task 7: The cache routes

**Files:**

- Create: `lib/api/cache.ts`
- Create: `tests/lib/api/cache.test.ts`

- [x] write tests: `browseCache` sends `name`, `after` and `limit`, and leaves out the ones not
      given
- [x] write tests: `flushCache` sends `{ name }`, `{ name, below: true }` and `{ all: true }`,
      with the forgery token
- [x] write tests: a 429 and a 500 of type `snapshot-not-removed` each give their problem
- [x] write `browseCache` and `flushCache`
- [x] run all five checks, which must pass before task 8

### Task 8: The probes of the waiting panels and filters

**Files:**

- Modify: `lib/api/capabilities.ts`
- Modify: `tests/lib/api/capabilities.test.ts`
- Create: `lib/overview/waiting.ts`
- Create: `lib/queries/filters.ts`
- Create: `tests/lib/overview/waiting.test.ts`
- Create: `tests/lib/queries/filters.test.ts`

- [x] write tests: `hasParameter` finds `client` of `GET /api/queries` in the fixture, and not
      `name`. A path or a method that is not there gives false
- [x] write tests: `hasParameter` finds a parameter that a copy of the fixture puts on the path
      level, not on the operation
- [x] write tests: each probe answers "waiting" for the fixture, and "ready" for a copy of the
      fixture with that route, field or parameter added
- [x] write `hasParameter`, and the probes as data
- [x] run all five checks, which must pass before task 9

### Task 9: The problems of the health line

**Files:**

- Create: `lib/overview/health.ts`
- Create: `tests/lib/overview/health.test.ts`

- [x] write tests: a health answer with no optional part gives no problem
- [x] write tests: each row of the table in Technical Details gives its problem, its level and its
      link
- [x] write tests: a `blocking_disabled` with `remaining_seconds` `null` gives "Blocking is off"
      with no time
- [x] write tests: a `last_failure` at or below the running revision gives no problem, and a
      `clock` in state `unconfirmed` gives none
- [x] write `healthProblems`
- [x] run all five checks, which must pass before task 10

### Task 10: The range and the cards of the overview

**Files:**

- Create: `lib/overview/range.ts`
- Create: `lib/overview/cards.ts`
- Create: `tests/lib/overview/range.test.ts`
- Create: `tests/lib/overview/cards.test.ts`

- [x] write tests: `24h`, `7d` and `30d` give the right hours, and an unknown range gives `24h`
- [x] write tests: `from` is a whole hour in epoch milliseconds. Under `TZ=Asia/Kolkata`, `from`
      is still a multiple of 3,600,000
- [x] write tests: the sums and shares of the cards, with no hours, and with zero queries
- [x] write tests: "Slowest answers" gives the newest `p95_us` and the worst hour, and a 503 of
      the blocklists gives "No blocklists"
- [x] write `rangeOf` and `overviewCards`
- [x] run all five checks, which must pass before task 11

### Task 11: The series, the top rows and the donut parts

**Files:**

- Create: `lib/overview/series.ts`
- Create: `lib/overview/top.ts`
- Create: `lib/overview/donuts.ts`
- Create: `tests/lib/overview/series.test.ts`
- Create: `tests/lib/overview/top.test.ts`
- Create: `tests/lib/overview/donuts.test.ts`

- [x] write tests: an hour without a bucket gives zeros, and `answered` is never below 0
- [x] write tests: under `TZ=Asia/Kolkata`, each bucket of the server meets its point of the
      series
- [x] write tests: `topRows` leaves out `other` and keeps 10 rows
- [x] write tests: `donutParts` keeps 6 parts or fewer as they are. With 7 or more parts, it gives
      the top 5 and "Other", 6 in total. It leaves out 0, and its percents add up to 100
- [x] write `hourlySeries`, `topRows`, `donutParts` and the "How answered" parts
- [x] run all five checks, which must pass before task 12

### Task 12: The overview page, the health line and the cards

**Files:**

- Modify: `app/(dashboard)/page.tsx`
- Create: `components/overview/page.tsx`
- Create: `components/overview/health-line.tsx`
- Create: `components/overview/cards.tsx`
- Create: `tests/components/inline-style.test.ts`
- Modify: `i18n/locales/en/common.json`
- Create: `manual/overview.md`
- Modify: `manual/README.md`
- ➕ Create: `lib/polling/panel.ts`, `tests/lib/polling/panel.test.ts` and
  `tests/lib/overview/words.test.ts`
- ➕ Modify: `lib/overview/cards.ts` and `tests/lib/overview/cards.test.ts`

- [x] write a test that scans `app/`, `components/` and `hooks/` outside `components/ui/` for
      `style=` and `<style`, with `sourceFiles()` of `tests/helpers.ts`.
- [x] write the page with the range control from `?range=`, the poll bar and one poll cycle
- [x] write the health line with its icon, words and links, and the five cards with their
      loading and error states
- [x] add the strings
- [x] write `manual/overview.md`: the health line, the cards, how to pause, and what each error
      means. Add it to `manual/README.md`
- [x] run all five checks, which must pass before task 13

### Task 13: The chart of the overview

**Files:**

- Create: `components/overview/queries-chart.tsx`
- Create: `components/overview/waiting-panel.tsx`
- Modify: `components/overview/page.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `docs/00-project/02-decisions.md`
- Modify: `manual/overview.md`
- ➕ Create: `scripts/inline-styles.ts` and `tests/scripts/inline-styles.test.ts`, and run the
  script in `pnpm build`
- ➕ Modify: `app/globals.css`, `lib/format.ts`, `lib/overview/series.ts`,
  `lib/overview/waiting.ts`, `docs/02-monitor/02-overview.md` and their tests

- [x] write the stacked bars of queries per hour with Recharts, one axis, a legend with words,
      and the colors of Technical Details
- [x] draw the chart only in the browser, after its data arrives. The prerendered HTML holds its
      loading state, with no Recharts markup
- [x] write the waiting panel, and use it for "Active devices per hour"
- [x] after `pnpm build`, search `out/**/*.html` for `style=`. A hit outside the sidebar stops
      the work
- [x] append the ADR for the colors of the chart series
- [x] check both themes at 360 px and wide, with an empty range and with data (headless Chrome
      against a fresh scratch Tadoru. The hours came from the CDP Fetch domain, because a fresh
      server folds its rows into hours only later)
- [x] update `manual/overview.md` with the chart and the waiting panel
- [x] run all five checks, which must pass before task 14

### Task 14: The top lists and the donuts

**Files:**

- Create: `components/overview/top-table.tsx`
- Create: `components/overview/donut.tsx`
- Modify: `components/overview/page.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `manual/overview.md`
- ➕ Modify: `lib/overview/top.ts` (`deviceHref`), `components/overview/queries-chart.tsx` (exports
  `SWATCH`), `tests/lib/overview/top.test.ts`, `tests/lib/overview/words.test.ts`,
  `docs/02-monitor/00-phase.md` and `docs/02-monitor/02-overview.md`

- [x] write the top tables of names and devices with TanStack Table. Names and addresses use the
      mono face. A device links to `/queries/?device=<address>`
- [x] show "Top blocked names" as a waiting panel
- [x] write the donut with a legend that gives the number and the percent of each part. It draws
      only in the browser, after its data arrives
- [x] show "How answered" with its waiting parts named, and "Record types" and "Transports" as
      waiting panels
- [x] update `manual/overview.md` with the top lists, the donut, and the panels that arrive with
      a later Tadoru release
- [x] check both themes at 360 px and wide, with data and with an empty range (headless Chrome
      against a fresh scratch Tadoru. The hours and the top lists came from the CDP Fetch domain)
- [x] run all five checks, which must pass before task 15

### Task 15: The keys of a query log row

**Files:**

- Create: `lib/queries/rows.ts`
- Create: `tests/lib/queries/rows.test.ts`

- [x] write tests: each row of the result table gives its key and color, and a failed row gives
      its code in `values`
- [x] write tests: known and unknown record types and response codes, and a row that a privacy
      setting cleared
- [x] write `resultOf`, `typeName`, `rcodeName` and the device label. Each one that gives text
      gives `{ key, values }`
- [x] run all five checks, which must pass before task 16

### Task 16: The paging rule and the merge of new rows

**Files:**

- Create: `lib/queries/paging.ts`
- Create: `tests/lib/queries/paging.test.ts`
- Modify: `docs/00-project/02-decisions.md`

- [x] write tests: the first page sends no `to`
- [x] write tests: `olderPage` keeps the oldest millisecond inside and skips the known rows of it.
      A full page with no new row moves one millisecond back
- [x] write tests: `newerRead` sends no `to`, and skips the known rows of the newest millisecond,
      which come last
- [x] write tests: `mergeNewRows` puts rows on top at the top, holds them in `pending` further
      down, and marks a full page
- [x] write tests: `isAddress` and the filters of the query string, with an unknown range
- [x] write the functions
- [x] append the ADR for the paging rule with its one-millisecond overlap
- [x] run all five checks, which must pass before task 17

### Task 17: The path of one answer

**Files:**

- Create: `lib/queries/path.ts`
- Create: `tests/lib/queries/path.test.ts`

- [x] write tests: a blocked row gives the rule, the list, the origin and the alias chain
- [x] write tests: a cached, a forwarded, a recursed and a local row each give their decision.
      A recursed row ends at "resolved"
- [x] write tests: a row with `upstream` names it in the decision, and a row without it does not
- [x] write tests: the group comes from `block_group`, or from the devices, and a relayed query
      names its proxy
- [x] write `pathOf`, with the names of the extended DNS errors that the log keeps. Each stop is
      `{ key, values }`
- [x] run all five checks, which must pass before task 18

### Task 18: The query log page and its filters

**Files:**

- Modify: `app/(dashboard)/queries/page.tsx`
- Create: `components/queries/page.tsx`
- Create: `components/queries/filters.tsx`
- Modify: `i18n/locales/en/common.json`
- Create: `manual/query-log.md`
- Modify: `manual/README.md`

- [x] write the page with the filters from the query string inside `<Suspense>`, the poll bar,
      and the loading, empty and error states
- [x] write the time filter and the device filter, which checks the address before a read and
      offers the top devices of the range
- [x] write the name, type and result filters as waiting filters, from the probes of task 8
- [x] show the line of dropped rows
- [x] write `manual/query-log.md`: the filters, the filters that arrive with a later Tadoru
      release, how to pause, and what each error means. Add it to `manual/README.md`
- [x] run all five checks, which must pass before task 19

### Task 19: The virtual table and the new rows

**Files:**

- Create: `components/queries/table.tsx`
- Create: `hooks/use-dom-size.ts`
- Modify: `components/queries/page.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `manual/query-log.md`

- [x] write the table with TanStack Table and TanStack Virtual, with 40 px rows. The spacer rows
      get their heights through `use-dom-size.ts`, with no `style` prop
- [x] write "Load older queries" with `olderPage`
- [x] write the new-rows line with `mergeNewRows`. The table does not move under a reader who is
      not at the top
- [x] load 10,000 rows from a stub and check that the scroll stays smooth (headless Chrome, CDP
      Fetch stub: a scroll of 400 px per frame, p95 16.7 ms, no long frame, under 80 rows in the DOM)
- [x] update `manual/query-log.md` with the table, the result words and the new-rows line
- [x] run all five checks, which must pass before task 20

### Task 20: The path panel and the phone layout

**Files:**

- Create: `components/queries/path-panel.tsx`
- Modify: `components/queries/table.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `manual/query-log.md`

- [x] write the panel at the side, opened by a click or by Enter on a row. It draws the stops as a
      line, with names and addresses in the mono face
- [x] add "Show queries of this device", which sets the device filter
- [x] on a phone, show each row as two lines of 56 px, and the panel as a full screen
- [x] check the keyboard: Tab reaches the rows, Enter opens the panel, Escape closes it
- [x] update `manual/query-log.md` with the path of one answer and the phone layout
- [x] run all five checks, which must pass before task 21

### Task 21: The helpers of the cache page

**Files:**

- Create: `lib/cache/view.ts`
- Create: `tests/lib/cache/view.test.ts`

- [x] write tests: `toAsciiName` gives the A-label of a Unicode name, keeps an ASCII name, and
      refuses an empty name
- [x] write tests: `toAsciiName` with `_dns.resolver.arpa`, a trailing dot, the root `.`, and a
      last label of digits only
- [x] write tests: `crumbsOf` gives the labels from the root down
- [x] write tests: the keys of each entry kind and validation state, `flushQuestion` for each
      target, and `flushSummary` without the parts of 0. Each gives `{ key, values }`
- [x] write the helpers
- [x] run all five checks, which must pass before task 22

### Task 22: The cache page (draft design)

**Files:**

- Modify: `app/(dashboard)/cache/page.tsx`
- Create: `components/cache/page.tsx`
- Create: `components/cache/entries.tsx`
- Create: `components/cache/below.tsx`
- Modify: `i18n/locales/en/common.json`
- Create: `manual/cache.md`
- Modify: `manual/README.md`

- [x] build the draft design of `04-cache.md`. The maintainer has not approved it yet, and the
      work goes on (Decision 1)
- [x] write the page with `?name=` inside `<Suspense>`, the name field, the breadcrumb, the
      totals line and "Read again"
- [x] write the entries table with TanStack Table, and the sections of the denial, the client
      networks and the zone cut
- [x] write "Below this name" with "Show more", and the line for hidden names
- [x] write the loading, empty and error states. A 429 says that another browse runs
- [x] write `manual/cache.md`: how to look up a name, and what each error means. Add it to
      `manual/README.md`
- [x] run all five checks, which must pass before task 23

### Task 23: Flush the cache

**Files:**

- Create: `components/cache/flush.tsx`
- Modify: `components/cache/page.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `manual/cache.md`

- [x] show "Flush this name", "Flush with below" and "Flush all" only to `operator` and `admin`
- [x] ask the question of `flushQuestion` with `Ask`, then send `flushCache`
- [x] show the toast of `flushSummary`, and read the name again
- [x] show a 429, a 500 and a 503 with the `failed` toast and the words of the server
- [x] update `manual/cache.md` with the flush, its roles, and its errors
- [x] run all five checks, which must pass before task 24

### Task 24: Check the pages in Chrome against a live Tadoru

**Files:**

- Modify: `scripts/serve-csp.ts`
- Modify: `tests/scripts/serve-csp.test.ts`

- [x] write tests: if `TADORU_API_URL` is set, `serve-csp` forwards `/api` to it, and keeps the
      `set-cookie` header of the answer. If it is not set, `/api` answers 404 as before.
- [x] make `serve-csp` forward `/api` with `request` of `node:http`, and pipe the body both ways.
      It does not call `fetch`, so the scan of `tests/lib/api/client.test.ts` still passes.
- [x] if headless Chrome is not on the machine, mark the next three items skipped with a note, and
      go on to the last item
- [x] build, serve against a live Tadoru, and open each page with a CDP script in the scratchpad,
      as the phase 01 run did after task 14. Use 360 px and 1280 px, in both themes. Keep the
      screenshots for the pull request
- [x] read the browser console of each page. A violation of the policy stops the work
- [x] check each state: loading, empty, error, paused, a hidden tab, and a flush as `viewer` and
      as `operator`
- [x] run all five checks, which must pass before task 25

### Task 25: Verify acceptance criteria

- [x] make sure that each exit criterion of `docs/02-monitor/00-phase.md` is met
- [x] make sure that the loading, empty and error states exist on each page of this phase
- [x] make sure that each waiting panel and filter turns on with its probe, and no rule filters
      rows in the browser (ADR-015)
- [x] make sure that no bare string is in JSX, no `style` prop is outside `components/ui/`, and
      no helper in `lib/` gives words
- [x] make sure that `manual/overview.md`, `manual/query-log.md` and `manual/cache.md` match the
      screens
- [x] run all five checks: `pnpm type-check`, `pnpm lint`, `pnpm format:check`, `pnpm test:run`
      and `pnpm build`

### Task 26: [Final] Update documentation

- [x] tick the exit criteria in `docs/02-monitor/00-phase.md`, the tasks in each feature file,
      and the status in `docs/README.md`
- [x] update `01-architecture.md` and `06-typescript-style.md` where the code chose something
      new: polling, `hasParameter`, sizes set through the DOM, and charts drawn after the data
- [x] update `docs/99-reference/server-requests.md` with what this phase learned
- [x] move this plan to `docs/plans/completed/` (the run moves the plan at the end)
- [x] run all five checks

## Decisions made while planning

1. The cache page has a design of its own in `04-cache.md`, marked as a draft for the maintainer.
   It browses by name with `name`, `after` and `limit`. It flushes one name, a name with every
   name below it, or everything. A question comes before each flush. The page map does not
   change until the maintainer approves it. The maintainer asked the run to go on, so the draft
   does not block tasks 22 and 23. The design stays small, so a change after the review is cheap.
2. The cache page does not poll. ADR-009 names only the overview and the query log, and the
   server refuses a second browse while one runs.
3. A `viewer` sees no flush buttons, because the server refuses the flush for that role. The role
   of `POST /api/cache/flush` in `manual/api.md` of the server sets this rule.
4. The probes of the waiting panels and filters guess the names that the server will use. The
   server requests are "not designed" yet. A wrong guess keeps a panel waiting, and a one-line
   change of the probe fixes it.
5. A new helper `hasParameter` reads the parameters of a route, on the operation and on the path.
   The query log filters are parameters, and `hasRoute` and `hasField` cannot see them.
6. The chart counts `answered` as `queries - cached - blocked - failed`, never below 0. The
   server counts these four apart, but a cached failure can be in two of them.
7. The "How answered" donut shows Cached, Answered, Blocked and Failed today, and names the parts
   that wait (ADR-013, point 3). The bars and the donut say "Answered" where the page map says
   "resolved", because the server cannot split resolved from forwarded yet. `02-overview.md`
   records this note.
8. Answered and Cached use two gray steps, and Blocked and Failed use two steps of `crimson`.
   Failed is the full color. So the eye goes to what needs attention, and a state color still
   marks only its state. The colors `chart-1` to `chart-5` are deferred until a panel that uses
   them is ready.
9. The card "Slowest answers" shows the `p95_us` of the newest hour, and the worst hour of the
   range. Percentiles of hours cannot be added into one percentile of the range.
10. An hour without a bucket counts as zero, so the time axis has no holes.
11. The top lists show 10 rows and leave out the `other` row. `readTop` asks for `limit: 10`. A
    device links to the query log with that device as its filter.
12. The health line drops a `last_failure` whose revision is not newer than the running
    revision. So a later change that works clears it. A clock in state `unconfirmed` is normal
    at start, and is not a problem.
13. "Blocking is off" is a degraded problem with no link until the blocking switch of phase 03.
    If `remaining_seconds` is `null`, the line has no end time.
14. The query log pages with a one-millisecond overlap, and skips the rows it holds. The server
    sends rows of one millisecond in the order `at DESC, rowid DESC`. So this closes the gap of
    D5 in the console. A full page of one millisecond falls back to the old step. Task 16 writes
    the ADR.
15. New rows come from the newest known millisecond. A slow answer that the server writes after a
    newer row can be missed until the next first page. A cursor (D5) ends this.
16. The result word comes from `source` and `rcode`: Answered, Cached, Stale, Local, Blocked,
    Failed, and Update for a dynamic update. Failed is SERVFAIL or REFUSED. An NXDOMAIN from
    upstream is an answer. Stale and Update are not in the page map, and `03-query-log.md` notes
    them.
17. The time filter offers the last hour (default), 24 hours, 7 days, and everything the log
    holds. The device filter is an address field with the top devices as suggestions.
18. The path of one answer reads `GET /api/clients` to name the group of a query that no rule
    blocked. If a row has `upstream`, the path names it.
19. Clearing names or addresses from the log (`POST /api/queries/redact`) is deferred. The page
    map lists it, but the exit criteria do not, and it is a destructive action for its own
    design. `03-query-log.md` records it as deferred.
20. Recharts is used directly. The shadcn `chart` component writes a `<style>` element, which
    ADR-017 refuses. Recharts writes style attributes itself. The policy allows a style attribute that React
    sets in the browser, and refuses one in the prerendered HTML. So a chart draws only after its data arrives, never in prerendered
    HTML. A search of `out/**/*.html` after the build checks this.
21. The virtual table sets its sizes through the DOM in a ref callback. A scan test refuses a
    `style` prop and a `<style>` element outside `components/ui/`. The test lives in
    `tests/components/` and reuses `sourceFiles()`.
22. If `TADORU_API_URL` is set, `serve-csp` forwards `/api` to it with `node:http`, and keeps
    `set-cookie`. It does not call `fetch`, because a scan refuses `fetch(` outside `lib/api/`.
    Without the proxy, the check under the policy shows no chart and no row.
23. The range and the filters live in the query string, read inside `<Suspense>`, as the login
    page reads `next`.
24. A failed poll keeps the last data on the screen, and the poll bar names the failure. Only a
    failed first read shows the error state.
25. One poll cycle reads every route of a page in parallel, and each panel keeps its own result.
26. The range of the overview floors `now` to a whole hour in epoch milliseconds. The server keys
    each bucket by a UTC hour, and a local hour misses them in a zone such as UTC+5:30.
27. Numbers and shares use the forms of `Intl` for English: "48,210" and "18.0%". The page map
    sketch shows "48 210" and "18.0 %", but `Intl` cannot give those for English without a
    custom format. `02-overview.md` pins the choice.
28. `pnpm test:run` sets `TZ=UTC`, so the date tests give one answer on every machine. One test
    sets `Asia/Kolkata` to check the hour flooring.
29. The first page and the poll for new rows send no `to`. The server then uses its own clock, so
    a browser clock that is behind does not hide the newest rows.
30. A helper in `lib/` gives `{ key, values }`, never words. This covers `resultOf`, `pathOf`,
    `flushQuestion` and `flushSummary`, as `healthProblems` does (`06-typescript-style.md`).
31. A donut has at most 6 parts. With more than 6, it shows the top 5 and "Other", as the page map
    shows.
32. The "Show as table" switch is deferred. The approved design does not have it, and the legend
    with words already keeps a color from being alone.
33. Each ADR and each manual page goes into the commit of its change, as AGENTS.md asks. The ADR
    of the series colors is in task 13, and the ADR of paging is in task 16.
34. The check in Chrome drives headless Chrome with a CDP script in the scratchpad. If Chrome is
    not on the machine, the task marks those items skipped with a note.

## Post-Completion

Manual verification:

- The cache page and `04-cache.md` are a draft. The maintainer reviews the design. If it is
  approved, a Cache section goes into `05-page-map.md`. If not, tasks 22 and 23 change to match
  the review.
- The maintainer approves the number forms "48,210" and "18.0%", or asks for the forms of the page
  map sketch.
- Look at each page with a screen reader, and check WCAG 2.1 AA contrast of the series colors in
  both themes.
- Run the query log for an hour against a busy server, and check that no row repeats and none is
  lost between pages.
- If task 24 was skipped for want of Chrome, run the check in Chrome by hand.

Deferred to a later phase:

- The "Show as table" switch of the charts.
- The colors `chart-1` to `chart-5`, for the donuts of record types and transports.
- Clearing names or addresses from the log (`POST /api/queries/redact`).

External system updates (the maintainer decides, in the server repository):

- The names of the routes, fields and parameters for D4, D7, D8 and D9, and for the splits by
  transport and by source. The probes of task 8 then change to match.
- A cursor for the query log (D5), and the servers that recursion asked, in each row.
