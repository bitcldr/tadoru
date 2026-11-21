# The Overview

## What

The overview is the first screen. A status icon beside the title says whether the server is
healthy, and its popup names each problem. Three grouped cards give the query counts, response times and current blocklist rules. A chart
shows the queries per hour by how each was answered, and a chart under it shows the active devices
per hour. Three top lists show the busiest names, the most blocked names and the busiest devices.
A device that `clients.toml` names shows its name over its address.
Four donuts show how the queries were answered, their record types, their response codes and their
transports. Panels
that wait for the server keep their place and say so (ADR-013). The page polls with
`01-polling.md`.

## Why

A user opens the console to learn whether the server works (ADR-006). Without this page, the user
must read each settings page to find a problem, and cannot see how busy the server is.

## Routes

Each route is a query of the cache of queries (`07-server-state.md`), and one poll cycle reads them
all again in parallel. Each panel shows its own query. The keys of the hours and the top lists name
the range, and each read takes the ends of the range from the clock when it starts
(`features/overview/reads.ts`). So when one poll crosses the start of a UTC hour, a top list can
cover a range one hour later than the hours. The next poll reads them all again and heals it.

| Route                        | Role     | What the page does with the answer                                          |
| ---------------------------- | -------- | --------------------------------------------------------------------------- |
| `GET /api/health`            | Open     | Gives the problems of the status icon                                       |
| `GET /api/stats/hourly`      | Any role | Gives Query activity and the charts. `from` and `to` are epoch milliseconds |
| `GET /api/stats/latency`     | Any role | Gives Response time, where the OpenAPI document has the route               |
| `GET /api/stats/top`         | Any role | Gives the top names (`kind=domains`) and devices (`kind=clients`)           |
| `GET /api/stats/top-blocked` | Any role | Gives the top blocked names, where the OpenAPI document has the route       |
| `GET /api/blocking/sources`  | Any role | Gives the card "Rules on lists", the sum of `serving.rules`                 |
| `GET /api/info`              | Any role | Gives the start of the server and the settings that wait for a restart      |
| `GET /api/clients`           | Any role | Gives the names of the top devices, from `addresses` and `subnets`          |

- `GET /api/health` answers `live`, `revision`, `listen` and `upstreams`, and the optional parts
  `last_failure`, `blocking`, `blocking_disabled`, `dnssec`, `clock`, `certificates`,
  `discovery` and `zones`. A part is absent in the normal case.
- `GET /api/stats/hourly` answers the hours that have counts, oldest first:
  `{ hour, queries, blocked, cached, failed, counting, behind, p50_us, p95_us, p99_us }`.
  `counting` is `true` for the current hour, and for the hour before it until the server folds
  it, which the server counts from the rows of the query log. `behind` is `true` where such an
  hour gives only what the last fold counted, which can be minutes behind its rows: a very busy
  hour, or an hour a short time after a restart. `behind` is never `true` without `counting`.
  `hour` is the start of a UTC hour in epoch milliseconds. A `from` after `to` answers 400. A
  query log that does not run answers 503. The page also uses `devices`, `qtypes`, `rcodes`, `transports`,
  `failures`, and the sources `stale`, `synthesized`,
  `forwarded`, `recursed`, `local` and `authoritative`, the part of `local` with the AA bit. The
  schema `Hour` of `manual/api.md` in the server repository says what each one counts. A query has
  one source, so `cached`, `stale`, `synthesized`, `forwarded`, `recursed`, `local` and `blocked`
  add up to `queries`. An hour that an older build counted has none of these fields. `devices` is
  also absent for an hour where no question names a client, and for an hour first counted with
  `store_clients` off.
- `GET /api/stats/latency` answers `{ answers, queries, since, counting, behind, p50, p95, p99 }`
  for the same `from` and `to`. Each percentile is a band `{ from_us, to_us }`, the band of time
  that holds it. `from_us` is inside the band, and `to_us` is outside it. The last band, 10 s and
  more, has no `to_us`. The bands of the hours add up, so the percentiles are of the whole range.
  `answers` counts the answers that the bands hold. It is less than `queries` where hours keep no
  bands, such as hours that an older build counted. `since` is the start of the oldest hour with
  bands, and is absent where no hour has them. The three bands are absent where `answers` is 0.
  `counting` is `true` where an hour of the range is still being counted, as on
  `GET /api/stats/hourly`. Every range of the overview ends now, so it is nearly always `true`, and
  the card does not use it. `behind` is `true` where such an hour is behind its rows, as on
  `GET /api/stats/hourly`. A query log that does not run answers 503.
- `GET /api/stats/top` answers `{ ranks, names_since, names_missing }` since contract 3
  (ADR-055). `ranks` is `[{ key, queries, blocked }]`, busiest first. One last row with the key
  `other` sums the rest. The page sends `limit=10`. `names_since` is the start of the oldest hour
  of the range whose list names a key, and the server leaves it out where no hour names one.
  `names_missing` is `true` where a later hour with questions names no key. The page gives notes
  from both where names were lost ("How far back a list reaches"). A body without `ranks`, as
  from a server of contract 2, gives a problem of the type `console/bad-body`.
- `GET /api/stats/top-blocked` answers `{ names, exact, names_since, names_missing }`. `names` is
  `[{ key, blocked }]`, most blocked first, with one last `other` row. The page sends `limit=10`.
  `names_since` and `names_missing` follow the blocked names. `exact` is `false` where an hour of
  the range holds a part of its list of blocked names, or none, so it is `false` too where
  `names_missing` is `true`. A body without `names` gives a problem of the type
  `console/bad-body`.
- A server that keeps no lists answers 503 to `GET /api/blocking/sources`.

## Design

### The route functions

Each read takes its parameters, then an optional `AbortSignal`, then `send`, and returns a
`Result`. The generated client builds the query string. It leaves out an `undefined` value and
encodes the rest.

- `readHealth(signal?, send?)` in `lib/api/health.ts`.
- `readHourly({ from, to }, signal?, send?)` and `readTop({ list, from, to, limit }, ...)` in
  `lib/api/stats.ts`. `readTop` takes `list` as `names` or `devices`, and sends it as `domains`
  or `clients`. It gives the whole answer, `TopRanks`, so the cache keeps `names_since` too.
  `topQuery` adds the ends of the range that it asked for, as `TopRead`.
- `readLatency({ from, to }, signal?, send?)` in `lib/api/stats.ts` gives the whole answer,
  `Latency`. `latencyQuery(range)` reads it under `keys.latency(range)`, and adds the ends of the
  range that it asked for, as `LatencyRead`. The card needs `from` to tell whether `since` is later
  than the first hour of the range.
- `readTopBlocked({ from, to, limit }, ...)` in `lib/api/stats.ts` gives the whole answer,
  `TopBlocked`. `topBlockedQuery` adds the ends of the range, as `TopBlockedRead`.
- `readBlocklists(signal?, send?)` in `lib/api/blocklists.ts`.
- `readInfo(signal?, send?)` in `lib/api/info.ts`.
- The queries: `healthQuery`, `infoQuery` and `sourcesQuery` in `lib/api/`, because other pages
  read those keys too. `hourlyQuery(range)`, `latencyQuery(range)`, `topQuery(list, range)` and
  `topBlockedQuery(range)` in `features/overview/reads.ts`, because they hold the rule of the
  range.

### The format helpers

`lib/format.ts` takes the language as a parameter and uses `Intl.NumberFormat`.

- `formatCount(n, lang)` gives "48,210".
- `formatShare(part, whole, lang)` gives "18.0%". A whole of 0 gives "0%".
- `formatDuration(microseconds, lang)` gives "0.1 ms", "14 ms" or "1.2 s". Below 1 ms, it gives
  one decimal. Below 1 second, it gives whole milliseconds. From 1 second, it gives seconds with
  one decimal. The rounded value selects the form, so 999.6 ms gives "1.0 s". A time under
  0.05 ms, 0 included, gives "<0.1 ms", because "0.0 ms" says that the answer took no time
  (decision 146 of the maintainer).
- `durationParts(microseconds, lang)` gives the number and the unit of `formatDuration` apart,
  such as `{ value: "14", unit: "ms" }` or `{ value: "<0.1", unit: "ms" }`. The cards draw the
  unit smaller than the number.
- `formatClock(ms)` gives "21:40:12", and `formatDateTime(ms)` gives "2026-10-18 21:40:12". Both
  use `date-fns` in the time zone of the browser.

The page map sketch shows "48 210" and "18.0 %". `Intl` cannot give those forms for English
without a format of our own. So the console uses the forms that `Intl` gives for English:
"48,210" and "18.0%". The maintainer approves this choice, or asks for the forms of the sketch.

### The time range

The range is `24h`, `7d` or `30d`, from `?range=`. `parseRange(text)` gives `24h` for another
value. The range control reads the query string inside `<Suspense>`, as the login page reads
`next`.

The range control and the poll bar share one row, the range at the left and the poll bar at the
right. The row wraps, so on a narrow screen the poll bar goes under the range. The range control
goes to the panels as a prop, because the poll bar belongs to the poll of the panels.

`rangeOf(range, now)` in `lib/polling/overview-range.ts` gives `{ from, to }`. `to` is `now`. `from` is
`now` floored to a whole hour in epoch milliseconds, minus 23, 167 or 719 hours. So `from` is a
UTC hour, as each `hour` of the server is. The local `startOfHour` of `date-fns` is not used. In
a time zone such as UTC+5:30, it misses every bucket.

### The status icon

`healthProblems(health, now)` in `features/overview/health.ts` gives a list of
`{ key, level, values, href?, setting? }`. `setting` is the key of `?setting=` of the link, so the
settings page opens at that setting (ADR-064). An empty list means "All systems normal". `now` is the clock of
the browser. It gives the end time of a timed disable, and the days left of a certificate.
`healthLevel(problems)` gives the worst level: `failing`, `degraded` or `normal`.

| Part of `Health`                         | Problem                            | Level    | Link                                  |
| ---------------------------------------- | ---------------------------------- | -------- | ------------------------------------- |
| `blocking.ok` false                      | "2 of 3 blocklists serve no rules" | failing  | `/blocklists/`                        |
| `blocking_disabled` with a time          | "Blocking is off until 21:40"      | degraded | none (ADR-020)                        |
| `blocking_disabled` with no time         | "Blocking is off"                  | degraded | none (ADR-020)                        |
| `blocking_disabled` in another state     | Its `state`                        | degraded | none (ADR-020)                        |
| `blocking_disabled` with `enabled` false | "Blocking is off in blocking.toml" | degraded | `/settings/blocking/?setting=enabled` |
| `certificates[]` with `ok` false         | Its `state` and the days left      | by state | `/settings/node/`                     |
| `dnssec.ok` false                        | "DNSSEC validation fails"          | failing  | `/settings/dns/`                      |
| `clock.state` is `wrong`                 | "The clock of the server is wrong" | failing  | none                                  |
| `discovery.ok` false                     | "Encrypted DNS is not advertised"  | degraded | `/settings/node/`                     |
| `zones[]` not empty                      | The zone and its `reason`          | degraded | none                                  |
| `secrets[]` not empty                    | The secret and its `reason`        | degraded | none                                  |
| `last_failure.revision` > `revision`     | "A change was refused"             | degraded | `/settings/history/`                  |

- A certificate that is `expired` is failing. The states `expires_soon`, `reload_failed`,
  `renewal_failing`, `waiting_for_acme` and `waiting_for_files` are degraded. A PKCS #12 file
  is in the state `waiting_for_files` before its first read. It waits for its first certificate,
  as `waiting_for_acme` does. The leads agreed this level on 2026-11-17.
- A refused read of the files is `reload_failed`, also before the first certificate. Then
  nothing serves, and `expires_at` is absent, so the problem gives no `count`. A certificate that
  serves also reads `reload_failed` where the password of its PKCS #12 file changed while a
  revision landed. Then nothing was refused, and the next read takes the password. The line of
  help of `reload_failed` holds for each of these cases.
- A certificate gives its `file`, and `count`, the whole days left, when `expires_at` is known.
  When the server says why the certificate failed, in `problem`, the problem gives those words in
  `detail`. The popup shows them under the words of the console.
  The key names its state, such as `overview.health.certificate.expired`. A state that the
  console does not know gives `overview.health.certificate.other` with the `state`, and is
  degraded.
- A certificate with the `file` `pki/self-signed/current` is the one that the server makes itself
  (`tls_self_signed`). In the states `expired`, `expires_soon` and `renewal_failing`, its line of
  help is `overview.health.help.certificate.selfSigned.<state>`, not the help of ACME or of the
  files. It names the causes of that source: a busy store, a write that failed and a clock that
  the server does not trust yet. The server reports a blocked renewal as `renewal_failing`, so
  `expires_soon` means that no renewal ran, such as with no store in `pki/self-signed/` (07.01
  task 13c, decision 836).
- Each zone gives one problem, with the `zone` and the `reason` of the server.
- Each secret of the node that does not read gives one problem, with its `name`. The key names its
  `reason`, one of the 15 words of the server, such as `overview.health.secret.wrong_mode`. A reason
  that the console does not know gives `overview.health.secret.other` with the `reason`. The line of
  help follows the group of the reason, as in the table of the troubleshooting page of the server:
  `mode`, `owner`, `kind`, `directory_kind`, `value`, `unread`, `unsettled`, or `other`. The problem links to the row of
  the secret, `/settings/node/?setting=<name>` (07.01 task 12). The server sends no value, so none can show.
- A `last_failure` at or below the running revision is not a problem. A later change that works
  clears it.
- A clock in the state `unconfirmed` is normal at start, and is not a problem.
- If `remaining_seconds` of `blocking_disabled` is `null`, blocking is off with no end, and the
  line has no end time. An end time on another day gives the date too: "2026-10-19 17:00".
- A state of `blocking_disabled` other than `on` and `off` comes from a newer server. Blocking may
  not work, so it is degraded, and the popup names the state.
- Since phase 03, the problem of blocking comes from the blocking switch in the top bar, when
  the switch has a state (ADR-020). The overview keeps the health answer with the time of its
  read. At each render, `lineProblems(read, clock, current)` gives the problems with the switch.
  So a change of the switch shows in the icon at once. The design is in
  `docs/03-filter/01-blocking-switch.md`.
- The icon takes the color and the shape of the worst level: a cross in `crimson` for failing, a
  warning sign in `ochre` for degraded, and a check mark in `pine` for normal (ADR-056).
- The icon sits beside the title "Overview", in place of the health line above the cards.
- The icon is a button. Its name is "Health of the server:" and the summary of
  `healthSummary(problems)`: "All systems normal", "2 problems need your attention", or "1 part of
  the server fails", which counts the problems that fail. A pointer that rests on it for 300 ms
  opens its popup. A tap, a click, Enter and Space open it too. It is a popover, as for `CodeTip`,
  because the hover card of shadcn does not open on a tap, and the keyboard cannot reach its links.
- The popup has the summary as its title, with the icon. Under it are the problems, each on its
  own row, and then the line "Running since 2026-10-24 08:11". Each problem has a second line in
  the muted color under it, from `problemHelp(problem)`: the key of the problem under
  `overview.health.help`, with its values, or the `help` of the problem where it has its own. A
  zone that takes no update has the help of its `state` (`off`, `stopped`, `at_files`,
  `unsettled`, `frozen`, or `other` for a state of a newer server), because a stopped zone answers
  SERVFAIL for every name and a zone turned off answers none. It says what the problem means for the devices of the
  network and what to do, with an example where it helps, and defines each term at its first use,
  such as DNSSEC, ACME and a dynamic update. The words of the server, such as why a certificate
  failed, come right under the problem, with a line at their left, so they stand apart from the
  line of help. A popup taller than the screen, such as one with many problems on a phone, scrolls
  inside. The maintainer asked for this on 2026-11-06 (decision 241). It is 20rem wide, and never wider
  than the screen, so it fits at 360 px.
- Before the first read, the icon is a gray circle. If the first read fails, the icon is a
  question mark in `crimson`, the color of an error. Its popup says "The health of the server is
  not known", names the problem, and has "Try again". A polite live line beside the icon says
  "Reading the health of the server", and then the words of a failure, so a screen reader hears
  both. After a "Try again" that works, the popup stays open with the answer, and the focus goes
  to its title. A later failure keeps the last state, and the poll bar names it.

### What runs

`GET /api/info` gives the version, the build, the start time and the node name. The
overview reads it with the health answer, and keeps it in `HealthRead` as `info`. A failed read
keeps the info of the read before, so a short failure does not hide a restart that waits. On an
older server with no route, `info` stays `null`, and the popup shows no more than before.

- `runningPhrase(info, readAt)` in `features/overview/info.ts` gives the last line of the popup:
  "Running since 2026-10-24 08:11". The start is the time of the read minus `uptime_seconds`, not
  `started_at`. A machine with no clock of its own can start at a wrong time, and the uptime does
  not move with a clock correction.
- The version and the build are in the sidebar since 2026-11-04 (ADR-056). They are its last
  line, under the user menu (ADR-061, `docs/01-foundation/01-shell.md`).
- `restartProblem(info)` gives one degraded problem when `waits_for_restart` is not empty: "1
  saved setting waits for a restart of the server", with a link to `/settings/node/`.
  `lineProblems` puts it last.
- The top bar reads `infoQuery` of `GET /api/info`, and shows "Node dns1" before the blocking
  switch. A save of `node.toml` marks the query stale (`afterChange`), and so does a rollback. The
  overview reads it when it opens and on its poll. With no node name, the top bar shows no name.

### The cards

`overviewCards(hours)` in `features/overview/card-data.ts` gives the figures from the hourly read.
`latencyCard(latency)` gives the response times from their own read, and `rulesCard(sources)`
gives the current rule count from its own read. Three cards group the figures by meaning (ADR-060):

- Query activity shows Queries, Blocked with its share, and Answered from cache as a share.
  Queries sums `queries`, Blocked sums `blocked`, and the cache share divides summed `cached` by summed `queries`.
  Beside the title, "Last 24 hours", "Last 7 days" or "Last 30 days" names the range, as on
  Response time, and the list of the figures has that line as its description (decision 185 of
  the maintainer).
- Response time shows p50, p95 and p99 of the whole range, from `GET /api/stats/latency`
  (decisions 150 and 179 of the maintainer, ADR-063). Beside the title, "Last 24 hours", "Last 7 days" or
  "Last 30 days" names the range. The list of the three figures has that line as its description
  (`aria-describedby`). p50 means that half the answers took less than that time. p95 means 95 of
  100, and p99 means 99 of 100. Each label has a tip with its meaning.
  Each figure is the upper edge of its band after "<", such as "<1.8 ms" for the band from 1.33 ms
  to 1.78 ms (`bandParts`). The edge is rounded up, so the sign stays true. It has one decimal
  under 10 ms, whole milliseconds up to 1 s, one decimal up to 10 s and whole seconds after that.
  The last band, 10 s and more, shows its lower edge after "≥": "≥10 s". Where `answers` is less than
  `queries`, the server left hours out, and a note under the figures says so. Where `since` is later
  than the first hour of the range, the note names it: "The times count from 14:00 on" (decision
  161). Else the hours left out come later, such as an hour that a damaged file holds, and the note
  says "Some hours of this range have no times." Where every question is counted, a later `since`
  is only a quiet first hour, and the card has no note. The time in the note is a span that does
  not wrap, and ranges of 7 or 30 days include the date. The card has no note of `counting`,
  because every range ends now, so an hour is nearly always still being counted (review RC-002).
  Where `behind` is `true`, a second gray note says "The times of the newest hours can be a few
  minutes behind the query log." It shows beside the note of `since` or of `some`, or alone
  (decision 212 of the maintainer, "A note of an hour that is behind" below). A range with no
  queries says "No queries in this range". A range with queries and no bands says "No hour of this
  range has times". Both show the note of `behind` under their line too, because an hour with no
  bucket before its first fold counts no query yet and is behind all the same (Athena BH-A-001).
- A server without the route keeps the card in its place with "Arrives with a later Tadoru
  release" (ADR-013). The page reads the times only where the OpenAPI document has the route, and
  the card loads while the document loads (`latencyPanel`).
- Blocklists shows Rules on lists, the sum of `serving.rules`, labeled "Current count".
  The count does not depend on the selected range. A 503 of the blocklists gives "No blocklists".
  The server names no problem type for that 503, so any 503 gives it.

Each card has the same five parts, in this order: the title, the labels, the figures, the notes
and the link. The title is a heading at 600. A label is small gray text at 400, at the bottom of its
row, so it sits right above its figure. The figure is large text at 600 in tabular figures, and
it never breaks. When a poll changes a figure, its changed digits roll (`RollingNumber`, see "The
rolling figures" in `01-polling.md`). A time shows its unit, "ms" or "s", smaller and gray beside
the number (`durationParts` in `lib/format.ts`). A note is a small gray line under the figures: the
share of Blocked, "Current count", and the notes of Response time. A thin
line separates the link from the rest. The empty line and the states of the read take the place
of the labels, the figures and the notes.

Until the server gave percentiles of a range, the card showed the times of the latest hour. The
latest hour sat beside the title, and a line under the figures named the slowest hour of the range
(decision 150). Each range that ends now has the same latest hour, so a change of the range did
not change the figures. The maintainer then asked on 2026-11-05 for the times of the whole range,
with the range beside the title (decision 179). The line of the slowest hour went too, because the
chart under the cards shows each hour. Query activity covers the range too, so it names the range
in the same place (decision 185). Blocklists shows a current count, which the range does not
change, so it names no range. The form "<1.8 ms" of a band stays (decision 184).

The range sits beside the title, in the row of the title, as the legend of a chart does (`aside` of
`PanelSection`). The three cards share that row, so the figures of all three stay on one line. A
caption over the labels would need a row of its own in all three cards.

The figures show one edge of the band and not both, such as "1.4-1.8 ms". At 1280 px with the
sidebar open, and at 360 px, a column of the card is about 80 to 90 px wide. Two edges do not fit
there on one line, and neither does a word, such as "under 1.8 ms". A figure of five signs, such as
"<0.43", runs into the next figure at 1280 px, so a figure has four signs at most. The console
already shows "<0.1 ms" for a time under 0.05 ms, so "<" has a meaning on the page.

From 1280 px (`xl`), the three cards sit side by side, in the shares 6, 4 and 2 of the width.
Query activity gets the most room, because two of its three figures are counts that can have
seven digits. Response time has three short times, and Blocklists has one count. Blocklists is
never narrower than its content, so a count such as 1,234,567 stays whole. The cards then share five rows through subgrids. So a label that wraps, such as
"Answered from cache", moves the figures of all three cards down together, and the cards have one
height. The row of the notes takes the rest of the height, so the links line up at the bottom.
Under 1280 px, the cards are one column, and each has its own height.

"Open query log" keeps the selected range. "Inspect slow queries" keeps the range and sorts by duration, highest first.
The query log supports 24 hours, 7 days and 30 days. "Open blocklists" opens `/blocklists/`.
The links stay available while the figures load or fail. Response time and Blocklists keep their
own loading and error states, so a failed hourly read hides neither the times nor the count.

Each card has its own loading and error state. The error state names the problem and has a
small "Try again" button, which reads the whole page again (`PanelFailure` in
`components/feedback/states.tsx`). While a read runs, the button is disabled, because a click
would do nothing.

### The chart

- `hourlySeries(hours, from, to)` in `features/overview/series.ts` gives one point per hour, in steps
  of 3,600,000 ms from `from`. An hour without a bucket gives 0, so the time axis has no holes.
- Each point has `cached`, `answered`, `blocked` and `failed`. `answered` is
  `queries - cached - blocked - failed`, and never below 0. The server counts these four apart,
  but a cached failure can be in two of them.
- The chart is stacked bars with one axis, drawn with Recharts directly. The shadcn `chart`
  component writes a `<style>` element, which ADR-017 refuses.
- Recharts writes style attributes. So a chart draws only in the browser, after its data arrives.
  The prerendered HTML holds its loading state, and no markup of Recharts.
- Colors: Answered and Cached are two steps of `muted-foreground`, the normal mass. Blocked and
  Failed are two steps of `crimson`, and Failed is the full color. Each chart has a legend with
  words, so a color is never alone. ADR-018 gives the tokens and their values.
- The time axis names every third hour in the range of 24 hours, and the first hour of each day
  in a longer range. `axisTicks(points, range)` in `features/overview/series.ts` picks them in the time
  zone of the browser. The tip of a bar gives its hour, its queries, and the count of each part.
  The queries are the count of the server, as on the cards. The server can count one query in two
  parts, such as a cached failure. `answered` is what is left of the queries, and it never goes
  below 0, so in such an hour the parts add up to more than the queries.
- A range with no query shows "No queries in this range" in place of the chart.
- The chart has the title of the panel as its name, in the `title` of the chart, as the chart of
  devices has. A line for a screen reader only gives `queriesSummary(points, range)` in
  `features/overview/series.ts`: the hour with the most queries, and the hours with the most
  blocked and the most failed queries. Each is the oldest hour of a tie, and a count that no hour
  has gives no line.
- Recharts sets its styles through the DOM, which the policy allows. The build has one
  `index.html` with no page in it, so no style attribute of a page reaches the HTML (ADR-045).
- Where an hour that the chart draws has `behind`, a gray note under the bars names the oldest
  such hour: "The counts from 14:00 on can be a few minutes behind the query log." The time is a
  span that does not wrap, and ranges of 7 or 30 days include the date, as in the note of Response
  time. Where no hour of the chart is behind and `behind` of `GET /api/stats/latency` is `true`,
  the note names no hour: "The counts of the newest hours can be a few minutes behind the query
  log." `chartBehind(hours, from, to, latencyBehind)` in `features/overview/series.ts` gives the
  note, or null, and `behindFrom` the oldest hour. The note sits under the state of the panel, so
  a range with no queries shows it under its line too (Zeus decision 218, Athena BH-A-002).

### A note of an hour that is behind

The server counts the newest hour from the rows of the query log, up to 10 seconds behind them, and
marks it with `counting`. In a very busy hour, of more than 30,000 rows, or a short time after a
restart, it gives only what its last fold counted, which can be minutes behind the rows, and marks
the hour with `behind` too. Then the query log shows rows that the chart and the times do not count
yet. The maintainer chose on 2026-11-06 that the page says so (decision 212).

Response time shows the note from `behind` of `GET /api/stats/latency`, and the chart of queries
from `behind` of the hours that it draws. The cards of Query activity sum the same hours, and the
note of the chart sits right under them, so they have no note of their own.

The hourly read leaves out an hour with no bucket before its first fold, though the latency read
counts it as behind. So the chart also takes the note from the latency read, with no hour named.
The two reads poll at different moments, so for a few seconds one of them can say behind and the
other not. The note follows each read as it comes.

`counting` gives no note, and `behind` does. Every range ends now, so `counting` is nearly always
`true`, and a note of it would show at all times and say nothing (review RC-002). `behind` is rare,
so its note shows only when the figures really lag. The words say "can be a few minutes behind",
because the server does not tell how far behind an hour is. The server can also mark an hour of
more than 30,000 rows as `behind` after a restart, though it is folded, until its first fold.

### The chart of devices

- `deviceSeries(hours, from, to)` in `features/overview/device-series.ts` gives one point per
  hour, as `hourlySeries` does, with `devices` of the hour. An hour without a bucket, or with no
  query, gives 0, because no device asked.
- An hour with queries and no `devices` gives `null`. The server leaves the field out for an hour
  that an older build counted, an hour first counted with `store_clients` off, and an hour where
  no question names a client. Such an hour has no bar. A faint band in `muted` fills its whole
  height, so it looks different from an hour with no device. `uncountedSpans(points)` gives each
  run of such hours, and each run is one `ReferenceArea`. Its tip says "Not counted", and
  `devicesNote(points)` gives a gray line under the chart.
- The chart is bars with one axis, under the chart of queries, because two scales on one chart
  mislead. `timeAxis(points, range, lang)` in `features/overview/series.ts` gives the time axis of
  both charts, and both axes of counts are `Y_AXIS_WIDTH` (60 px) wide, so their hours line up.
  The chart is 10rem high.
- The bars take `series-devices`, a gray of their own (ADR-057), because a device count is not a
  state and `muted-foreground` is the color of Cached. The legend in the title row names the bars,
  "Devices", and the band, "Not counted", where the range has such an hour.
- The tip of an hour gives its hour and its devices, or "Not counted". Recharts drops an entry with
  a null value from its tip and then hides the tip, so the chart sets `filterNull` to `false`, and
  `pointAt(points, label)` takes the point from the label of the active hour.
- A device that `clients.toml` names counts once. A device with no name counts once for each
  address, so a phone with temporary IPv6 addresses can count more than once.
- The chart has the title of the panel as its name, in the `title` of the chart. A line for a
  screen reader only gives `devicesSummary(points, range)`: the busiest hour with its devices, and
  how many hours were not counted.
- `devicesEmpty(points)` gives the line in place of the chart where no hour has a count above 0:
  "No queries in this range", or the note where hours with queries have no count.
- The page draws the chart where the probe of its panel is ready. The hours come from the read of
  `GET /api/stats/hourly`, so the chart shares the loading and error state of the chart of
  queries.

The page map says "resolved" for a part of the bars and of the donut. The console says
"Answered", because the server cannot split resolved from forwarded yet.

### The top lists and the donut

- `topRows(ranks)` in `lib/top-rows.ts` leaves out the `other` row. The `select` of each list
  gives it the `ranks` of the answer. The read asks for 10 rows, so the server sends no more.
  Each row has the key, the queries and the blocked queries.
- The top tables use TanStack Table. Names and addresses use the mono face. A device links to
  the query log of that device, over the same range: 24 hours, 7 days or 30 days. `deviceHref(address, range)` in `lib/top-rows.ts`
  builds the link, such as `/queries/?range=7d&device=<address>`, and encodes the colons of an
  IPv6 address.
- The tables of names and devices have three columns: the name or the device, the queries, and
  the blocked share. A long name is cut with an ellipsis, and its full text is in the `title` of
  its cell.
- One poll cycle reads the three top lists with `limit=10`, beside the other routes. Each list has
  its own loading and error state. A list with no rows says "No queries in this range", or its
  note where it has one.
- A list that lost names has a gray note under its rows, as "How far back a list reaches" says.
- A device that `clients.toml` names shows its name, as "The names of the top devices" says.
- The top blocked names sit between the two other lists. `blockedRows(names)` in
  `lib/top-rows.ts` leaves out the `other` row. The table has two columns: the name, and its
  blocked queries, 8rem wide so that "Blocked queries" fits on one line. A list with no row says "No blocked queries in this range", or its note where it
  has one. The page reads the list only where the probe of its panel is ready (`panelReady` in
  `features/overview/waiting.ts`). A server without the route answers 404, which would fail the
  panel in place of its waiting line. A poll does not read a query that waits.
- `donutParts(parts)` in `features/overview/donuts.ts` gives every part, biggest first. A part of 0 is
  left out. Each part has its number and its percent for the legend. The percent has one decimal.
  The tenths that rounding leaves go to the parts with the biggest remainders, so the percents of
  one donut add up to 100. A donut has at most 6 parts. `fixedParts(parts)` does the same in the
  order given, for the donuts of categories below.
- The "How answered" donut has six parts by source, which add up to the queries (decision 140 of
  the maintainer, ADR-059). `sourcesDonut(hours)` gives them, in the order of the ring: Cached
  (`cached`, `stale` and `synthesized`), Authoritative (`authoritative`), Written by this server
  (`local` less `authoritative`, never below 0), such as a REFUSED of the server, Blocked,
  Forwarded (`forwarded`) and Resolved (`recursed`). `SOURCE_LOOKS` gives their looks: Cached and
  Blocked keep the words and the colors of their parts of the chart, and Cached has its own
  meaning. The other four take `category-1`, `category-2`, `category-5` and `category-4`, which no
  part of the chart uses. The order is fixed, so each part keeps its place and its color.
- The Cached of the donut also holds the stale and the synthesized answers, so it can be more than
  the card "Answered from cache" and the Cached of the chart.
- A question of an older build has no AA bit. So in the hour of an upgrade, answers from a zone
  can show as Written by this server, not as Authoritative.
- Failed is a response code, not a source: a SERVFAIL can come from a forwarded, a resolved or a
  written answer. So it is no part. `failedPhrase(donut)` gives a line under the ring where some
  failed. `failures` of an hour counts every code of a failure: not blocked, with a code other than
  NOERROR and NXDOMAIN, such as SERVFAIL, REFUSED or NOTIMP. `failed` counts SERVFAIL alone. Where
  each hour of the range has `failures`, the line gives their sum, "12 queries failed, so their
  devices got no records, only the code of an error, such as SERVFAIL or REFUSED.", and the link
  "Show failed queries" under it opens the query log with the result Failed (`?result=failed`,
  which asks the server for `failure=true`) over the same choice of range. The log can hold fewer
  rows than the line counts: it keeps its rows for less time than the hourly counts
  (`retention_days` and `retention_mib`), and its range starts that long before now, not at the
  start of an hour. Where an hour that an older build counted has no `failures`, the line counts SERVFAIL alone, "3
  queries failed with SERVFAIL.", as before, with no link. `sourcesDonut` gives `failures` as null
  then.
- An hour that an older build counted has no sources. Its cached and blocked queries keep their
  parts, and the rest of its queries are `missing`, with the line "120 queries have no source."
  under the legend, as for the record types (`SOURCES_DONUT`).
- `howAnswered(view, hours)` chooses the donut from the view of the probe `answerParts` (`forwarded`
  in `Hour`) and the hours, and the page only draws it. While the OpenAPI document loads, the donut
  shows its gray bars. Where the probe waits, the donut keeps its four parts of the chart: Cached,
  Answered, Blocked and Failed, with the words and the colors of the chart (ADR-018), biggest first
  (`answeredDonut`), and the line "Authoritative, resolved and forwarded arrive with a later Tadoru
  release." Where it is ready, the donut has the parts by source and the line of the failed
  queries.
- The legend sits beside the ring when the panel is 21rem wide or more, and under the ring in a
  narrower panel. A container query decides, so the width of the panel counts, not of the
  window. Each row of the
  legend gives the swatch, the words, the number and the percent of its part. `partDetail(part, look, lang)` in `features/overview/donuts.ts` gives
  the words, the number, the percent, the meaning and the facts of a row, of its popover and of a
  tip. `look` is the `PartLook` of the part: its words or its code, its meaning, such as "Answered
  from a zone of this server", its color, and its `facts`, the lines of its popover. `ANSWER_LOOKS`,
  `TYPE_LOOKS` and `TRANSPORT_LOOKS` and `SOURCE_LOOKS` give them, and `Donut` takes them as `looks`.
- Each row of the legend is a button that opens a popover (decision 216). The maintainer asked
  on 2026-11-06 for the description in a popover, with more information where it helps. Zeus chose
  the rest: the row keeps its look, and the popover opens on a click, a tap, Enter and Space, not
  on a resting pointer, which still lights the part. Escape and a press outside close it, and the
  focus goes back to the row. The popover has the words and the swatch of the part as its title,
  the meaning as its description, the number as "Queries" and the percent as "Share of the ring",
  the facts of the part, and then what the part holds under "It holds" where the donut gives it,
  so a fact defines a term, such as the time to live, before a row uses it (decision 241). It is
  at most as wide as the screen, so it fits at 360 px. The meaning left the row and lives only in
  the popover, so the legend is shorter (decision 221 of the maintainer).
- Where the popover does not fit under its row, it moves up only as far as it must to fit on the
  screen, over its row and the rows near it (`collisionAvoidance` with `shift`, and `sticky`). The
  default flips it to the top of the row, over the rows above and the ring. So the ring stays in
  view where the popover fits. The positioner of `PopoverContent` takes no such option, so `donut.tsx` draws the popup
  with its look. A popover taller than the screen, such as the one of Written by this server
  on a short phone, covers the ring and scrolls inside (`max-h-(--available-height)`), so no line
  is cut off.
- `openedAfter(now, key, open)` gives the part whose popover is open after a row opens or closes.
  A row that opens takes the place of another, and a row that closes clears only itself. The page
  draws a popover open only where `openPart(parts, opened)` gives its key, so a part that leaves
  the ring at a poll closes its popover. `litPart(parts, pointed, opened)` gives the part that the
  ring and the legend light: the part under the pointer, or else the part of the open popover.
- `groups` of a donut gives the rows of a part that holds other parts, as `GroupRow`: words or a
  code, a count, and a line of what it is where the row needs one. `sourcesDonut` gives the rows of
  Cached where an hour of the range has sources: "In its time to live" (`cached`), "Past its time
  to live" (`stale`) and "Made from a denial proved before" (`synthesized`). They add up to Cached.
- Each part by source has its facts, from the words of the server for its count in `Hour` and in
  its manual. The first fact says in plain words what the part means, and defines each term at
  its first use, such as time to live (TTL), zone, upstream server and root server. The last
  fact starts with "For example" and says when the part happens on a home network, and what the
  user can do about it where that helps (decision 241). Cached also says what an answer past its
  TTL and a denial proved before are, that the server counts a TTL as at most a day by default
  (`maximum_ttl`), and that it keeps an answer three more days after that for an outage
  (`stale_ttl`). Written by this server says that most of its answers hold only a
  response code, and has one line for each of REFUSED, SERVFAIL and FORMERR, each with what it
  means and an example: a device outside "Who can use the resolver" or "Who can use the
  encrypted resolver", a server that did not reply in time, and a query with two questions.
  Forwarded and Resolved each say that an answer that fails the DNSSEC check goes out as SERVFAIL
  and counts in them: a Bogus answer keeps the source of its resolution, and is never Written by
  this server. Blocked names each kind of rule that blocks, also a blocked name of the group of
  the device, and still says that a name blocked on its question reaches no upstream server (the
  alias test of a blocklist runs after an upstream answered). `SOURCE_FACTS` names the facts of each part. The four parts of the chart on
  an older server have no fact.
- The maintainer asked on 2026-11-06 for more context in each popover, with an example of when
  the part happens, because some users do not know DNS well (decision 241). A long popover keeps
  a short first sentence, and its example is a line of its own, so it reads at 360 px.
- A part above 0 whose percent rounds to 0.0 shows "<0.1%", so a part that is there never reads
  as 0.
- The hole of "How answered" gives the queries of the range, the number of the card "Queries", with
  the word "queries" under it, where every query has a source. The parts by source add up to it.
  In the four parts of an older server, the hole gives the queries too, and the percents stay
  shares of the sum of the parts, which can be more than the queries: the server can count one
  query in two parts, such as a cached failure, and `answered` never goes below 0.
- The pointer on a part of the ring shows a tip, and the pointer that leaves the part closes it.
  On a phone, a tap on a part shows its tip, and a second tap on the same part closes it. A press
  outside the ring, or Escape, closes it too. The tip gives the words, the number, the percent and
  the meaning of the part, in the look of the tip of the chart. When the legend is under the ring,
  the tip sits beside the ring, in the row of the ring, and a tall tip makes that row taller.
  When the legend is beside the ring, the tip sits under the ring. So it never covers the hole or
  the legend.
- The part of the tip grows outward by 6 px, and the other parts fade to 45%. Its row of the
  legend gets the `muted` background. The pointer on a row of the legend does the same, without a
  tip, because the row and its popover hold those words.
- The ring takes no keyboard focus, and a screen reader skips it. The rows of the legend and their
  popovers hold every word and number of the tip, so the keyboard and the screen reader miss
  nothing. The maintainer asked for the tip on 2026-11-01.
- The legend has the title of the panel as its name. A line for a screen reader gives the queries
  of the hole and the biggest part with its percent (`donutSummary`).
- A donut draws only in the browser, after its data arrives, as the chart does.

### The names of the top devices

The server counts the addresses that asked, so `GET /api/stats/top?kind=clients` gives an
address in each `key`. The maintainer asked on 2026-11-05 that the list name the devices of
`clients.toml` (decision 193). The console names each address from `GET /api/clients`, with the
names of today.

- `deviceNames(policy)` in `features/overview/device-names.ts` gives the name of the device that
  picks an address, or `null`. It copies the order of the server, `Clients::of_address` of its
  `core` crate, and of "Which entry wins" in its `manual/clients.md`. An `addresses` entry that is
  the address wins first. Then the narrowest `subnets` entry that holds the address wins. The place
  of an entry in the file changes nothing.
- An address matches by its bits, so two forms of one IPv6 address give one device. An address of
  one family never matches an entry of the other. A `subnets` entry with no prefix, which the server
  gives for a subnet of one address, holds that address only.
- An `arrived_on` entry names the address of this server that a query came to. A top list does not
  keep that address, so a device that only `arrived_on` picks keeps its address in the list. So
  does an address that no entry picks.
- The list names an address by `addresses` and `subnets` alone. The server names a query by more:
  a client subnet that a sender in `ecs_trust` claims, and the client that a trusted proxy names.
  So behind such a sender, or behind a proxy whose client no device picks, the name of a row can
  differ from the name that the query log gives each query.
- A named row shows the name, and the address under it in the muted gray, both in the mono face.
  The full width of the column is too narrow for both on one line, even on a wide screen, so the
  address takes a second line. Each line is cut on its own, so a long name never hides the address.
  The `title` of the cell gives both. A row with no name shows its address alone, as before.
- Each row of the top devices is 40 px high, the most that the design system allows: 2 px of
  padding over and under, the name on a line of 20 px, and the address at 13 px on a line of
  16 px. A row with the address alone has the same height. So the rows line up, and the list does
  not grow when the names arrive. The other two lists keep their rows of one line.
- The link of a row still filters the query log by the address, because the query log reads
  `device` as an address.
- The read of the devices is the query of `devicesQuery()` in `lib/api/devices.ts`, which the
  devices page reads too. The list shows its addresses at once, and the names when the read
  arrives. Each poll reads the devices again, so a change of `clients.toml` shows at the next poll.
  The read has no panel, so a failure fails no panel and no poll bar. A failed first read leaves
  the addresses. A later failed read keeps the names of the last read, because the query keeps its
  data after a failed read.
- A row names the device that picks the address today. A device added after the queries of the
  range names them too, and a device whose entry changed names only its addresses of today. A
  renamed device shows its new name for the whole range, and the addresses of a removed device show
  alone. The query log keeps the name that each query had.

### The donuts of record types, response codes and transports

- `typesDonut(hours)` sums `qtypes` over the range into six parts, in this order: A, AAAA, HTTPS,
  PTR, TXT and Other. Other holds every other type and the `other` of the server. A type keeps
  its place on the ring and its color at each read, so the parts keep the order and are not
  sorted by size. Each code has its plain description beside it, from `recordTypeInfoKey` of
  `lib/query-rows.ts`, such as "IPv6 address". It shows in the popover of the row, which touch and
  the keyboard open, and in the tip of the ring. The popover of each of the five types has a fact
  that says what a record of the type holds, and an example of when a device asks for it
  (decision 241). The popover of Other gives examples of the types that it can hold, and Other has its rows under "It holds"
  (`groups`): the five biggest types with their counts and their descriptions, the first by name
  in a tie, then the rest as one row, such as "3 more types", and the `other` of the server last,
  as "Rarer types". `typeInfo(name)` gives the description of a type, or a plain line for a number
  with no name, such as `TYPE65280`, and for a name that the console does not describe.
- `codesDonut(hours)` sums `rcodes` into six parts in the same way, in this order: NOERROR,
  NXDOMAIN, SERVFAIL, REFUSED, FORMERR and Other. Other holds every other code and the `other` of
  the server, the codes past the 16 most frequent of an hour. The donut follows the donut of
  record types, and takes its shades. Each code has the plain description of the query log beside
  it, from `responseCodeInfoKey` of `lib/query-rows.ts`, such as "The name does not exist." for
  NXDOMAIN. The popover of NOERROR says that an empty answer and a name that blocking answers with
  0.0.0.0 carry it too. The popover of NXDOMAIN says that a blocked name counts there only where
  blocking answers that the name does not exist. The popover of SERVFAIL says that the chart of
  queries shows these queries as Failed. NXDOMAIN, SERVFAIL, REFUSED and FORMERR end with the
  example of the query log (`queries.path.rcodeExample`). Other has its rows under "It holds", as
  the record types do, and `codeInfo(name)` gives the line of each code, or a plain line for a
  number with no name, such as `RCODE23`, and for a name that the console does not describe.
  `namedDonut` and `otherRows` in `features/overview/donuts.ts` hold the rules that the two donuts
  share.
- `transportsDonut(hours)` sums `transports` into seven parts, in this order: UDP, TCP, DoT, DoH,
  DoH3, DoQ and Other. DoH3 is `h3`, DNS over HTTPS on HTTP/3, a transport of its own since server
  11.05 task 21. An hour that an older build counted holds those queries in `https`, and its `h3`
  is 0. Each has a meaning, such as "DNS over TLS, encrypted". `TransportKey` is `keyof
HourTransports`, so a transport that a newer server adds fails the type check of
  `TRANSPORT_LOOKS` until it has its look. Until then, and on a console older than its server, such
  a transport goes to Other, in `category-other` (decision 222 of the maintainer). The popover of
  Other gives the name and the count of each such transport, so the page never hides what it
  cannot name.
- The popover of each of the six transports says first how the transport works, and gives an
  example of a device that uses it, such as a phone with its "Private DNS" for DoT (decision 241).
  Then it names the settings of the node where the server answers it, by their labels on the page of the node, and the port that an address there takes
  where it names none. `TRANSPORT_LISTENERS` holds them: `listen` with 5300 for UDP and TCP, and
  devices ask on 53, `tls_listen` with 853, `https_listen` with 443 and `http_listen` with 8053
  for DoH, the local socket of DoH too, `http3_listen` with UDP 443 for DoH3, and `quic_listen`
  with 853. The popover of DoH ends with a line that says that an hour of an older release holds
  its queries over HTTP/3 in DoH too. The facts take the ports as values, and a test holds each
  port to the description of its setting in the OpenAPI document.
- `TYPES_DONUT`, `CODES_DONUT` and `TRANSPORT_DONUT` hold the looks of a donut with the key of its line of the
  missing queries, and the page spreads them into `Donut`.
- The hole gives the sum of the parts, the queries that the donut counts. An hour that an older
  build counted has no `qtypes`, no `rcodes` and no `transports`, so its queries have no part. A question
  written with `store_clients` off has no transport either, so the transports of an hour can sum
  to less than its queries. Those queries are `missing`, and a gray line under the legend says how
  many: "120 queries have no record type." Where no part has a count, the line takes the place of
  "No queries in this range". `CountedDonut` holds the parts, the hole and `missing`.
- The colors use the neutral gray ramp of ADR-060, in the same fixed order for the three donuts.
  The tokens are `category-1` to `category-5` and `category-other`. The transports have six parts
  besides Other, so DoQ takes `category-6`, a shade between `category-5` and `category-other`
  (ADR-078).
  Each swatch is written out in full in `donuts.ts`, because Tailwind finds only a whole class name.
  A part of 0 leaves the ring, and its neighbors meet. Gray shades can be close.
  The legend with words, numbers, tips and separators identifies each part.
  Cached and Blocked in "How answered" keep their colors from the chart of queries.
- `donutSummary(donut, looks, missing, lang)` gives the line for a screen reader: the queries "in
  all", or "The ring counts" where some queries have no part, and the biggest part with its
  percent, the first in the order of the parts in a tie. `missingPhrase(key, missing)` gives the
  line of the missing queries, or none for 0. `Donut` is generic over the keys of its parts, so
  each part has its look.

### Waiting panels

`hasParameter(spec, method, path, name)` joins `hasRoute` and `hasField` in
`lib/api/capabilities.ts`. It reads the `parameters` of the operation and of the path. The query
log uses it for its filters. The probes of the panels are data, in `features/overview/waiting.ts`.

| Panel                   | Probe                                       | Request |
| ----------------------- | ------------------------------------------- | ------- |
| Top blocked names       | `hasRoute("GET", "/api/stats/top-blocked")` | D7      |
| Active devices per hour | `hasField("Hour", "devices")`               | D8      |
| Record types            | `hasField("Hour", "qtypes")`                | D9      |
| Response codes          | `hasField("Hour", "rcodes")`                | none    |
| Transports              | `hasField("Hour", "transports")`            | none    |
| Parts of How answered   | `hasField("Hour", "forwarded")`             | none    |
| Response time           | `hasRoute("GET", "/api/stats/latency")`     | none    |

The probes name the route and the fields of the server. A wrong name keeps a panel waiting, and a
change of one line fixes it. A waiting panel keeps its title and place, and says "Arrives with a
later Tadoru release".

The probes meet the names of the OpenAPI document of the server on `main` (54811de8), so none
changed.

`WaitingPanel` in `features/overview/waiting-panel.tsx` draws one. `probeView(api, probe)` in
`lib/api/capabilities.ts` gives what it shows: gray bars while the OpenAPI document loads, or the
waiting line. The filters of the query log use the same function. A document that the console
cannot read keeps the panel waiting. A panel that the console draws gives its content as the
children of `WaitingPanel`, which shows them in place of the waiting line where the probe is
ready. A panel without children keeps its waiting line, also with a ready probe. The top blocked
names, the active devices per hour, the record types, the response codes and the transports draw. The parts of "How
answered" wait for their task.

### Deferred

- A "Show as table" switch for the charts. The approved design does not have it, and the legend
  with words already keeps a color from being alone.

### How far back a list reaches

The lists of the oldest hours go first, to the share of `retention_mib` that the lists may take,
and the counts stay (server ADR-320). An hour counted with `store_names` or `store_clients` off,
or a purge, keeps no list either. So a top list can name less than the cards count.

`names_since` alone does not say that names were lost. A quiet hour has no list too, so a quiet
night gives a later `names_since` and loses nothing. The schema `TopList` of the server gives the
rule. `namesNotes(hours, read, range)` in `features/overview/names-reach.ts` holds it, with the
hours of `GET /api/stats/hourly`. `listNotes(read, hours, range)` gives the notes of a list as the
page shows them, and none before the first read of the list. A list can show two notes, the older
hours first:

| Case                                               | Note                        |
| -------------------------------------------------- | --------------------------- |
| An hour with questions starts before `names_since` | `overview.top.reachSince`   |
| An hour with questions, and no `names_since`       | `overview.top.reachNone`    |
| `names_missing` is `true`, with `names_since`      | `overview.top.reachMissing` |
| None of these, such as a quiet night               | No note                     |

- Only the hours of the read of the list count, from its `from` to its `to`. A poll that crosses
  the start of an hour can read the hours one hour before the list, and that hour is not part of
  the list.
- The time of `reachSince` is the hour of `names_since`, as the note of Response time gives its hour: the
  time of day in the range "24 hours", and the date too in a longer range (`hourTime`).
- The time of `reachMissing` is the hour of `names_since` too. The lost hours come after it,
  and the server does not say which hours they are.
- Without the hours, the list has only the note of `names_missing`, because the server gives it.
  A failed read of the hours fails its own panels.
- A later hour with questions and no list, such as with `store_names` off after `names_since`,
  is a loss too. `names_missing` of `GET /api/stats/top` says so, for each list on its own: the
  names follow `store_names`, and the devices follow `store_clients`. "Clear names" or "Clear
  devices" without a purge keeps the folded lists, so it can clear only the lists of the newest
  hours. A purge gives `reachSince` or `reachNone`. `exact` of
  `GET /api/stats/top-blocked` does not fit: it is about the blocked names, and an hour of 1001
  blocked names makes it false.
- A server before `names_missing` leaves the field out. Then the list has no note of the later
  hours, as before.
- Each note is a line of its own under the rows. A list with no row has no `names_since`, so it
  has one note at most, `reachNone`, and shows it in place of "No queries in this range".

The top blocked names have a rule of their own, `blockedNotes(hours, read, range)`, and
`blockedListNotes` as the page shows them. Their `names_since` and `names_missing` follow the
blocked names, so the hours count their blocked queries, not all of them. A range that blocks
nothing in its first hours then loses no name. `exact` says more: it is `false` where an hour holds
a part of its list, such as an hour of more than 1000 blocked names. Each case has one note.
`blockedSince` and `blockedMissing` can show together, the older hours first, as on the other
lists:

| Case                                                        | Note                          |
| ----------------------------------------------------------- | ----------------------------- |
| An hour with blocked queries starts before `names_since`    | `overview.top.blockedSince`   |
| An hour with blocked queries, and no `names_since`          | `overview.top.blockedNone`    |
| `names_missing` is `true`, with `names_since`               | `overview.top.blockedMissing` |
| `exact` is `false`, and no note above                       | `overview.top.blockedInexact` |
| None of these, such as a range that blocks nothing at first | No note                       |

- The notes of `names_since` have keys of their own, because their words also name an older
  Tadoru release. Right after the upgrade to a server with the route, the older hours have no
  list of blocked names, because the older release kept none.
- The words of `blockedMissing` name an older Tadoru release too, because an older build can
  count a later hour, and not the size of the query log, because the size takes the oldest hours
  first.
- `exact` is `false` for each case above, because each hour that lost its names holds no list.
  Each note above already says that the list misses names, so the note of `exact` shows only
  where no other note shows. With the hours, it then means an hour that holds a part of its list:
  an hour of more than 1000 blocked names, or the hour that holds now while the server counts it.
- The note of `exact` names no cause, because until the hours are read, or when their read
  fails, it can also stand for `blockedSince` or `blockedNone`: an hour before `names_since`, or
  a range with no `names_since`. The manual names the causes.
- Without the hours, the note of `names_missing` shows, or else the note of `exact`, because the
  server gives both.
- A server before `names_missing` of `TopBlocked` leaves the field out. Then the list has no note
  of the later hours, and the note of `exact` covers them, as before.

### Words on the screen

| Key                                             | Text                                                                                                                                                                             |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `overview.range.24h`                            | 24 hours                                                                                                                                                                         |
| `overview.range.7d`                             | 7 days                                                                                                                                                                           |
| `overview.range.30d`                            | 30 days                                                                                                                                                                          |
| `overview.range.label`                          | Time range                                                                                                                                                                       |
| `overview.health.label`                         | Health of the server: {{summary}}                                                                                                                                                |
| `overview.health.loading`                       | Reading the health of the server                                                                                                                                                 |
| `overview.health.unknown`                       | The health of the server is not known                                                                                                                                            |
| `overview.health.normal`                        | All systems normal                                                                                                                                                               |
| `overview.health.degraded_one`                  | {{count, number}} problem needs your attention                                                                                                                                   |
| `overview.health.degraded`                      | {{count, number}} problems need your attention                                                                                                                                   |
| `overview.health.failing_one`                   | {{count, number}} part of the server fails                                                                                                                                       |
| `overview.health.failing`                       | {{count, number}} parts of the server fail                                                                                                                                       |
| `overview.health.blocklists`                    | {{failing}} of {{total}} blocklists serve no rules                                                                                                                               |
| `overview.health.blockingOff`                   | Blocking is off                                                                                                                                                                  |
| `overview.health.blockingTill`                  | Blocking is off until {{time}}                                                                                                                                                   |
| `overview.health.blockingState`                 | Blocking is in the state {{state}}                                                                                                                                               |
| `overview.health.dnssec`                        | DNSSEC validation fails                                                                                                                                                          |
| `overview.health.clock`                         | The clock of the server is wrong                                                                                                                                                 |
| `overview.health.discovery`                     | Encrypted DNS is not advertised                                                                                                                                                  |
| `overview.health.refused`                       | A change was refused                                                                                                                                                             |
| `overview.health.restart_one`                   | {{count, number}} saved setting waits for a restart of the server                                                                                                                |
| `overview.health.restart`                       | {{count, number}} saved settings wait for a restart of the server                                                                                                                |
| `overview.running`                              | Running since {{since}}                                                                                                                                                          |
| `overview.health.certificate.expired`           | The certificate {{file}} has expired                                                                                                                                             |
| `overview.health.certificate.expires_soon`      | The certificate {{file}} expires in {{count}} days                                                                                                                               |
| `overview.health.certificate.expires_soon_one`  | The certificate {{file}} expires in {{count}} day                                                                                                                                |
| `overview.health.certificate.reload_failed`     | The certificate {{file}} could not be read                                                                                                                                       |
| `overview.health.certificate.renewal_failing`   | The certificate {{file}} could not be renewed                                                                                                                                    |
| `overview.health.certificate.waiting_for_acme`  | The certificate {{file}} waits for its first ACME order                                                                                                                          |
| `overview.health.certificate.waiting_for_files` | The certificate {{file}} waits for its first read                                                                                                                                |
| `overview.health.certificate.other`             | The certificate {{file}} is in the state {{state}}                                                                                                                               |
| `overview.health.zone`                          | The zone {{zone}} takes no update: {{reason}}                                                                                                                                    |
| `overview.cards.queries`                        | Queries                                                                                                                                                                          |
| `overview.cards.blocked`                        | Blocked                                                                                                                                                                          |
| `overview.cards.share`                          | {{share}} of queries                                                                                                                                                             |
| `overview.cards.cached`                         | Answered from cache                                                                                                                                                              |
| `overview.cards.rules`                          | Rules on lists                                                                                                                                                                   |
| `overview.cards.noLists`                        | No blocklists                                                                                                                                                                    |
| `overview.cards.activity`                       | Query activity                                                                                                                                                                   |
| `overview.cards.responseTime`                   | Response time                                                                                                                                                                    |
| `overview.cards.blocklists`                     | Blocklists                                                                                                                                                                       |
| `overview.cards.currentRules`                   | Current count                                                                                                                                                                    |
| `overview.cards.openQueries`                    | Open query log                                                                                                                                                                   |
| `overview.cards.slowQueries`                    | Inspect slow queries                                                                                                                                                             |
| `overview.cards.openBlocklists`                 | Open blocklists                                                                                                                                                                  |
| `overview.cards.last.24h`                       | Last 24 hours                                                                                                                                                                    |
| `overview.cards.last.7d`                        | Last 7 days                                                                                                                                                                      |
| `overview.cards.last.30d`                       | Last 30 days                                                                                                                                                                     |
| `overview.cards.p50`                            | p50                                                                                                                                                                              |
| `overview.cards.p95`                            | p95                                                                                                                                                                              |
| `overview.cards.p99`                            | p99                                                                                                                                                                              |
| `overview.cards.p50Info`                        | Half the answers in this range took less than this time. For example, under 0.1 ms is common where most answers come from the cache.                                             |
| `overview.cards.p95Info`                        | 95 of 100 answers in this range took less than this time. The slower ones often went to another server, which takes longer than the cache.                                       |
| `overview.cards.p99Info`                        | 99 of 100 answers in this range took less than this time. A high value can point to a slow internet link, or a slow server that this one asks.                                   |
| `overview.cards.latencySince`                   | The times count from <time>{{time}}</time> on. An older Tadoru release counted the hours before it, but kept no times that add up over a range.                                  |
| `overview.cards.latencyNone`                    | No hour of this range has times. An older Tadoru release counted its hours, but kept no times that add up over a range.                                                          |
| `overview.cards.latencySome`                    | Some hours of this range have no times.                                                                                                                                          |
| `overview.cards.latencyBehind`                  | The times of the newest hours can be a few minutes behind the query log.                                                                                                         |
| `overview.chart.title`                          | Queries per hour, by answer                                                                                                                                                      |
| `overview.chart.summary`                        | The most queries in one hour: {{queries, number}}, at {{time}}.                                                                                                                  |
| `overview.chart.blockedSummary`                 | The most blocked queries in one hour: {{blocked, number}}, at {{time}}.                                                                                                          |
| `overview.chart.failedSummary`                  | The most failed queries in one hour: {{failed, number}}, at {{time}}.                                                                                                            |
| `overview.chart.behind`                         | The counts from <time>{{time}}</time> on can be a few minutes behind the query log.                                                                                              |
| `overview.chart.behindNewest`                   | The counts of the newest hours can be a few minutes behind the query log.                                                                                                        |
| `overview.series.cached`                        | Cached                                                                                                                                                                           |
| `overview.series.answered`                      | Answered                                                                                                                                                                         |
| `overview.series.blocked`                       | Blocked                                                                                                                                                                          |
| `overview.series.failed`                        | Failed                                                                                                                                                                           |
| `overview.top.names`                            | Top names                                                                                                                                                                        |
| `overview.top.blocked`                          | Top blocked names                                                                                                                                                                |
| `overview.top.devices`                          | Top devices                                                                                                                                                                      |
| `overview.top.name`                             | Name                                                                                                                                                                             |
| `overview.top.device`                           | Device                                                                                                                                                                           |
| `overview.top.queries`                          | Queries                                                                                                                                                                          |
| `overview.top.blockedShare`                     | Blocked                                                                                                                                                                          |
| `overview.top.blockedCount`                     | Blocked queries                                                                                                                                                                  |
| `overview.top.noBlocked`                        | No blocked queries in this range                                                                                                                                                 |
| `overview.top.blockedSince`                     | The list counts from {{time}} on. An older Tadoru release kept no list for the hours before it. The size of the query log, the privacy settings or a clear can also take a list. |
| `overview.top.blockedNone`                      | This range has no list. An older Tadoru release kept none for its hours. The size of the query log, the privacy settings or a clear can also take a list.                        |
| `overview.top.blockedMissing`                   | Some hours after {{time}} have no list. An older Tadoru release kept none for them. The privacy settings or a clear can also take a list.                                        |
| `overview.top.blockedInexact`                   | Some hours of this range hold only part of their blocked names, or none.                                                                                                         |
| `overview.top.reachSince`                       | The list counts from {{time}} on. Older hours lost their lists to the size of the query log, to the privacy settings or to a clear in the query log.                             |
| `overview.top.reachNone`                        | This range has no list. Its hours lost their lists to the size of the query log, to the privacy settings or to a clear in the query log.                                         |
| `overview.top.reachMissing`                     | Some hours after {{time}} lost their lists to the privacy settings or to a clear in the query log.                                                                               |
| `overview.meaning.cached`                       | Answered from the cache, with no question to another server                                                                                                                      |
| `overview.meaning.answered`                     | Every other answer: from a zone, from another server, from the cache past its time to live, or a refusal of this server                                                          |
| `overview.meaning.blocked`                      | Blocked by a blocklist, a rule, or a blocked name of the group of the device                                                                                                     |
| `overview.meaning.failed`                       | SERVFAIL: no records, only the code of an error, for example because no server replied in time                                                                                   |
| `overview.donut.answered`                       | How answered                                                                                                                                                                     |
| `overview.parts.cached.meaning`                 | Answered from the cache of this server, the answers that it got before                                                                                                           |
| `overview.parts.authoritative.label`            | Authoritative                                                                                                                                                                    |
| `overview.parts.authoritative.meaning`          | Answered from a zone of this server                                                                                                                                              |
| `overview.parts.resolved.label`                 | Resolved                                                                                                                                                                         |
| `overview.parts.resolved.meaning`               | Found by this server, from the root servers down                                                                                                                                 |
| `overview.parts.forwarded.label`                | Forwarded                                                                                                                                                                        |
| `overview.parts.forwarded.meaning`              | Sent to an upstream server                                                                                                                                                       |
| `overview.parts.written.label`                  | Written by this server                                                                                                                                                           |
| `overview.parts.written.meaning`                | An answer that this server wrote itself, such as a refusal                                                                                                                       |
| `overview.parts.failed_one`                     | {{count, number}} query failed with SERVFAIL, so its device got no records, only the code of an error.                                                                           |
| `overview.parts.failed`                         | {{count, number}} queries failed with SERVFAIL, so their devices got no records, only the code of an error.                                                                      |
| `overview.parts.failures_one`                   | {{count, number}} query failed, so its device got no records, only the code of an error, such as SERVFAIL or REFUSED.                                                            |
| `overview.parts.failures`                       | {{count, number}} queries failed, so their devices got no records, only the code of an error, such as SERVFAIL or REFUSED.                                                       |
| `overview.parts.showFailed`                     | Show failed queries                                                                                                                                                              |
| `overview.parts.missing_one`                    | {{count, number}} query has no source. An older Tadoru release counted it, but not by source.                                                                                    |
| `overview.parts.missing`                        | {{count, number}} queries have no source. An older Tadoru release counted them, but not by source.                                                                               |
| `overview.donut.queries_one`                    | query                                                                                                                                                                            |
| `overview.donut.queries`                        | queries                                                                                                                                                                          |
| `overview.donut.waitingParts`                   | Authoritative, resolved and forwarded arrive with a later Tadoru release.                                                                                                        |
| `overview.donut.total_one`                      | {{count, number}} query in all.                                                                                                                                                  |
| `overview.donut.total`                          | {{count, number}} queries in all.                                                                                                                                                |
| `overview.donut.counted_one`                    | The ring counts {{count, number}} query.                                                                                                                                         |
| `overview.donut.counted`                        | The ring counts {{count, number}} queries.                                                                                                                                       |
| `overview.donut.biggest`                        | The biggest part is {{part}}, with {{share}}.                                                                                                                                    |
| `overview.donut.info.queries`                   | Queries                                                                                                                                                                          |
| `overview.donut.info.share`                     | Share of the ring                                                                                                                                                                |
| `overview.donut.info.holds`                     | It holds                                                                                                                                                                         |
| `overview.parts.cachedKinds.fresh`              | In its time to live                                                                                                                                                              |
| `overview.parts.cachedKinds.stale`              | Past its time to live                                                                                                                                                            |
| `overview.parts.cachedKinds.synthesized`        | Made from a denial proved before                                                                                                                                                 |
| `overview.typeParts.other`                      | Other                                                                                                                                                                            |
| `overview.typeParts.otherMeaning`               | Every other record type                                                                                                                                                          |
| `overview.typeParts.missing_one`                | {{count, number}} query has no record type. An older Tadoru release counted it, but not by record type.                                                                          |
| `overview.typeParts.missing`                    | {{count, number}} queries have no record type. An older Tadoru release counted them, but not by record type.                                                                     |
| `overview.typeParts.numbered`                   | A type with no name, by its number                                                                                                                                               |
| `overview.typeParts.unknown`                    | A type that this console does not describe                                                                                                                                       |
| `overview.typeParts.more_one`                   | {{count, number}} more type                                                                                                                                                      |
| `overview.typeParts.more`                       | {{count, number}} more types                                                                                                                                                     |
| `overview.typeParts.serverOther`                | Rarer types                                                                                                                                                                      |
| `overview.typeParts.serverOtherInfo`            | Past the 32 most frequent types of an hour, which the server does not name                                                                                                       |
| `overview.transportParts.udp.label`             | UDP                                                                                                                                                                              |
| `overview.transportParts.udp.meaning`           | Plain DNS over UDP, which anybody on the network can read                                                                                                                        |
| `overview.transportParts.tcp.label`             | TCP                                                                                                                                                                              |
| `overview.transportParts.tcp.meaning`           | Plain DNS over TCP, which anybody on the network can read                                                                                                                        |
| `overview.transportParts.tls.label`             | DoT                                                                                                                                                                              |
| `overview.transportParts.tls.meaning`           | DNS over TLS, encrypted                                                                                                                                                          |
| `overview.transportParts.https.label`           | DoH                                                                                                                                                                              |
| `overview.transportParts.https.meaning`         | DNS over HTTPS, encrypted                                                                                                                                                        |
| `overview.transportParts.h3.label`              | DoH3                                                                                                                                                                             |
| `overview.transportParts.h3.meaning`            | DNS over HTTPS on HTTP/3, encrypted                                                                                                                                              |
| `overview.transportParts.quic.label`            | DoQ                                                                                                                                                                              |
| `overview.transportParts.quic.meaning`          | DNS over QUIC, encrypted                                                                                                                                                         |
| `overview.transportParts.other.label`           | Other                                                                                                                                                                            |
| `overview.transportParts.other.meaning`         | A transport that this console does not know yet                                                                                                                                  |
| `overview.transportParts.missing_one`           | {{count, number}} query has no transport. An older Tadoru release did not record its transport, or the privacy settings left it out.                                             |
| `overview.transportParts.missing`               | {{count, number}} queries have no transport. An older Tadoru release did not record their transports, or the privacy settings left them out.                                     |
| `overview.devices`                              | Active devices per hour                                                                                                                                                          |
| `overview.devicesCount`                         | Devices                                                                                                                                                                          |
| `overview.devicesUnknown`                       | Not counted                                                                                                                                                                      |
| `overview.devicesSummary`                       | The most devices in one hour: {{devices, number}}, at {{time}}.                                                                                                                  |
| `overview.devicesUncounted_one`                 | {{count, number}} hour was not counted.                                                                                                                                          |
| `overview.devicesUncounted`                     | {{count, number}} hours were not counted.                                                                                                                                        |
| `overview.devicesNote`                          | Some hours with queries have no count of devices. An older Tadoru release did not record it, or the privacy settings left it out.                                                |
| `overview.qtypes`                               | Record types                                                                                                                                                                     |
| `overview.transports`                           | Transports                                                                                                                                                                       |
| `overview.waiting`                              | Arrives with a later Tadoru release                                                                                                                                              |
| `overview.noQueries`                            | No queries in this range                                                                                                                                                         |

The words of the donut of response codes:

| Key                                  | Text                                                                                                                                                                                              |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `overview.rcodes`                    | Response codes                                                                                                                                                                                    |
| `overview.codeParts.other`           | Other                                                                                                                                                                                             |
| `overview.codeParts.otherMeaning`    | Every other response code                                                                                                                                                                         |
| `overview.codeParts.otherExample`    | For example, NOTIMP answers a kind of request that this server does not take.                                                                                                                     |
| `overview.codeParts.missing_one`     | {{count, number}} query has no response code. An older Tadoru release counted it, but not by response code.                                                                                       |
| `overview.codeParts.missing`         | {{count, number}} queries have no response code. An older Tadoru release counted them, but not by response code.                                                                                  |
| `overview.codeParts.facts.NOERROR`   | Most answers carry it, also an empty one, where the name exists but has no record of the type asked. A blocked name carries it too, because blocking answers with the address 0.0.0.0 by default. |
| `overview.codeParts.facts.NXDOMAIN`  | A blocked name counts here only where blocking is set to answer that the name does not exist. That is not the default.                                                                            |
| `overview.codeParts.facts.SERVFAIL`  | The chart of queries shows these queries as Failed.                                                                                                                                               |
| `overview.codeParts.numbered`        | A code with no name, by its number                                                                                                                                                                |
| `overview.codeParts.unknown`         | A code that this console does not describe                                                                                                                                                        |
| `overview.codeParts.more_one`        | {{count, number}} more code                                                                                                                                                                       |
| `overview.codeParts.more`            | {{count, number}} more codes                                                                                                                                                                      |
| `overview.codeParts.serverOther`     | Rarer codes                                                                                                                                                                                       |
| `overview.codeParts.serverOtherInfo` | Past the 16 most frequent codes of an hour, which the server does not name                                                                                                                        |

The lines of the popovers of the donuts, under the meaning of a part (decisions 216 and 241):

| Key                                       | Text                                                                                                                                                                                                                                                                                                                                                                                                       |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `overview.parts.cached.fact`              | Each answer stays in the cache for its time to live (TTL), the seconds that the owner of the name sets. This server counts the TTL as at most a day by default. After that, it keeps the answer for three more days, so it can still answer when your internet link is down.                                                                                                                               |
| `overview.parts.cached.kinds`             | An answer past its TTL goes out only when no new answer comes in time. A denial proved before is a signed proof that a range of names does not exist.                                                                                                                                                                                                                                                      |
| `overview.parts.cached.example`           | For example, a phone opens the same site twice in a minute, and the second answer comes from the cache. Many answers past their TTL can show that your internet link or the upstream servers were down.                                                                                                                                                                                                    |
| `overview.parts.authoritative.fact`       | A zone is a set of names and their records that this server holds, such as the names under home.arpa. This server answered from it and asked no other server. The Zones page lists your zones. This server also holds some names of its own, such as localhost, and counts them here.                                                                                                                      |
| `overview.parts.authoritative.example`    | For example, a laptop asks for nas.home.arpa, and your zone home.arpa holds its address. The answer comes at once, even when your internet link is down.                                                                                                                                                                                                                                                   |
| `overview.parts.written.fact`             | This server wrote this answer itself, with no zone behind it. Most of these answers hold only a response code, the word that says how the question went, such as these three:                                                                                                                                                                                                                              |
| `overview.parts.written.refused`          | REFUSED: the server would not answer this question for this device. For example, a device outside "Who can use the resolver" in This node asks for a name on the internet. If the device is yours, add its address, or its subnet, a range of addresses, to that list, or to "Who can use the encrypted resolver" when it asks over DoT, DoH or DoQ.                                                       |
| `overview.parts.written.servfail`         | SERVFAIL: the server could not get an answer. For example, no server that it asks replied in time.                                                                                                                                                                                                                                                                                                         |
| `overview.parts.written.formerr`          | FORMERR: the question breaks the rules of DNS. For example, a program sent one query with two questions.                                                                                                                                                                                                                                                                                                   |
| `overview.parts.blocked.fact`             | A rule matched the name: a blocklist, a blocked name or a pattern on the Rules page, or a blocked name of the group of the device. The device got the blocked answer, by default the one of "Answer to a blocked name" in Blocking, such as 0.0.0.0, so it cannot reach that name. A name that the device asked for, and that is blocked, never goes to an upstream server, the server that this one asks. |
| `overview.parts.blocked.example`          | For example, a TV asks for the name of an ad server and gets 0.0.0.0, so it shows no ad. If a site that you need stops working, find its blocked names in the Query log, and add them to "Allowed names" on the Rules page.                                                                                                                                                                                |
| `overview.parts.forwarded.fact`           | An upstream server is a resolver, a DNS server that finds answers for others, that this server asks, such as one of the "Forwarders" in DNS. The cache had no current answer, so this server sent the question there and passed the answer on.                                                                                                                                                             |
| `overview.parts.forwarded.dnssec`         | An answer that fails the DNSSEC check, the check of the signatures that prove that an answer is real, goes out as SERVFAIL and counts here.                                                                                                                                                                                                                                                                |
| `overview.parts.forwarded.example`        | For example, a laptop opens a site whose answer is not in the cache, or whose TTL ended. The server asks a forwarder, and then keeps the answer in the cache for the next device.                                                                                                                                                                                                                          |
| `overview.parts.resolved.fact`            | In the recurse mode of "Resolution mode" in DNS, this server finds each answer itself, with no forwarder. It asks the root servers, the servers at the top of DNS, and then the servers of each level below. It starts at the closest servers that it already knows.                                                                                                                                       |
| `overview.parts.resolved.dnssec`          | An answer that fails the DNSSEC check, the check of the signatures that prove that an answer is real, goes out as SERVFAIL and counts here.                                                                                                                                                                                                                                                                |
| `overview.parts.resolved.example`         | For example, the first time a device asks for www.example.com, the server asks a root server where com is. It then asks a server of com where example.com is, and a server of example.com for the address.                                                                                                                                                                                                 |
| `overview.typeParts.facts.A`              | An A record holds an IPv4 address of the name, four numbers such as 192.0.2.10.                                                                                                                                                                                                                                                                                                                            |
| `overview.typeParts.examples.A`           | For example, a laptop asks for the A record of example.com before it opens the site.                                                                                                                                                                                                                                                                                                                       |
| `overview.typeParts.facts.AAAA`           | An AAAA record holds an IPv6 address of the name, the newer and longer form, such as 2001:db8::10.                                                                                                                                                                                                                                                                                                         |
| `overview.typeParts.examples.AAAA`        | For example, a phone asks for the A and the AAAA records of a site at the same time, and uses the address that connects first. Without IPv6 on your network, it uses the A record.                                                                                                                                                                                                                         |
| `overview.typeParts.facts.HTTPS`          | An HTTPS record tells a browser how to reach the HTTPS service of the name, such as its ports and whether it speaks HTTP/3.                                                                                                                                                                                                                                                                                |
| `overview.typeParts.examples.HTTPS`       | For example, a recent browser or an Apple device asks for it beside A and AAAA before it opens a site. Many names have no HTTPS record, and the answer is then empty.                                                                                                                                                                                                                                      |
| `overview.typeParts.facts.PTR`            | A PTR record holds the name of an address, the reverse of an A record. A device asks for it to show a name in place of an address.                                                                                                                                                                                                                                                                         |
| `overview.typeParts.examples.PTR`         | For example, a computer asks for the PTR record of 192.168.1.20 to show the name of that device. While "Answer private reverse names" in DNS is on, this server answers for private addresses itself, and no question goes to the internet. The answer is empty, unless a zone of yours holds the name.                                                                                                    |
| `overview.typeParts.facts.TXT`            | A TXT record holds free text, such as a proof of who owns a domain or the mail rules of the domain.                                                                                                                                                                                                                                                                                                        |
| `overview.typeParts.examples.TXT`         | For example, a mail server on your network asks for the TXT records of a domain to read which servers can send mail for it.                                                                                                                                                                                                                                                                                |
| `overview.typeParts.otherExample`         | For example, MX names the mail servers of a domain, SRV names the host and the port of a service, and SOA gives the facts of a zone.                                                                                                                                                                                                                                                                       |
| `overview.transportParts.udp.about`       | UDP sends each question as one short message, with no connection first. It is the fastest way to ask, and the most common.                                                                                                                                                                                                                                                                                 |
| `overview.transportParts.udp.example`     | For example, most phones, TVs and computers ask over UDP. Some move to encrypted DNS by themselves when this server offers it.                                                                                                                                                                                                                                                                             |
| `overview.transportParts.udp.fact`        | An address of "DNS addresses" in This node that names no port takes port {{listen}}. Devices ask on port 53, so give the address that they use with port 53.                                                                                                                                                                                                                                               |
| `overview.transportParts.tcp.about`       | TCP opens a connection first, and then sends the question. It is slower than UDP, but it carries a large answer.                                                                                                                                                                                                                                                                                           |
| `overview.transportParts.tcp.example`     | For example, a device asks again over TCP when an answer was too large for UDP, such as a long list of TXT records.                                                                                                                                                                                                                                                                                        |
| `overview.transportParts.tcp.fact`        | It comes to the "DNS addresses" too, on port {{listen}} where an address names none.                                                                                                                                                                                                                                                                                                                       |
| `overview.transportParts.tls.about`       | DoT sends DNS inside TLS, the encryption of HTTPS sites, on a port of its own. Others on the network cannot read the names that a device asks for.                                                                                                                                                                                                                                                         |
| `overview.transportParts.tls.example`     | For example, an Android phone asks over DoT when its "Private DNS" names this server. The server needs a certificate for that name.                                                                                                                                                                                                                                                                        |
| `overview.transportParts.tls.fact`        | An address of "DNS over TLS addresses" in This node that names no port takes port {{tls_listen}}.                                                                                                                                                                                                                                                                                                          |
| `overview.transportParts.https.about`     | DoH sends DNS inside HTTPS, the way a browser loads a web page. Others on the network cannot read it, and it looks like other web traffic.                                                                                                                                                                                                                                                                 |
| `overview.transportParts.https.example`   | For example, a browser whose secure DNS names the DoH address of this server, or an iPhone with an encrypted DNS profile for this server, asks over DoH.                                                                                                                                                                                                                                                   |
| `overview.transportParts.https.fact`      | An address of "DNS over HTTPS addresses" in This node that names no port takes port {{https_listen}}.                                                                                                                                                                                                                                                                                                      |
| `overview.transportParts.https.proxyFact` | A proxy can send it to the "Plain HTTP addresses", on port {{http_listen}} where an address names none, or to the local socket.                                                                                                                                                                                                                                                                            |
| `overview.transportParts.https.olderFact` | An hour that an older Tadoru release counted holds its queries over HTTP/3 here too, and none in DoH3.                                                                                                                                                                                                                                                                                                     |
| `overview.transportParts.h3.about`        | DoH3 is DoH on HTTP/3, which runs on UDP. It is encrypted like DoH, and it needs no TCP connection first.                                                                                                                                                                                                                                                                                                  |
| `overview.transportParts.h3.example`      | For example, a browser that asks over DoH moves to DoH3 by itself when "DNS over HTTP/3 addresses" holds the same IP address.                                                                                                                                                                                                                                                                              |
| `overview.transportParts.h3.fact`         | An address of "DNS over HTTP/3 addresses" in This node that names no port takes UDP port {{http3_listen}}.                                                                                                                                                                                                                                                                                                 |
| `overview.transportParts.quic.about`      | DoQ sends DNS over QUIC, a newer encrypted transport on UDP. It is quick like UDP and encrypted like DoT.                                                                                                                                                                                                                                                                                                  |
| `overview.transportParts.quic.example`    | For example, a device or an app that you set up with the DoQ address of this server asks over DoQ.                                                                                                                                                                                                                                                                                                         |
| `overview.transportParts.quic.fact`       | An address of "DNS over QUIC addresses" in This node that names no port takes UDP port {{quic_listen}}.                                                                                                                                                                                                                                                                                                    |

The second line of each problem of the status icon, in the muted color under it (decision 241):

| Key                                                           | Text                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `overview.health.help.blocklists`                             | A list that serves no rules blocks nothing. For example, the address of the list is wrong, or the server has not read the list yet. Blocklists shows the state of each list.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `overview.health.help.blockingOff`                            | Devices get the real answer for every name, also for ads and trackers. The switch at the top of the page turns blocking on again.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `overview.health.help.blockingTill`                           | Until then, devices get the real answer for every name, also for ads and trackers.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `overview.health.help.blockingState`                          | The console does not know this state, so it cannot say whether blocking works. The switch at the top of the page shows the state.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `overview.health.help.blockingSetting`                        | Devices get the real answer for every name, also for ads and trackers, until the setting Blocking of the Blocking page turns blocking on again. The switch at the top of the page cannot turn it on.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `overview.health.help.certificate.expired`                    | Devices that use encrypted DNS (DoT, DoH or DoQ) do not trust this server until a new certificate serves. The browser also warns on this console. Put a new certificate file in place, or check ACME, the way the server gets a certificate by itself, in This node.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `overview.health.help.certificate.expires_soon`               | When it expires, devices that use encrypted DNS (DoT, DoH or DoQ) stop trusting this server. Put a new file in place, or check that ACME, the way the server gets a certificate by itself, renews it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `overview.health.help.certificate.reload_failed`              | The server reads the certificate files again when they change, and each hour. It refused the last read, or a change of the password of a PKCS #12 file waits for the next read. Where a certificate served before, it still serves. Where none served yet, devices cannot use encrypted DNS (DoT, DoH or DoQ) until a read works. The gray words above say why. If they name a refusal, fix what they name, such as the owner or the mode of a file, or the password of a PKCS #12 file, and the next read serves it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `overview.health.help.certificate.renewal_failing`            | ACME is the way the server gets and renews a certificate by itself, such as a free one from Let's Encrypt. Its last order failed. An older certificate, where there is one, serves until it expires. Before the first certificate, devices cannot use encrypted DNS. The gray words above say why, and the server tries again after an hour.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `overview.health.help.certificate.waiting_for_acme`           | ACME is the way the server gets a certificate by itself, such as a free one from Let's Encrypt. Until its first order finishes, encrypted DNS has no certificate to show.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `overview.health.help.certificate.waiting_for_files`          | A PKCS #12 file holds the certificate and its key in one file. The server waits for its first read of this file, so no certificate serves, and devices cannot use encrypted DNS (DoT, DoH or DoQ). This follows a change of its password, and the server reads the file again at once.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `overview.health.help.certificate.selfSigned.expired`         | This server makes its own certificate, and it did not make a new one in time. Devices that use encrypted DNS (DoT, DoH or DoQ) refuse it, and the browser warns on this console. Most often the server does not trust the clock of this machine yet, so it cannot make a certificate that ends later. Set up a time client, a program that sets the clock from the internet, such as systemd-timesyncd. Or wait for the end of "Clock wait after a start" in This node. The gray words above say why. A new certificate has a new fingerprint, so compare it with tadoru health on the machine before you accept the warning. The troubleshooting page of the server manual lists each cause under "A self-signed certificate that does not serve".                                                                                                                                                                                                                                                                                |
| `overview.health.help.certificate.selfSigned.expires_soon`    | This server makes its own certificate again 30 days before its end, and it checks every hour. This one ends soon, so no renewal ran, and none reported a failure. For example, the store pki/self-signed/ of the state root is missing. When it expires, devices that use encrypted DNS (DoT, DoH or DoQ) refuse it. Read the log of the server and the output of tadoru health on the machine. Make sure that pki/self-signed/ is in place, or restart the server. A clock that the server does not trust yet shows as "could not be renewed", not here. The troubleshooting page of the server manual lists each cause under "A self-signed certificate that does not serve".                                                                                                                                                                                                                                                                                                                                                    |
| `overview.health.help.certificate.selfSigned.renewal_failing` | This server makes its own certificate, and it could not make, store or serve the new one. The certificate before it, where there is one, still serves until it ends. Where none served yet, devices cannot use encrypted DNS (DoT, DoH or DoQ). The gray words above say why. Where a new certificate waits, the server tries again every minute. It waits where the store was busy at a save, such as during a backup, or where the server could not make it current. Where the store was busy at the renewal itself, or the server could not make or write the certificate, the server tries again at its check every hour. Where the server does not trust the clock of this machine yet, it cannot make a certificate that ends later. Set up a time client, a program that sets the clock from the internet, such as systemd-timesyncd. Or wait for the end of "Clock wait after a start" in This node. The troubleshooting page of the server manual lists each cause under "A self-signed certificate that does not serve". |
| `overview.health.help.certificate.other`                      | A newer server gives a state that this console does not know. Check the certificate settings in This node.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `overview.health.help.dnssec`                                 | DNSSEC is the check of the signatures that prove that an answer is real. A test found a server on the way that strips the signatures or does not answer, or a problem with the root keys, the keys that the check starts from. Names with signatures can then fail with SERVFAIL, the code that says the server could not get an answer. Pick forwarders that keep the signatures, or add a broken name to "Names not checked" in DNS.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `overview.health.help.clock`                                  | The clock of this machine is earlier than this release of Tadoru. While "Check DNSSEC signatures" is on, names with signatures can fail with SERVFAIL, the code that says the server could not get an answer, and the server orders no ACME certificate. Set the time, or start a time client, a program that sets the clock from the internet, such as systemd-timesyncd.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `overview.health.help.discovery`                              | Some devices ask this server for its encrypted addresses, and then move to encrypted DNS by themselves. This server does not name all of them now, for example because no certificate serves yet. Check "Server name" in This node, and that a certificate serves.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `overview.health.help.zone.off`                               | The zone is turned off, so it answers no name of its own. Its names go to the zone above it or to an upstream server. Turn it on again on the Zones page.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `overview.health.help.zone.stopped`                           | A stopped zone answers SERVFAIL, the code that says the server could not get an answer, for every name in it. For example, its journal, the file of its dynamic updates, does not read or does not match its files. The words after the colon say why.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `overview.health.help.zone.at_files`                          | The zone answers from its files, and takes no dynamic update. A dynamic update is a change that a program sends over DNS, such as a DHCP server, the program that gives each device its address. The words after the colon say why.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `overview.health.help.zone.unsettled`                         | A dynamic update did not finish, so the answers of the zone can hold it or not. A dynamic update is a change that a program sends over DNS, such as a DHCP server, the program that gives each device its address. Send the change again later, or restart the server.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `overview.health.help.zone.frozen`                            | Somebody froze the zone to edit its files. It answers as before, and refuses each dynamic update until its thaw. A dynamic update is a change that a program sends over DNS, such as a DHCP server, the program that gives each device its address. Thaw it on the Zones page.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `overview.health.help.zone.other`                             | A newer server gives a state of the zone that this console does not know. Zones shows the zone.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `overview.health.help.refused`                                | A change of the configuration failed its checks, so the server kept the last good configuration. History shows the change with the state Refused.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `overview.health.help.restart`                                | Restart the server on its machine to apply the saved settings. Until then, the server runs with their old values.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |

The words of a secret of the node that does not read, one problem for each reason, and the line
of help of each group of reasons (server 11.07 task 7):

| Key                                                | Text                                                                                                 |
| -------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `overview.health.secret.link`                      | The server cannot read the secret {{name}}: its file is a symbolic link                              |
| `overview.health.secret.not_a_file`                | The server cannot read the secret {{name}}: its path is not a regular file                           |
| `overview.health.secret.wrong_owner`               | The server cannot read the secret {{name}}: another account owns its file                            |
| `overview.health.secret.wrong_mode`                | The server cannot read the secret {{name}}: the mode of its file is not 0600                         |
| `overview.health.secret.empty`                     | The server cannot read the secret {{name}}: its file is empty                                        |
| `overview.health.secret.too_large`                 | The server cannot read the secret {{name}}: its file is longer than 1024 bytes                       |
| `overview.health.secret.not_utf8`                  | The server cannot read the secret {{name}}: its file is not UTF-8 text                               |
| `overview.health.secret.bad_character`             | The server cannot read the secret {{name}}: its file holds a NUL or a line break                     |
| `overview.health.secret.unread`                    | The server cannot read the secret {{name}}: its file does not open or does not read                  |
| `overview.health.secret.directory_link`            | The server cannot read the secret {{name}}: secrets/ or secrets/node/ is a symbolic link             |
| `overview.health.secret.directory_not_a_directory` | The server cannot read the secret {{name}}: secrets/ or secrets/node/ is not a directory             |
| `overview.health.secret.directory_wrong_owner`     | The server cannot read the secret {{name}}: another account owns secrets/ or secrets/node/           |
| `overview.health.secret.directory_wrong_mode`      | The server cannot read the secret {{name}}: the mode of secrets/ or secrets/node/ is not 0700        |
| `overview.health.secret.directory_unread`          | The server cannot read the secret {{name}}: secrets/ or secrets/node/ does not open or does not read |
| `overview.health.secret.unsettled`                 | The last change of the secret {{name}} did not end in a known state                                  |
| `overview.health.secret.other`                     | The server cannot read the secret {{name}}, for the reason {{reason}}                                |

| Key                                          | Text                                                                                                                                                                                                                                                                                                                                                       |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `overview.health.help.secret.mode`           | A secret of this node, such as a password, is a file under secrets/node/ of the state root of the server. The server reads it only where the file has the mode 0600 and the directories secrets/ and secrets/node/ have the mode 0700, so no other account can read it. Run chmod 600 on the file, or chmod 700 on the directory, then restart the server. |
| `overview.health.help.secret.owner`          | A secret of this node, such as a password, is a file under secrets/node/ of the state root of the server. The server reads it only where the account that runs the server owns the file and the directories secrets/ and secrets/node/. As root, give them to that account with chown, then restart the server.                                            |
| `overview.health.help.secret.kind`           | A secret of this node, such as a password, is a regular file under secrets/node/ of the state root of the server. The server follows no symbolic link, so no other file can take its place. Put a regular file at the path, then restart the server. Or remove it, and the secret is then not set.                                                         |
| `overview.health.help.secret.directory_kind` | The secrets of this node, such as a password, are files in the directories secrets/ and secrets/node/ of the state root of the server. The server follows no symbolic link, so no other directory can take their place. Put a real directory at the path, then restart the server. A removal of secrets/ or secrets/node/ clears every secret of the node. |
| `overview.health.help.secret.value`          | A secret of this node, such as a password, is a file under secrets/node/ of the state root of the server. It holds 1 to 1024 bytes of UTF-8 text, with no NUL and no line break, also not at the end. Write the value again in that form, then restart the server. Or remove the file, and the secret is then not set.                                     |
| `overview.health.help.secret.unread`         | A secret of this node, such as a password, is a file under secrets/node/ of the state root of the server. The server could not open or read the file or its directory, for example because of the permissions of the state root or a fault of the disk. Fix the cause, then restart the server.                                                            |
| `overview.health.help.secret.unsettled`      | The last write or removal of the secret ended in a state that the server does not know, so it cannot say which value is on the disk. You do not have to do anything: a restart of the server, or the next change of the secret, reads the disk again.                                                                                                      |
| `overview.health.help.secret.other`          | A newer server gives a reason that this console does not know. The log of the server names the file and the reason.                                                                                                                                                                                                                                        |

## Tasks

- [x] Set `TZ=UTC` in the `test:run` script.
- [x] Write the format helpers and `withQuery`, with their tests.
- [x] Write `readHealth`, `readHourly`, `readTop` and `readBlocklists`, with their tests.
- [x] Write `hasParameter` and the probes of the waiting panels, with their tests.
- [x] Write `healthProblems`, with a test for each row of its table.
- [x] Write `rangeOf` and `overviewCards`, with their tests.
- [x] Write `hourlySeries`, `topRows`, `donutParts` and the "How answered" parts, with their
      tests.
- [x] Write the scan test that refuses `style=` and `<style` outside `components/ui/`.
- [x] Write the page with the range control, the poll bar, the health line and the cards. Write
      `manual/overview.md`.
- [x] Write the chart and the waiting panel. Append the ADR for the colors of the series.
- [x] Write the top lists and the donut.
- [x] Put the range control and the poll bar on one row, at the request of the maintainer.
- [x] Read `GET /api/info` with the health answer. Write `runningPhrase` and `restartProblem`,
      with their tests, and the node name in the sidebar.
- [x] Give each part of the donut a tip on the ring, a line in the legend that says what it
      means, and the sum of the parts in the hole, at the request of the maintainer.
- [x] Read the top list of contract 3, an object with its `ranks`, and support contract 3
      (ADR-055).
- [x] Say under a top list how far back it names keys, from `names_since`. A quiet hour has no
      list either, so names were lost only in two cases. The range holds an hour with questions,
      in `GET /api/stats/hourly`, that starts before `names_since`. Or a later hour with questions
      has no list, which `exact` of `GET /api/stats/top-blocked` covers. The rule is in the schema
      `TopList` of the manual of the server.
- [x] Show the health as one icon beside the title, with a popup that opens on a resting pointer,
      a tap and a key, and move the version to the sidebar, under "Help", at the request of the
      maintainer (ADR-056).
- [x] Say under a top list that some later hours of the range lost their names, from
      `names_missing` of `GET /api/stats/top`, beside the note of `names_since`.
- [x] Take the screenshots, in both themes, at 360 px and wide, of every state, and of the popup
      opened by hover, tap and keyboard. Among them, the top blocked names with `blockedSince` and
      `blockedMissing` together, and with `blockedMissing` alone. Check the keyboard and touch
      paths by hand. This needs a browser.
      The maintainer takes them by hand, so they moved to `99-reference/manual-tests.md` (the
      maintainer, 2026-11-04).
- [x] Draw the top blocked names from `GET /api/stats/top-blocked`, where the probe of the panel
      is ready, and let `WaitingPanel` show the content of a panel that draws. Compare the
      probes with the OpenAPI document of the server on `main` (54811de8): all five meet it.
- [x] Give the top blocked names a note of how far back they reach, once their panel is drawn.
      Their `names_since` follows the blocked names, so the rule counts the blocked questions of
      the hours, not all of them, and can use `exact`. Its notes name an older Tadoru release too.
- [x] Draw the active devices per hour from `devices` of `GET /api/stats/hourly`, where the probe
      of the panel is ready, with the time axis of the chart of queries and a band for an hour
      that has no count.
- [x] Draw the record types as a donut from `qtypes` of `GET /api/stats/hourly`, where the probe
      of the panel is ready, with the colors of ADR-058, a name and a line for a screen reader on
      each donut, and the queries that no part counts.
- [x] Draw the transports as a donut from `transports` of `GET /api/stats/hourly`, with the
      colors of ADR-058, and the queries with no transport.
- [x] Draw "How answered" with six parts by source that add up to the queries, and Failed as a
      line under the ring (decision 140 of the maintainer, ADR-059).
- [x] Give the chart of queries the title of its panel as its name, and a line for a screen
      reader that sums it up, as the chart of devices has.
- [x] Say under the top blocked names that some later hours lost their names, from
      `names_missing` of `GET /api/stats/top-blocked`, beside the note of `names_since`. Show the
      note of `exact` only where no other note shows.

- [x] Group the summary into Query activity, Response time and Blocklists. Show latest-hour p50, p95 and p99,
      keep the highest hourly p95, preserve 30-day links, and use the neutral donut palette of ADR-060.
- [x] Put the line of the latest hour under the three times of Response time, so the figures of
      the three cards share one line, and give the cards one structure and one height, at the
      request of the maintainer.
- [x] Name the latest hour beside the title of Response time, and the slowest hour of the range
      with its p95 under the figures, or say once that the latest hour has the highest p95,
      until the server gives percentiles of the whole range (decision 150 of the maintainer).
- [x] Read `GET /api/stats/latency` with the ends of the range, only where the OpenAPI document
      has the route, and give each band as a figure of four signs at most (`latencyCard`,
      `bandParts`, ADR-063).
- [x] Show p50, p95 and p99 of the whole range in Response time, each as the edge of its band,
      with the range beside the title and the note of the hours that the server left out. Remove
      the latest hour and the line of the slowest hour (decision 179 of the maintainer). Name the
      range beside the title of Query activity too (decision 185).
- [x] Name each address of the top devices by the device of `clients.toml` whose `addresses` or
      `subnets` pick it, from `GET /api/clients`, in the order of the server (`deviceNames`,
      decision 193 of the maintainer). Show the address under the name, and keep the link by the
      address.
- [x] Say in a gray note under Response time and under the chart of queries that the figures can
      be a few minutes behind the query log, where `behind` of `GET /api/stats/latency` or of an
      hour of the chart is `true` (decision 212 of the maintainer), also on an empty card and an
      empty chart. The chart takes the note from the times where no hour it draws is behind
      (decision 218). `counting` keeps no note.
- [x] Make each row of the legend of a donut a button that opens a popover with the words, the
      number, the percent, the meaning and the facts of its part, and the rows of Cached (decision
      216: the maintainer asked for the description in a popover with more information, and Zeus
      chose the defaults). Give the parts of "How answered" their facts.
- [x] Give the record types and the transports their facts in the popover, and Other its rows: the
      types that it holds, or the transports that this console does not know (decision 216).
- [x] Give each part of the three donuts a plain description and an example of when it happens,
      with each term defined at its first use, and the three codes of Written by this server each
      with its example (the maintainer, 2026-11-06, decision 241).
- [x] Give each problem of the status icon a second line that says what it means and what to do,
      and give the three response times, the meanings of the chart and the line of the failed
      queries more context (the maintainer, 2026-11-06, decision 241).
- [x] Draw the response codes as a donut from `rcodes` of `GET /api/stats/hourly`, beside the
      donut of record types and in the same form, where the probe of its panel is ready (issue #346
      of the server). As built: the docs did not name the parts, so the five codes of the ring are
      the five that a home network sees most, NOERROR, NXDOMAIN, SERVFAIL, REFUSED and FORMERR,
      with Other last. The parts take the gray ramp of the record types (ADR-060), not crimson for
      a failed code: a state color marks a state of a query, and the chart already marks SERVFAIL
      as Failed. The four donuts stand two to a row on a wide screen, in place of three to a row,
      so no row holds one donut alone. The new donut comes right after the record types in the
      order of the page, so in a row of two it sits under "How answered".
- [x] Count every failed query in the line under "How answered", from `failures` of
      `GET /api/stats/hourly`, and link the line to the query log with the result Failed over the
      same range (the last field of server phase 10, issues #345, #347 and #348). As built: the
      docs named no place, so the plainest form is the line that already explains failed queries,
      with a link under it, "Show failed queries", in the form of the links of the cards. The chart
      and the donut of the codes keep SERVFAIL as Failed. Where an hour of the range has no
      `failures`, the line counts SERVFAIL alone, with no link, as before. A sum of `failures` and
      of the SERVFAIL of the older hours would leave out their other codes, so the line would give
      too few failed queries.
- [x] Name each secret of the node that does not read in the popup of the status icon, from
      `secrets` of `GET /api/health` (server 11.07 task 7). As built: the docs named no words, so
      each of the 15 reasons has its own line, such as "The server cannot read the secret
      tls_pkcs12_password: the mode of its file is not 0600", and the line of help follows the
      groups of the table of the troubleshooting page of the server, since what to change is the
      same in a group. A file and a directory of the wrong kind have two lines, because a removal of
      a directory clears every secret of the node. A reason of a newer server shows its word, with
      the help of `other`. A secret is degraded, because the server runs on, and has no link,
      because no page edits a secret yet (01-new-settings.md keeps the state of a secret off the
      pages).
- [x] Give DNS over HTTPS on HTTP/3 its own part of the donut of transports, after server 11.05
      task 21: `HourTransports` of `GET /api/stats/hourly` gains the required field `h3`, and an
      hour that an older build counted has 0 there and its queries over HTTP/3 in `https`. Run
      `pnpm api:fetch` and `pnpm api:types` against a server of main. Tests: an hour with `h3`
      counts in DoH3 and not in Other, a transport that a newer server adds still goes to Other with
      its name, and DoH3 names `http3_listen` with UDP 443. As built: DoH3 sits between DoH and DoQ,
      so the two parts of DNS over HTTPS stand side by side, and takes `category-5`. DoQ moves to the
      new `category-6` (ADR-078). The fact of HTTP/3 moved from the popover of DoH to DoH3, and DoH
      gained a line on the hours of an older release. The query log shows no transport of a row, and
      the console has no page of the DNS client yet, so they have no words to change.
- [x] Name a PKCS #12 file that waits for its first read, after server 11.07 task 15f.
      `CertificateHealthState` gains `waiting_for_files`, which is degraded, as
      `waiting_for_acme` is. A refused first read is `reload_failed` with no `expires_at`. Run
      `pnpm api:fetch` and `pnpm api:types` against a server of main. Tests: the state, its words
      and its help, and `reload_failed` with and without `expires_at`. As built: the line of help
      of `reload_failed` says what each case means. Its title says "could not be read", because
      "again" is false before the first certificate. The fixture also brings `tls_pkcs12_file` of
      11.07 task 15. It waits in the table of the fields test for task 12 of
      `07-parity/01-new-settings.md`.

## Testing

- `tests/lib/format.test.ts`. `withQuery` and `tests/lib/api/query-string.test.ts` went once the
  generated client built every query and `withQuery` had no caller.
- `tests/lib/api/health.test.ts`, `stats.test.ts`, `blocklists.test.ts` and `info.test.ts`: each
  function calls
  its method and path, and gives the data or the problem of the answer.
- `tests/lib/api/capabilities.test.ts` and `tests/features/overview/waiting.test.ts`: each probe
  answers "ready" for the fixture, and "waiting" for a copy of the fixture without its route or
  field. `panelReady` is false while the document loads, for a document that failed and for a
  server without the route. From the source: only the top blocked names and the active devices per
  hour give `WaitingPanel` their content, and the read of the top blocked names waits for
  `panelReady`.
- `tests/features/overview/health.test.ts`: each of the 15 reasons of a secret gives its key, the
  name and the help of its group, a reason of a newer server gives `other` with the word, an empty
  list gives no problem, and two secrets give two problems. A zone, a secret and a refusal come in that order. `words.test.ts` holds that each key of a
  secret and each line of its help has a text and a row in the words table.
- `tests/features/overview/info.test.ts`: the start from the uptime, with and without a build, and
  the restart problem with settings, with none and with no info.
- `tests/features/overview/health-status.test.ts`: the summary of each level, and from the source:
  an icon of its own shape and color for each level, the popup that a resting pointer, a tap and
  a key open, its title and its width at 360 px, the problems and the start, the gray circle
  before the first read, the question mark of a failed read, and the icon beside the title.
- `tests/features/overview/reads.test.ts`: the hours, the response times and a top list read the ends of the range at
  the time of the read, under a key of the range, and a failed read throws its problem.
- `tests/features/overview/device-names.test.ts`: an exact address, a subnet, an exact address
  before a subnet that holds it, the longest prefix in either order of the devices, a subnet of one
  address, two forms of one IPv6 address, a prefix that ends inside a group or a byte, one family
  against the other, a device of `arrived_on` alone, a key that is no address, and an entry that is
  no address.
- `tests/features/overview/names-reach.test.ts`: a quiet night gives no note, a cut by the size
  bound and hours with `store_names` off give the hour where the list starts, a range with no
  `names_since` gives `reachNone`, and an hour outside the read of the list does not count.
  `names_missing` gives `reachMissing` with and without the hours, both notes show together, the
  older first, and `names_missing` without `names_since`, or a body without `names_missing`, gives
  no note of the later hours. `listNotes` gives no note before the read of the list, and the note
  of `names_missing` without the hours. A test of the source holds that both lists pass
  `listNotes`. For the top blocked names: the hours count their blocked queries, an hour with
  blocked queries before `names_since` gives `blockedSince` alone, no `names_since` gives
  `blockedNone`, `names_missing` gives `blockedMissing` with and without the hours, beside
  `blockedSince` and in place of `blockedInexact`, and `exact` false with no other note gives
  `blockedInexact`, also without the hours and from a server without `names_missing`. The words
  of the first three name an older Tadoru release, and the last names no cause.
- `tests/features/overview/series.test.ts`: one point per hour, zeros for an hour without a
  bucket, Answered never below 0, the parts and their tokens, `hasQueries`, and the ticks of the
  time axis, also under `Asia/Kolkata`. `queriesSummary` gives the busiest hour and the hours with
  the most blocked and failed queries, the oldest of a tie, and no line for a count that no hour
  has. The text of each line, and of each line of `devicesSummary`, has a place for each of its
  values. From the source: the chart has the title of its panel as its name and the line for a
  screen reader. `behindFrom` gives null where no hour is behind, also for an hour that is only
  `counting` or outside the range, and the oldest hour that is behind otherwise. `chartBehind`
  gives that hour, also where the times are behind, the note with no hour where only the times are
  behind, also for a range with no hours, and null where neither is. From the source: the chart
  shows the note under the state of its panel, so also under the line of an empty range, with a
  time that does not wrap, and the page gives it `chartBehind` with `behind` of the times.
- `tests/features/overview/device-series.test.ts`: one point per hour, 0 for an hour with no
  query, `null` for an hour with queries and no count, the note, the line in place of the chart,
  the runs of hours that were not counted, the point of the label of the tip with a hour that was
  not counted, the summary, and the ticks of the time axis. From the source: the tip keeps the
  entry of a null hour, both charts take `timeAxis` and `Y_AXIS_WIDTH`, the bars take
  `series-devices`, the legend, the bands, the name and the line for a screen reader, and the page
  gives the chart to its `WaitingPanel`.
- `tests/features/overview/donuts.test.ts`: `codesDonut` sums the codes in their order with Other
  last, counts the hours with no `rcodes` apart, and gives the rows of Other. Each code has its
  words, its meaning, its facts and the shade of its place, and `codeInfo` gives a plain line for a
  code that it does not know. `tests/lib/query-rows.test.ts`: `responseCodeInfoKey` describes each
  code that `rcodeName` names.
- `tests/features/overview/donuts.test.ts`: the six parts by source in the order of the ring add
  up to the queries of the card, Failed is no part and gives its line, an hour of an older build
  gives its cached and blocked queries and the rest as missing, Written by this server never goes
  below 0, Cached is more than the cached answers of the chart, Cached and Blocked keep the looks
  of the chart, and no other part takes a color of the chart. `howAnswered` gives gray bars while
  the document loads, the four parts with the waiting line on an older server, and the parts by
  source with or without the line of the failed queries. `sourcesDonut` sums `failures`, and gives
  null where one hour has none. `failedPhrase` counts every failure, or SERVFAIL alone where
  `failures` is null, and `howAnswered` gives the link of the failed queries only with the line of
  every failure. The transports sum the hours in their order, with the
  queries of no transport apart, and their looks, words, colors and whole swatches. The record
  types sum the hours in their order, with
  Other last, the queries with no part, the looks with their words, meanings and
  neutral ramps of ADR-060, the tokens of `app/globals.css`, and `partDetail` with a code and with words.
  `donutSummary` gives the biggest part, the first of a tie, nothing for an empty donut, and "in
  all" only where every query has a part. `missingPhrase` gives no line for 0, and its count
  otherwise. Each swatch is a whole literal of the source. Each part by source has its facts with
  their text, the last one an example, and the parts of the chart have none. The rows of Cached add up to its part, and a
  range with no sources or no cached answer gives none. Each of the five record types has a fact
  and an example with their text, and Other has its example. Each transport says how it works, then gives its example, then names each of its settings by its label, with the port of the
  description of the setting in the OpenAPI document. The rows of Other give the
  five biggest types, the rest as one row and the `other` of the server last, and add up to Other.
  `typeInfo` gives a plain line for a number with no name and for a type that it does not know. A
  transport that the console does not know goes to Other with its name, and not to the missing
  queries.
  `openedAfter` opens a part, closes it, gives the place to a second row in either order of the
  two events, and `openPart` and `litPart` light nothing for a part that left the ring.
- `tests/features/overview/donut.test.ts`, from the source: a row of the legend opens its popover
  from a button, not on a resting pointer. The link of the failed queries keeps the range of the
  page, picks the result Failed, and sits under the line of "How answered".
- `tests/features/overview/card-data.test.ts`: the sums of the cards and the rule count. The
  response times are the three bands of the answer, a range with no queries is empty, a range
  whose hours keep no bands has no figures, `since` shows only where hours were left out and it is
  later than the first hour of the range, a `since` at the first hour gives the general note,
  `counting` gives no note, and `behind` gives its note, also beside the note of `since` or of
  `some`, and on an empty card and a card with no times. `latencyPanel` waits for a server
  without the route, loads while the document loads, and keeps the last times after a failed
  read. `bandParts` gives each upper edge
  rounded up after "<" in four signs at most, also for each of the 41 edges of the server, the last band after "≥", and the numbers of the
  language.
  `words.test.ts` holds from the source that the range is beside the title of Query activity and
  of Response time, and not of Blocklists, before the figures,
  that it describes the list of the figures, that no hour and no slowest hour is named, and that
  the time of `since` is a span that does not wrap, and that the card shows the note of `behind`.
  `waiting.test.ts` holds that the times are read
  only where the probe of the card is ready.
- `tests/features/overview/`: the problems, the range, the cards, the series, the top rows and the
  donut parts. One test sets `process.env.TZ` to `Asia/Kolkata`, and checks that `from` and each
  point still meet the buckets of the server. It sets the old zone back at the end.
- `tests/components/inline-style.test.ts`: no `style=` and no `<style` in `app/`, `components/`
  and `hooks/`, outside `components/ui/`.
- By hand: the page at 360 px and wide, in both themes, with an empty range and with data, and
  with the keyboard only. Check the loading and error state of each panel.
- Check in Chrome on 2026-10-18 (task 24 of the plan): headless Chrome read a fresh
  Tadoru of its own (DNS on port 5399, metrics off, one block rule, the accounts `admin`,
  `keeper` as `operator` and `watcher` as `viewer`, queries sent with `dig`). `pnpm serve:csp`
  served `out/` with the policy and sent `/api` to the server through `TADORU_API_URL`. The
  screenshots are in `screens24/` of the scratch folder of the run, with names that start with
  `c24-`. The browser console showed no violation of the policy and no error.
  - At 1280 px and 360 px, in light and dark: the health line, the cards, the chart and the
    lists show, and the page does not scroll to the side.
  - Loading: with each read of `/api/stats` held for 8 seconds, each card shows gray rows.
  - Error: with a 503 for each read of `/api/stats`, each card shows the words of the problem
    in crimson. A card had no "Try again" button then. Task 25 added one to each card, the
    chart, the top lists and the donut. It reads again, as "Read now" in the poll bar does.
  - Empty: a range with no queries says "No queries in this range".
