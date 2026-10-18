# Phase 03: Filter

## Overview

- Build the Filter group of the page map: the blocking switch in the top bar, the blocklists page
  and the devices page.
- At the end, a user can turn blocking off for 5 minutes, 30 minutes, 1 hour, or until turned on.
  The top bar then counts down, and one click turns blocking on again.
- A user sees each blocklist, its state and its rules. An `operator` or an `admin` can refresh one
  list or all lists, and can accept a copy that the server refused.
- A user sees each device that `clients.toml` names, its group, and the policy of each group. The
  page is read-only, because the server cannot write `clients.toml` yet (ADR-007).
- The exit criteria are in `docs/03-filter/00-phase.md`. This plan is the order of the work.

## Context (from discovery)

- Phase 02 is done on the branch `phase-02-monitor`. This branch, `phase-03-filter`, starts from
  it. The two pages are empty: `app/(dashboard)/blocklists/page.tsx` and `devices/page.tsx` each
  show `EmptyPage`. `components/shell/top-bar.tsx` says that the switch arrives in phase 03.
- Code to reuse:
  - `request(method, path, options, send)` in `lib/api/client.ts` gives a `Result`. It sends
    `x-csrf-token` on each change, and its options take a `signal`.
  - `readBlocklists(signal?, send?)` in `lib/api/blocklists.ts` and `readDevices(signal?, send?)`
    in `lib/api/devices.ts` exist, with their tests.
  - `consoleProblem` in `lib/api/problem.ts`, and `withQuery` in `lib/api/query-string.ts`.
  - `usePolling(read)` in `hooks/use-polling.ts`, and `PollBar` in `components/polling/`.
  - `Loading`, `Empty`, `Failure`, `PanelSection` and `PanelState` in
    `components/feedback/states.tsx`, and `Ask` in `components/feedback/ask.tsx`.
  - `saved`, `failed` and `info` in `lib/feedback/toast.ts`.
  - `Panel`, `nextPanel` and `mapOutcome` in `lib/polling/panel.ts`.
  - `healthProblems` in `lib/overview/health.ts` gives "Blocking is off until 21:40" and
    "Blocking is off". These problems have no link today.
  - `useSession()` in `contexts/session.tsx` gives the identity with its role. `canFlush(role)` in
    `lib/cache/view.ts` is the pattern for a control that only `operator` and `admin` see.
  - `formatCount`, `formatBytes` and `formatDayClock` in `lib/format.ts`. `Phrase` in
    `lib/phrase.ts`. `useUnmountSignal` in `hooks/use-unmount-signal.ts`.
  - The shadcn `dropdown-menu`, `tooltip` and `alert-dialog` are in `components/ui/`.
  - `scripts/serve-csp.ts` already forwards `/api` to `TADORU_API_URL` (task 24 of phase 02).
- The generated types in `lib/api/schema.d.ts` hold `BlockingState`, `SetBlockingState`,
  `SourceReport`, `Serving`, `SourceCounts`, `UnreadCounts`, `LastAttempt`, `Accepting`,
  `ClientPolicy`, `ClientRow` and `ClientGroup`. The fixture `tests/fixtures/openapi.json` has
  every route below. So this phase needs no new fixture and no new types.
- Server routes used in this phase. They were read in `crates/api/src/routes.rs`,
  `crates/api/src/auth.rs` and `manual/api.md` of the server:
  - `GET /api/blocking/state`: any role, with a credential. It answers `BlockingState`:
    `{ state, remaining_seconds? }`. `state` is `on` or `off`. `remaining_seconds` is absent for
    `on` and for an off with no end. A timed off past its end reads as `on`.
  - `PUT /api/blocking/state`: `operator` or `admin`, with `x-csrf-token`. The body is
    `SetBlockingState`: `{ disabled, seconds? }`. `seconds` is 1 to 86,400. With no `seconds`,
    blocking stays off until a `disabled: false`, or until the server restarts. The server
    refuses an unknown field, `seconds` out of range, and `seconds` with `disabled: false`, each
    with 422. It answers the new `BlockingState`. The switch is in memory, so it has no revision
    and no `ETag`.
  - `GET /api/health`: its `blocking_disabled` is the same `BlockingState`, and is absent while
    blocking is on.
  - `GET /api/blocking/sources`: any role. It answers an array of `SourceReport`, in the order of
    `blocking.toml`. A server that keeps no lists answers 503 of type
    `/problems/blocking-not-running`. A `SourceReport` has:
    - `id`, `origin` (a URL or a path inside the configuration root) and `state`: `ok`, `refused` or
      `empty`. `refused` means that a gate refused the body, and nothing serves. `empty` is every
      other way to serve nothing.
    - `serving?`: `{ rules, bytes, fetched_at?, counts }`. `counts` holds `lines`, `candidates`,
      `duplicates`, `ignored`, `unsupported`, `invalid`, `cancelled`, `cancels_unmatched` and
      `unread`. `unread` holds `modifier`, `regex`, `wildcard`, `leading_dot`, `cosmetic`, `url`
      and `other`.
    - `last_attempt?`: `{ state, at, succeeded_at?, problem?, refused?, same_body_as?,
declared_expiry?, stored }`. Its `state` is `read`, `unchanged`, `recompiled`, `refused`,
      `unreachable` or `failed`. `refused` is the SHA-256 of the refused body, as 64 hexadecimal
      characters. A `stored` of false means that the disk did not get the list. The server
      leaves out a `stored` of true. Each time is in seconds since the Unix epoch.
    - `interval_minutes?`: how often the source is read.
  - `POST /api/blocking/sources/{id}/refresh`: `operator` or `admin`, with `x-csrf-token`, and no
    body. It answers the `SourceReport` of the source after the pass.
  - `POST /api/blocking/sources/{id}/accept`: `operator` or `admin`, with `x-csrf-token`. The body
    is `{ checksum }`, the `last_attempt.refused` of the source. It answers the `SourceReport`
    after the pass.
  - The two routes above share their answers:
    - 202 of type `/problems/pass-running`: the pass takes longer than 20 seconds, and goes on.
      The body is a problem document with `status: 202`. `request` gives it as `ok: true`,
      because 202 is a success of HTTP.
    - 400 of type `/problems/checksum-needed`, for an accept with no checksum or a bad one.
    - 403 for a `viewer`. 404 for an id that the configuration does not name.
    - 409 of type `/problems/pass-running` (one pass runs at a time), `/problems/nothing-refused`,
      `/problems/another-body` or `/problems/revision-moved`.
    - 500 of type `/problems/pass-failed`. 503 of type `/problems/blocking-not-running`.
  - The server has no route that refreshes every source in one request.
  - `GET /api/clients`: any role, with a credential. It answers `ClientPolicy` with an `ETag` of
    the revision:
    - `clients`: `[{ name, group }]`, `default` first. `default` is every device that no entry
      of `clients.toml` names.
    - `groups`, `default` first. Each group has `name`, `sources` (`all` or `named`),
      `resolved_sources`, `blocking`, `blocks` and `allows`. It can also have `mode`: `zero`,
      `nodata`, `nxdomain` or `address`. The other optional parts are `block_v4`, `block_v6`,
      `cname_blocking`, `canary` and `private_relay`. An absent part means that `blocking.toml`
      decides.
    - The addresses that pick each device are not in the answer.
- Gaps that shape this phase (`docs/99-reference/server-requests.md`):
  - C1 and C11: no reads and writes of `blocking.toml` and `clients.toml`. So no rule, device or
    group can be edited, and the devices page is read-only.
  - No route refreshes every source at once. The console sends one refresh after another.
  - `GET /api/clients` gives no addresses. So a device cannot link to the query log, which filters
    by address.
- The decisions are ADR-001 to ADR-019 in `docs/00-project/02-decisions.md`. ADR-007, ADR-009,
  ADR-012 and ADR-017 shape this phase the most.
- The page map has no design of the blocklists page and the devices page beyond one line each.
  The maintainer asked the run to go on through every task. So tasks 1, 12 and 14 build small
  draft designs, and the maintainer reviews them later. The page map does not change.

## Development Approach

- Testing approach: TDD. Write the test, see it fail, then write the code (AGENTS.md).
- Complete each task before the next. All five checks pass before the next task:
  `pnpm type-check`, `pnpm lint`, `pnpm format:check`, `pnpm test:run` and `pnpm build`. If a
  tool is not on the path, run it with `mise exec --`. The last checkbox of every task runs all
  five.
- One task is one commit, in the format of `04-doc-style.md`. Use the scope of the area:
  `shell`, `overview`, `blocklists`, `devices`, `api`. No `Co-Authored-By` line, and no
  generated-by line.
- In the commit of each change, follow "Keep the docs up to date" in AGENTS.md. Tick the task in
  its feature file. Write the ADR of a new decision. Write or update the manual page of each
  screen that the change builds or alters.
- Keep a pull request to about 400 changed lines, tests included. The suggested pull requests
  hold the tasks 1, 2 to 4, 5 to 7, 8 to 11, 12 to 13, 14, and 15 to 17.
- Every task with code includes its tests, for the success cases and the error cases.
- Each feature starts with its feature file in `docs/03-filter/`. Tick its tasks in the same
  commit as the code.
- Never change `~/Projects/tadoru`. Never edit `components/ui/` by hand. Add a primitive with
  `pnpm dlx shadcn@latest add <name>`.
- Every string on the screen comes from i18next, in `i18n/locales/en/common.json`. A helper in
  `lib/` never gives words. It gives a `Phrase`, `{ key, values }`, from `lib/phrase.ts`, and the
  component calls `t` (`06-typescript-style.md`). Docs follow `04-doc-style.md` and the
  `simple-english` skill.
- Code in `lib/` imports with relative paths that end in `.ts`, and uses no `enum` and no
  parameter property ("Code that Node runs" in `06-typescript-style.md`).
- No `style` prop and no `<style>` element outside `components/ui/` (ADR-017). The scan of
  `tests/components/inline-style.test.ts` covers each new component.

## Testing Strategy

- Unit tests with `node:test` for every function in `lib/`: the route functions, the rules of the
  switch, the problems of the health line, the helpers of the blocklists page, the sequence of
  "Refresh all", and the helpers of the devices page.
- The network is mocked at the API client. A route function takes `send` as its last parameter,
  and a test gives its own `fetch`.
- Logic stays out of React. A component calls a pure function in `lib/` and draws its answer. The
  time is a parameter of each rule, so a test reaches the countdown with no timer.
- Words tests hold `common.json` to the table of words in each feature file, as the words tests
  of `tests/lib/overview/`, `tests/lib/queries/` and `tests/lib/cache/` do.
- `tests/lib/plurals.test.ts` checks each new text with a count for its `_one` form.
- The existing scans still pass: no `fetch(` outside `lib/api/`, no web storage, no inline style.
- At the end, a check in headless Chrome against a scratch Tadoru of the run, as task 24 of phase
  02 did. Never use the server of the maintainer at `127.0.0.1:8080`. If Chrome is not on the
  machine, the task marks those items skipped with a note.

## Progress Tracking

- When an item is done, mark it `[x]`.
- Add a new task with the ➕ prefix, and a blocker with the ⚠️ prefix.
- If the scope changes, change this plan.

## Solution Overview

- The switch state lives in one place: `contexts/blocking.tsx`. Its provider sits in the dashboard
  layout, so every page shares it. It reads `GET /api/blocking/state` with `usePolling`, every 15
  seconds while the tab is visible (ADR-020, task 5). A change takes the answer of the `PUT` as
  the new state, with no second read.
- The switch poll has no pause and no `PollBar`, unlike the polls of ADR-009. ADR-020 says why.
- The rules of the switch are pure functions in `lib/blocking/switch.ts`: the state with its end
  time, the four choices, the body of each change, the countdown, the end time and the words of
  the toast.
- The overview takes the switch state from the provider. When the provider has a state, the health
  line uses it. Else the health line uses `blocking_disabled` of `/api/health`. So a change of the
  switch shows in the health line at once, with no read of `/api/health` (decision 4).
- The blocklists page reads `GET /api/blocking/sources` on open, on "Read again", and after each
  refresh or accept. It does not poll, as the cache page does not (ADR-009 names only the overview
  and the query log). Its rules are in `lib/blocklists/view.ts`.
- "Refresh all" is a pure sequence in `lib/blocklists/refresh-all.ts`. It sends one refresh after
  the other, because the server runs one pass at a time. It stops at the first failure
  (ADR-021, task 10).
- The devices page reads `GET /api/clients` on open and on "Read again". It shows two tables:
  devices and groups. Its rules are in `lib/devices/view.ts`. It is read-only (ADR-007).

## Technical Details

### The routes

| Function                                  | Route                                     |
| ----------------------------------------- | ----------------------------------------- |
| `readBlockingState(signal?, send?)`       | `GET /api/blocking/state`                 |
| `setBlockingState(change, send?)`         | `PUT /api/blocking/state`                 |
| `readBlocklists(signal?, send?)` (exists) | `GET /api/blocking/sources`               |
| `refreshBlocklist(id, send?)`             | `POST /api/blocking/sources/{id}/refresh` |
| `acceptBlocklist(id, checksum, send?)`    | `POST /api/blocking/sources/{id}/accept`  |
| `readDevices(signal?, send?)` (exists)    | `GET /api/clients`                        |

- `readBlockingState` and `setBlockingState` live in a new file, `lib/api/blocking.ts`.
- `setBlockingState` takes `{ kind: "off"; seconds: number }`, `{ kind: "off-until-on" }` or
  `{ kind: "on" }`. It builds the body that the server accepts: `{ disabled: true, seconds }`,
  `{ disabled: true }` or `{ disabled: false }`. So the console never sends `seconds` with
  `disabled: false`.
- `refreshBlocklist` and `acceptBlocklist` live in `lib/api/blocklists.ts`. Each one puts the id
  in the path with `encodeURIComponent`. Each one gives `Result<PassAnswer>`:
  - `{ kind: "done"; source: SourceReport }` for a 200.
  - `{ kind: "running"; detail?: string }` for a 202. The body of a 202 is a problem document. The
    function tells it from a `SourceReport` by a string `type` and the number `status` 202.
- No change sends an `Idempotency-Key`. A second `PUT` of one state leaves what the first left. A
  second refresh reads the list again, which is safe.

### The blocking switch

- `Switch` in `lib/blocking/switch.ts`:
  `{ kind: "on" } | { kind: "off"; until: number | null } | { kind: "other"; state: string }`.
  `until` is the end in epoch milliseconds of the browser, or `null` for an off with no end.
  The server sends only `on` or `off` today. `other` keeps a state that a newer server can send,
  as `stateOf` of the blocklists page does. It costs one branch in the switch and no more.
- `switchOf(state, now)` gives the `Switch` of a `BlockingState`, where `now` is the time of the
  read. `until` is `now + remaining_seconds * 1000`. The end comes from the time left, not from
  the server clock. So a wrong browser clock does not move the end.
- `switchAt(current, now)` gives `on` for an off whose `until` is at or before `now`. The server
  reads a timed off past its end as `on` too.
- The choices are data, in the order of the page map:

| Choice          | Body of the `PUT`                   | Menu item                       |
| --------------- | ----------------------------------- | ------------------------------- |
| 5 minutes       | `{ disabled: true, seconds: 300 }`  | "Turn off for 5 minutes"        |
| 30 minutes      | `{ disabled: true, seconds: 1800 }` | "Turn off for 30 minutes"       |
| 1 hour          | `{ disabled: true, seconds: 3600 }` | "Turn off for 1 hour"           |
| Until turned on | `{ disabled: true }`                | "Turn off until you turn it on" |
| Turn on         | `{ disabled: false }`               | The "Turn on" button            |

- `countdownOf(until, now)` gives the time left as digits: "4:32" below one hour, and "1:00:00"
  from one hour. It rounds the seconds up, so "0:00" never shows while blocking is still off.
- `endPhrase(until)` gives the end time as a `Phrase`: "Turns on at 21:40", in the local time of
  the browser. Exit criterion 2 asks that the user sees this time.
- `changedPhrase(change)` gives the words of the toast as a `Phrase`: "Blocking is off for 30
  minutes", "Blocking is off until you turn it on", "Blocking is on".
- `canSwitch(role)` is true for `operator` and `admin`. The server refuses the `PUT` for a
  `viewer`.
- `contexts/blocking.tsx`:
  - `BlockingProvider` reads the state with `usePolling`. It keeps a `Panel<Switch>`.
  - The poll has no pause and no `PollBar`. The top bar has no room for one, and a paused switch
    shows a stale state of a control that changes what the server blocks.
  - `useBlocking()` gives `{ current, problem, reading, readNow, change }`. `change(choice)`
    sends `setBlockingState`. On success, it takes `switchOf(answer, Date.now())` as the new
    state. It gives the `Result`, so the caller shows the toast.
  - When the time of a timed off ends, the switch calls `readNow`, so the state comes from the
    server, not from the browser alone.
- `hooks/use-now.ts` gives the time of the browser and renders again each second while its
  `active` parameter is true. Only the switch uses it, and only while a timed off runs.
- `components/shell/blocking-switch.tsx`, at the right end of the top bar:
  - On: a button with a shield icon in `pine` and "Blocking on". A click opens a menu with the
    four choices to turn it off.
  - Off with an end: a shield icon in `ochre`, "Blocking off, 4:32 left", the end time "Turns on
    at 21:40" in small muted text, and a "Turn on" button. One click on "Turn on" turns blocking
    on again.
  - Off with no end: the same, with "Blocking off", no countdown and no end time.
  - A state that the console does not know: one branch, with the word of the server in `ochre`
    and the "Turn on" button.
  - A `viewer` sees the state and the countdown, with no menu and no button (ADR-007:
    no disabled stand-in).
  - Before the first read, a gray bar. If the first read fails, a muted "Blocking state unknown",
    and the problem in its tooltip. The poll tries again.
  - The countdown is `aria-hidden`. Screen readers read the end time, "Turns on at 21:40", so a
    reader does not hear each second.
  - At 360 px, the words "Blocking on" and "Blocking off" are `sr-only`. The icon, the countdown
    and "Turn on" stay visible. The end time moves into the tooltip of the countdown, and stays
    in the text for screen readers.
  - While a change runs, the controls wait for it. A failure shows the `failed` toast with the
    words of the server.

### The health line follows the switch

- `healthProblems(health, now, current?)` in `lib/overview/health.ts` takes an optional `Switch`.
  With it, the problem of blocking comes from that `Switch`, and `blocking_disabled` of the health
  answer is not used. Without it, nothing changes.
- The overview keeps `Panel<Health>` in place of the problems.
- If the provider has a `Switch`, each render calls `healthProblems` with it. Else each render
  calls `healthProblems` with no `Switch`, and `blocking_disabled` decides. So the line changes in the render after the
  `PUT` answers.
- Both reads poll every 15 seconds. When the provider has data, its state is never more than 15
  seconds older than the health answer. So the console does not compare the times of the reads.
- "Blocking is off" keeps no link. The switch is in the top bar of the same page. ADR-014 says
  that each problem links to the page that fixes it, so ADR-020 records this as a deviation.

### The blocklists page

No design of this page is approved yet. This plan proposes a small one, and `02-blocklists.md`
marks it as a draft for the review of the maintainer. The page map does not change.

```
+----------------------------------------------------------------------------+
| Blocklists     3 lists, 224,572 rules, 5.2 MB   [Read again] [Refresh all] |
+----------------------------------------------------------------------------+
| List                     State      Rules     Size     Last read           |
| hagezi-pro               Serving    224,572   5.2 MB   10-18 21:40:12      |
|  https://cdn.../pro.txt                                Read     [Refresh]  |
| tiny                     Refused    0         0 B      10-18 21:41:03      |
|  lists/tiny.txt                                        Refused  [Refresh]  |
|  It holds 3 block rules, and the fewest this source   [Accept this copy]   |
|  is allowed is 10                                                          |
| far-away                 No rules   0         0 B      10-18 21:41:05      |
|  https://far.example/list.txt                     Unreachable  [Refresh]   |
+----------------------------------------------------------------------------+
| > Details of hagezi-pro: lines, duplicates, ignored, unread shapes, ...    |
+----------------------------------------------------------------------------+
```

- The header line sums the lists, the rules of `serving.rules`, and the bytes of
  `serving.bytes`. A rule in two lists counts twice, as on the overview card.
- A row: the id, and the origin under it in the mono face. The state, as a word and a color. The
  rules and the size, with tabular figures. The time of the last pass, with its state as a word.
- `stateOf(source)` gives the key and the color of the state:

| `state`   | Word                   | Color     |
| --------- | ---------------------- | --------- |
| `ok`      | "Serving"              | `pine`    |
| `refused` | "Refused"              | `crimson` |
| `empty`   | "No rules"             | `crimson` |
| other     | The word of the server | `ochre`   |

- `attemptOf(last)` gives the key of the last pass: "Read", "Unchanged", "Recompiled", "Refused",
  "Unreachable", "Failed", or the word of the server for another state. No `last_attempt` gives
  "Not read yet".
- Under the row, in small text, only the lines that apply:
  - The `problem` of the last pass, in the words of the server.
  - "Same list as hagezi-light", from `same_body_as`.
  - "The server did not save this list to disk. A restart loses it.", in `ochre`, when
    `stored` is false.
  - "Read every 8 hours", from `interval_minutes`. A count of whole hours gives hours, and
    another count gives minutes.
- "Details" opens a disclosure under the row with the counts of `serving.counts`. A count of 0 is
  left out. `unreadParts(unread)` gives one `Phrase` for each shape that is above 0: "9 rules with
  a modifier", "22 regular expressions", and so on. The time of the body, `fetched_at`, is there
  too.
- `canChange(role)` is true for `operator` and `admin`. Only they see "Refresh", "Refresh all"
  and "Accept this copy". The server refuses the three for a `viewer`.
- When `state` is `refused` and `last_attempt.refused` holds a checksum, "Accept this copy"
  shows. A refused source with no checksum shows a line in its place: "The server did not read
  all of this copy, so it cannot be accepted"
- `acceptQuestion(source)` gives the question of `Ask`: "Serve the refused copy of tiny?" Its
  description gives the problem of the server, and says that the server skips four gates for this
  one copy.
- `passPhrase(answer)` gives the toast after a refresh or an accept:
  - A `done` answer with `state` `ok`: "tiny serves 3 rules".
  - A `done` answer with another state: "tiny serves no rules", with the problem of the server.
    It is the `info` toast, because the request worked and the list did not.
  - A `running` answer: "The read of tiny goes on. Read again in a minute." It is the `info`
    toast.
- After each refresh or accept, the row takes the `SourceReport` of the answer at once. After a
  failure or a 202, the page reads the whole list again.
- A 503 of the first read is the empty state: "This server keeps no blocklists", with the words of
  the server. An empty array gives "No blocklists yet. Add a source to blocking.toml on the
  server." The console cannot write that file (C1).
- On a phone, each row stacks its parts in two lines, and the action buttons go under them.

### Refresh all

- `refreshAll(ids, refresh, signal)` in `lib/blocklists/refresh-all.ts` sends `refresh(id)` for
  each id, in the order of the page, one after the other. It takes `refresh` as a parameter, so a
  test gives a stub.
- It gives `{ done: SourceReport[]; stopped?: { id; problem } | { id; running: true } }`:
  - Each 200 adds its report to `done`, and the next id goes.
  - The first failure stops the run, and `stopped` names the id and the problem. A 409
    `pass-running` from the timer of the server stops it too.
  - A 202 stops the run with `running: true`. The next refresh gets a 409 while that pass goes on.
  - An aborted `signal` stops the run before the next id.
- The page shows "Refreshing 2 of 3" in the button while the run goes on. At the end, one toast:
  "3 lists refreshed", or "2 of 3 lists refreshed. far-away stopped the run.", with the problem.
  Then the page reads the list again.

### The devices page

No design of this page is approved yet. This plan proposes a small one, and `03-devices.md` marks
it as a draft for the review of the maintainer. The page map does not change.

```
+----------------------------------------------------------------------------+
| Devices                                                       [Read again] |
| The names and groups of clients.toml. Edit that file on the server.        |
+----------------------------------------------------------------------------+
| Device               Group                                                 |
| kids-tablet          kids                                                  |
| laptop               default                                               |
| Every other device   default                                               |
+----------------------------------------------------------------------------+
| Group     Devices  Blocking  Lists              Own rules         Answer   |
| default   2        On        All lists          None              Default  |
| kids      1        On        hagezi-pro         2 blocked, 1 allowed NXDOMAIN |
|           Also: tests the names inside an answer. Blocks Private Relay.   |
+----------------------------------------------------------------------------+
```

- `deviceRows(policy)` gives the devices in the order of the server. The client `default` comes
  last, as "Every other device", because it is not one device. Names use the mono face.
- `groupRows(policy)` gives one row for each group, `default` first:
  - The count of devices in the group, from `clients`. The `default` client counts as one row.
  - Blocking: "On", or "Off" in `ochre`. Off means that the group blocks nothing.
  - Lists: "All lists" for `sources` `all`, with the ids of `resolved_sources` in small text.
    For `named`, the ids. An empty list says "No lists".
  - Own rules: "2 blocked, 1 allowed", from `blocks` and `allows`, or "None".
  - Answer: with no `mode`, the answer is "Default". Else "Zero address", "No data", "NXDOMAIN", or
    "Address" with `block_v4` and `block_v6` in the mono face.
  - A line "Also" names each extra part that the group sets: `cname_blocking`, `canary` and
    `private_relay`. An absent part is left out, because `blocking.toml` decides it.
- Each text is a `Phrase` from `lib/devices/view.ts`.
- When `clients` holds only `default`, `isUnnamed(policy)` is true. The page then shows the empty
  state: "No devices are named yet. Name them in clients.toml on the server." The groups table
  still shows.
- The page reads on open and on "Read again". It does not poll.
- No control edits a device or a group. The edit controls come in the release of the server that
  writes `clients.toml` (C11, ADR-007).
- A device does not link to the query log, because the answer has no address (decision 13).

## What Goes Where

- Implementation Steps: code, tests, the feature files, the ADRs and the manual pages in this
  repository.
- Post-Completion: work in the server repository, and checks that need the maintainer.

## Implementation Steps

### Task 1: Write the feature files of phase 03

**Files:**

- Create: `docs/03-filter/01-blocking-switch.md`
- Create: `docs/03-filter/02-blocklists.md`
- Create: `docs/03-filter/03-devices.md`
- Modify: `docs/03-filter/00-phase.md`
- Modify: `docs/README.md`, `AGENTS.md`

- [x] write each file from the template of `04-doc-style.md`, with the routes, roles, states and
      a table of the words on the screen from this plan
- [x] put a line at the top of `02-blocklists.md` and `03-devices.md`: the design is a draft for
      the review of the maintainer, and the page map does not change until the maintainer
      approves it.
- [x] in `02-blocklists.md`, say that "Refresh all" is a sequence in the console, because the
      server has no such route. In `03-devices.md`, name C11 and the missing addresses.
- [x] in `01-blocking-switch.md`, say that a restart of the server ends an off with no end
- [x] set phase 03 to `docs written` in `docs/README.md`, and the current phase in `AGENTS.md`
      to 03. Run the plain-English lint on each file and fix every hit
- [x] run all five checks, which must pass before task 2

### Task 2: The routes of the switch

**Files:**

- Create: `lib/api/blocking.ts`
- Create: `tests/lib/api/blocking.test.ts`

- [x] write tests: `readBlockingState` sends `GET /api/blocking/state` and gives `on`, and an off
      with `remaining_seconds`
- [x] write tests: `setBlockingState` sends `PUT` with the forgery token, and the bodies
      `{ disabled: true, seconds: 300 }`, `{ disabled: true }` and `{ disabled: false }`
- [x] write tests: the change `{ kind: "on" }` never sends `seconds` in its body
- [x] write tests: a 400, a 403, a 415 and a 422 each give the problem of the server
- [x] write `readBlockingState`, `setBlockingState` and the type of a change, typed from
      `schema.d.ts`
- [x] run all five checks, which must pass before task 3

### Task 3: The rules of the switch

**Files:**

- Create: `lib/blocking/switch.ts`
- Create: `tests/lib/blocking/switch.test.ts`

- [x] write tests: `switchOf` gives `on`, an off with its `until`, an off with no end, and
      `other` for an unknown state
- [x] write tests: `switchAt` turns an off past its end into `on`
- [x] write tests: `countdownOf` gives "4:32", "0:01" for 0.2 seconds left, and "1:00:00"
- [x] write tests: `endPhrase` gives "Turns on at 21:40" in the local time. Assert the clock
      inside `withZone("America/New_York", ...)` of `tests/helpers.ts`, because `test:run` sets
      `TZ=UTC` and hides a mix of local time and UTC
- [x] write tests: the four choices and their bodies, `changedPhrase` of each change, and
      `canSwitch` of each role
- [x] write the functions, with each text as a `Phrase`
- [x] run all five checks, which must pass before task 4

### Task 4: The health line takes the switch

**Files:**

- Modify: `lib/overview/health.ts`
- Modify: `tests/lib/overview/health.test.ts`

- [x] write tests: with a `Switch` of `on`, a health answer with `blocking_disabled` gives no
      problem of blocking
- [x] write tests: with an off `Switch`, a health answer with no `blocking_disabled` gives "Blocking
      is off until 21:40", or "Blocking is off" with no end. Assert "until 21:40" inside
      `withZone("America/New_York", ...)`
- [x] write tests: without a `Switch`, each old test still passes
- [x] give `healthProblems` the optional `Switch`, and take the problem of blocking from it
- [x] run all five checks, which must pass before task 5

### Task 5: The state of the switch for every page

**Files:**

- Create: `contexts/blocking.tsx`
- Create: `hooks/use-now.ts`
- Modify: `app/(dashboard)/layout.tsx`
- Modify: `docs/00-project/02-decisions.md`
- Modify: `docs/00-project/01-architecture.md`

- [x] write `BlockingProvider` and `useBlocking`. The provider reads with `usePolling`, and
      `change` takes the answer of the `PUT` as the new state.
- [x] write `useNow`, which renders again each second only while it is active
- [x] put the provider in the dashboard layout, around the top bar and the page
- [x] append ADR-020: the switch reads its state every 15 seconds on every page while the tab is
      visible (extends ADR-009). If the provider has a state, the health line of the overview
      uses it. Else the health line uses `blocking_disabled`
- [x] in ADR-020, say that the switch poll has no pause and no `PollBar`, unlike ADR-009. The top
      bar has no room for a `PollBar`, and a paused switch shows a stale state of a control that
      changes what the server blocks.
- [x] in ADR-020, record a deviation from ADR-014: "Blocking is off" in the health line has no
      link, because the switch that fixes it is in the top bar of the same page.
- [x] add the provider to "Polling" and "State" in `01-architecture.md`
- [x] run all five checks, which must pass before task 6

### Task 6: The switch in the top bar

**Files:**

- Create: `components/shell/blocking-switch.tsx`
- Modify: `components/shell/top-bar.tsx`
- Modify: `i18n/locales/en/common.json`
- Create: `tests/lib/blocking/words.test.ts`
- Modify: `manual/the-console.md`

- [x] write the switch with its states: on with its menu, off with its countdown and "Turn on",
      off with no end, an unknown state, the first read, and a failed first read.
- [x] show the end time of a timed off, "Turns on at 21:40", in small muted text next to the
      countdown (exit criterion 2). At 360 px, put it in the tooltip of the countdown.
- [x] show the state with no menu and no button to a `viewer`. At 360 px, keep the icon, the
      countdown and "Turn on" visible
- [x] show the `saved` toast of `changedPhrase`, or the `failed` toast. At the end of a timed off,
      call `readNow`
- [x] add the strings, and write the words test that holds them to the table of
      `01-blocking-switch.md`
- [x] write the switch into the top bar section of `manual/the-console.md`: each choice, the
      countdown, "Turn on", the roles, and that a restart turns blocking on
- [x] run all five checks, which must pass before task 7

### Task 7: The overview follows the switch

**Files:**

- Modify: `components/overview/page.tsx`
- Modify: `components/overview/health-line.tsx`
- Modify: `manual/overview.md`

- [x] keep the health answer in the panel, in place of the problems
- [x] build the problems at each render with `healthProblems`. If the provider has a `Switch`, pass
      it. So a change of the switch shows in the health line at once.
- [x] check by hand that "Blocking is off until 21:40" shows at once after a change, and goes away
      at once after "Turn on"
- [x] update `manual/overview.md`: the health line follows the switch in the top bar at once
- [x] run all five checks, which must pass before task 8

### Task 8: The refresh and accept routes

**Files:**

- Modify: `lib/api/blocklists.ts`
- Modify: `tests/lib/api/blocklists.test.ts`

- [x] write tests: `refreshBlocklist` sends `POST` to the path with the id encoded, with the
      forgery token and no body, and gives `done` with the report
- [x] write tests: `acceptBlocklist` sends `{ checksum }`, and gives `done` with the report
- [x] write tests: a 202 with a problem body gives `running` with its detail
- [x] write tests: a 400, a 403, a 404, a 409 of each type, a 500 and a 503 each give their
      problem
- [x] write `refreshBlocklist`, `acceptBlocklist` and `PassAnswer`
- [x] run all five checks, which must pass before task 9

### Task 9: The helpers of the blocklists page

**Files:**

- Create: `lib/blocklists/view.ts`
- Create: `tests/lib/blocklists/view.test.ts`

- [x] write tests: `stateOf` and `attemptOf` give the key and color of each state, a word of the
      server for an unknown state, and "Not read yet". Assert the times of "Last read" and of
      `fetched_at` inside `withZone("America/New_York", ...)`
- [x] write tests: the totals of the header, with a source that serves nothing, and with no
      source
- [x] write tests: the lines under a row, the interval in hours or minutes, and `unreadParts`
      without the parts of 0
- [x] write tests: `acceptQuestion`, `passPhrase` of each answer, the checksum that makes "Accept
      this copy" show, and `canChange` of each role
- [x] write the helpers. Each one that gives text gives a `Phrase`
- [x] run all five checks, which must pass before task 10

### Task 10: The sequence of "Refresh all"

**Files:**

- Create: `lib/blocklists/refresh-all.ts`
- Create: `tests/lib/blocklists/refresh-all.test.ts`
- Modify: `docs/00-project/02-decisions.md`

- [x] write tests: three ids that each answer 200 give three reports, in order, one after the
      other, and never two at once
- [x] write tests: a 409 on the second id stops the run and names it. A 202 stops it with
      `running`
- [x] write tests: an aborted signal stops the run before the next id, and the summary `Phrase`
      of each outcome
- [x] write `refreshAll` and its summary
- [x] append ADR-021: "Refresh all" is a sequence of refreshes in the console, which stops at the
      first failure. An accept asks first, because it skips four gates of the server
- [x] run all five checks, which must pass before task 11

### Task 11: The helpers of the devices page

**Files:**

- Create: `lib/devices/view.ts`
- Create: `tests/lib/devices/view.test.ts`

- [x] write tests: `deviceRows` keeps the order of the server and puts `default` last as "Every
      other device"
- [x] write tests: `groupRows` gives the count of devices, blocking on and off, all lists and
      named lists, and the own rules
- [x] write tests: the answer of each `mode`, with the addresses for `address`, and "Default" with
      no `mode`. The "Also" line names only the parts that a group sets
- [x] write tests: `isUnnamed` for a policy with only `default`, and with a named device
- [x] write the helpers. Each one that gives text gives a `Phrase`
- [x] run all five checks, which must pass before task 12

### Task 12: The blocklists page (draft design)

**Files:**

- Modify: `app/(dashboard)/blocklists/page.tsx`
- Create: `components/blocklists/page.tsx`
- Create: `components/blocklists/table.tsx`
- Modify: `i18n/locales/en/common.json`
- Create: `tests/lib/blocklists/words.test.ts`
- Create: `manual/blocklists.md`
- Modify: `manual/README.md`

- [x] build the draft design of `02-blocklists.md`. The maintainer has not approved it yet, and
      the work goes on (decision 1)
- [x] write the page with the header line, "Read again", and the loading, empty and error states.
      A 503 says that the server keeps no blocklists.
- [x] write the table with TanStack Table, the lines under each row, the "Details" disclosure, and
      the phone layout
- [x] add the strings, remove `emptyPage.blocklists`, and write the words test that holds the
      strings to the table of `02-blocklists.md`
- [x] write `manual/blocklists.md`: what each state and each line means, and what each error
      means. Add it to `manual/README.md`
- [x] run all five checks, which must pass before task 13

### Task 13: Refresh, refresh all, and accept

**Files:**

- Create: `components/blocklists/actions.tsx`
- Modify: `components/blocklists/page.tsx`
- Modify: `components/blocklists/table.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `tests/lib/blocklists/words.test.ts`
- Modify: `tests/lib/plurals.test.ts`
- Modify: `manual/blocklists.md`

- [x] show "Refresh", "Refresh all" and "Accept this copy" only to `operator` and `admin`
- [x] write "Refresh" of one row: the row waits, takes the report of the answer, and shows the
      toast of `passPhrase`
- [x] write "Refresh all" with `refreshAll`: "Refreshing 2 of 3" in the button, one toast at the
      end, then a read of the list. Leaving the page stops the run
- [x] while "Refresh all" runs, the "Refresh" and "Accept this copy" of each row wait for it. The
      server runs one pass at a time, so a row action then only gets a 409.
- [x] write "Accept this copy" with `Ask` and `acceptQuestion`. After a 409 `another-body`, the
      page reads the list again
- [x] add the strings of the three actions, such as "Refreshing 2 of 3" and "3 lists refreshed".
      Extend `tests/lib/blocklists/words.test.ts` with them, and check each text with a count for
      its `_one` form in `tests/lib/plurals.test.ts`.
- [x] update `manual/blocklists.md` with the three actions, their roles, and their errors
- [x] run all five checks, which must pass before task 14

### Task 14: The devices page (draft design)

**Files:**

- Modify: `app/(dashboard)/devices/page.tsx`
- Create: `components/devices/page.tsx`
- Create: `components/devices/tables.tsx`
- Modify: `i18n/locales/en/common.json`
- Create: `tests/lib/devices/words.test.ts`
- Create: `manual/devices.md`
- Modify: `manual/README.md`

- [x] build the draft design of `03-devices.md`. The maintainer has not approved it yet, and the
      work goes on (decision 1)
- [x] write the page with "Read again", and the loading, empty and error states. An unnamed policy
      shows the empty state above the groups table
- [x] write the two tables with TanStack Table. Names, ids and addresses use the mono face
- [x] add the strings, remove `emptyPage.devices`, and write the words test that holds the strings
      to the table of `03-devices.md`
- [x] write `manual/devices.md`: what each column means, that the page is read-only, and what each
      error means. Add it to `manual/README.md`
- [x] run all five checks, which must pass before task 15

### Task 15: Check the pages in Chrome against a scratch Tadoru

**Files:**

- Modify: `docs/03-filter/01-blocking-switch.md`
- Modify: `docs/03-filter/02-blocklists.md`
- Modify: `docs/03-filter/03-devices.md`

- [x] if headless Chrome is not on the machine, mark the next four items skipped with a note, and
      go on to the last item. Chrome was on the machine, so nothing was skipped
- [x] start a scratch Tadoru from `~/Projects/tadoru/target/release/tadoru`, with its configuration root
      and data in the scratchpad. Never use the server at `127.0.0.1:8080`:
  - DNS on port 5399 and metrics off, as in phase 02.
  - A `blocking.toml` with three sources. A path with 3 rules and `min_rules = 1` serves, so the
    default gates do not refuse it. A path with 3 rules and `min_rules = 10` is refused. The URL
    `https://127.0.0.1:9/list.txt` does not answer. The server refuses a plain `http` URL, and
    the whole configuration then fails to load.
  - A `clients.toml` with two named devices and a group `kids`.
  - The accounts `admin`, `keeper` as `operator`, and `watcher` as `viewer`.
  - A TCP bridge from a free port, such as `127.0.0.1:18399`, to its `api.sock`. Use the
    `node:http` bridge script of phase 02, kept in the scratchpad. `socat` is not on the machine.
- [x] note: the server takes a request on the socket with no credential as an `operator`. So
      through the bridge, a role check is valid only with the cookie of a logged-in account. A
      replay with the CDP Fetch domain and no cookie passes as an `operator`. The unit tests of
      the routes cover the 403 of a `viewer`.
- [x] run `pnpm build`, then `pnpm serve:csp` with `TADORU_API_URL` set on the command line to the
      bridge, not read from `.env.local`. Open each page with a CDP script in the scratchpad, at
      360 px and 1280 px, in both themes. Keep the screenshots for the pull request
- [x] check the switch: each choice, the countdown, the end time, "Turn on", the health line of the overview at
      once, and a `viewer` with no controls. Check the blocklists: refresh one, refresh all,
      accept the refused copy, and the unreachable row. Check the devices page
- [x] check each state with the CDP Fetch domain: loading, empty, a 503 of the blocklists, and a
      202 of a refresh. Read the browser console of each page. A violation of the policy stops the
      work
- [x] write what the check found in the Testing section of each feature file. Stop the scratch
      Tadoru and the bridge
- [x] run all five checks, which must pass before task 16

### Task 16: Verify acceptance criteria

- [x] make sure that each exit criterion of `docs/03-filter/00-phase.md` is met
- [x] make sure that the loading, empty and error states exist on each page of this phase, and on
      the switch
- [x] make sure that no control edits a device, a group or a rule, and that no control is a
      disabled stand-in (ADR-007)
- [x] make sure that no bare string is in JSX, no `style` prop is outside `components/ui/`, and
      no helper in `lib/` gives words
- [x] make sure that `manual/the-console.md`, `manual/overview.md`, `manual/blocklists.md` and
      `manual/devices.md` match the screens
- [x] run all five checks: `pnpm type-check`, `pnpm lint`, `pnpm format:check`, `pnpm test:run`
      and `pnpm build`

### Task 17: [Final] Update documentation

- [x] tick the exit criteria in `docs/03-filter/00-phase.md`, the tasks in each feature file, and
      the status in `docs/README.md`
- [x] update `01-architecture.md` and `06-typescript-style.md` where the code chose something new:
      the shared switch state, a 202 with a problem body, and a sequence of changes
- [x] add to `docs/99-reference/server-requests.md`: a route that refreshes every source, and the
      addresses of each device in `GET /api/clients`. Add a section "What phase 03 learned"
- [x] move this plan to `docs/plans/completed/` (the run moves the plan at the end)
- [x] run all five checks

## Decisions made while planning

1. The blocklists page and the devices page have designs of their own in `02-blocklists.md` and
   `03-devices.md`, marked as drafts for the maintainer. The page map does not change until the
   maintainer approves them. The maintainer asked the run to go on, so the drafts do not block
   tasks 12 to 14. The designs stay small, so a change after the review is cheap.
2. The switch state lives in one provider in the dashboard layout. The top bar and the overview
   read the same copy, so they never disagree for long.
3. The provider reads `GET /api/blocking/state` every 15 seconds while the tab is visible. Another
   user or the command line can change the switch, and ADR-009 names only two pages. Task 5
   writes ADR-020, which extends ADR-009. The switch poll has no pause and no `PollBar`. The top
   bar has no room for one, and a paused switch shows a stale state of a control that changes what
   the server blocks. ADR-020 says so.
4. If the provider has a state, the health line of the overview uses it. Else the health line uses
   `blocking_disabled` of `/api/health`. A change of the switch therefore shows at once, with no
   extra read of `/api/health`. The console does not compare the times of the two reads. Both
   poll every 15 seconds, so a comparison gains 15 seconds at most. A second read of health after
   each change, or an event between the top bar and the overview, was rejected. Both add a request
   or a channel, and the answer of the `PUT` already holds the new state.
5. The end of a timed off is the time of the read plus `remaining_seconds`, in the clock of the
   browser. The server sends no end time, and the browser clock can differ from the server clock.
6. At the end of a timed off, the switch reads the state again. So the top bar shows "Blocking on"
   from the server, not only from the clock of the browser.
7. The countdown rounds up, so it never shows "0:00" while blocking is off. It is hidden from
   screen readers. The end time, "Turns on at 21:40", shows in small text next to it, and screen
   readers read it. At 360 px, the end time moves into the tooltip. Exit criterion 2 asks that
   the user sees the end time.
8. Turning blocking off asks no question. The page map asks for one click, and the off ends by
   itself or with one click. Turning it on asks nothing either.
9. A `viewer` sees the state of the switch and its countdown, with no menu and no button. The
   server refuses the `PUT` for that role, and ADR-007 refuses a disabled stand-in. The same rule
   hides "Refresh", "Refresh all" and "Accept this copy".
10. "Blocking is off" in the health line keeps no link. The switch is in the top bar of the same
    page, so a link has no place to go. ADR-014 says that each problem links to the page that
    fixes it, so ADR-020 records this as a deviation from ADR-014.
11. "Refresh all" sends one refresh after the other, in the order of the page. The server has no
    such route and runs one pass at a time. The run stops at the first failure or 202, because the
    next refresh then gets a 409. Task 10 writes ADR-021, and task 17 asks the server for a route.
12. An accept asks first with `Ask`, because it serves a copy that a gate of the server refused.
    The question names the source, and the description gives the problem of the server.
13. A device does not link to the query log. The query log filters by address, and
    `GET /api/clients` gives no addresses. Task 17 asks the server for them.
14. The client `default` shows last, as "Every other device", because it is not one device. The
    group `default` stays first, as the server sends it.
15. The blocklists page and the devices page do not poll. ADR-009 names only the overview and the
    query log, and the cache page set the same rule in phase 02. Each page reads on open, on "Read
    again", and after each action.
16. A 202 of a refresh or an accept is a success of HTTP with a problem body. The route function
    tells it apart by its `type` and its `status`, and gives `running`. A change of `request` in
    `lib/api/client.ts` for one status was rejected, because no other route answers a 202.
17. After a refresh or an accept that worked, the row takes the report of the answer at once. After
    a failure or a 202, the page reads the whole list again, because the state on the server can
    differ.
18. The state `empty` is "No rules" in `crimson`, as `refused` is. The health line counts both as
    failing, because neither serves a rule. An unknown state shows the word of the server in
    `ochre`.
19. The counts of a body hide behind "Details". The problem, the same body, the disk warning and
    the interval show under the row, because they say what to do.
20. No new fixture of the OpenAPI document is needed. `tests/fixtures/openapi.json` already holds
    the switch, the refresh, the accept and the clients routes, and `schema.d.ts` their types.
21. Task 15 runs a scratch Tadoru of its own with a TCP bridge to its socket, because the API keeps
    to its socket. It sets `TADORU_API_URL` on the command line, so `.env.local` and the server of
    the maintainer at `127.0.0.1:8080` are never used. A refused source and an unreachable source
    come from the configuration, so no stub is needed for them. The bridge is the `node:http`
    script of phase 02 in the scratchpad, because `socat` is not on the machine. The unreachable
    source has an `https` URL, because the server refuses a plain `http` URL. The serving source
    sets `min_rules = 1`, so the default gates do not refuse its 3 rules.
22. Each ADR and each manual page goes into the commit of its change, as AGENTS.md asks. ADR-020 is
    in task 5, and ADR-021 is in task 10. The top bar part of `manual/the-console.md` is in task 6.
23. The server takes a socket request with no credential as an `operator`. Through the bridge, a
    role check is therefore valid only with the cookie of a logged-in account. The unit tests of
    the routes cover the 403 of a `viewer`.
24. The `Switch` keeps an `other` state, though the server sends only `on` or `off`. It matches
    `stateOf` of the blocklists page, and the switch draws it in one branch.
25. Each test of a clock text, such as "until 21:40" and "Last read", runs inside
    `withZone("America/New_York", ...)`. `test:run` sets `TZ=UTC`, which hides a mix of local
    time and UTC.

## Post-Completion

Manual verification:

- The blocklists page, the devices page, `02-blocklists.md` and `03-devices.md` are drafts. The
  maintainer reviews the designs. If they are approved, a Blocklists section and a Devices
  section go into `05-page-map.md`. If not, tasks 12 to 14 change to match the review.
- The maintainer approves the words of the switch, such as "Turn off until you turn it on", and the
  place of the switch at 360 px.
- Look at each page and the switch with a screen reader. Check that the countdown is silent and
  the end time is read.
- Leave blocking off for 5 minutes with the tab open, and check that the top bar and the health
  line turn back to on at the end.
- If task 15 was skipped for want of Chrome, run the check in Chrome by hand.

Deferred to a later phase:

- Edit controls for rules, devices and groups, in the release of the server that writes
  `blocking.toml` and `clients.toml` (C1, C11).
- A link from a device to its queries, once the server gives the addresses of each device.

External system updates (the maintainer decides, in the server repository):

- A route that refreshes every source in one request.
- The addresses or selectors of each device in `GET /api/clients`.
- Reads and writes of `blocking.toml` and `clients.toml` (C1, C11).
