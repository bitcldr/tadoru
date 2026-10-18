# The Blocklists

> This design is a draft for the review of the maintainer. The page map does not change until the
> maintainer approves it.

## What

The blocklists page shows each blocklist source of the server, in the order of `blocking.toml`.
Each row gives the state of the source, its rules, its size and its last read. An `operator` or an
`admin` can refresh one list or all lists. They can also accept a copy of a list that a gate of the
server refused. The page does not poll.

## Why

A user who sees "1 of 3 blocklists serve no rules" on the overview needs to know which list fails
and why. The user also needs to read a list again after its publisher fixed it. Sometimes the user
accepts a copy that the server refused, and needs the server to serve it. Without this page, the
user must call the API by hand.

## Routes

| Route                                     | Role                  | What the page does with the answer     |
| ----------------------------------------- | --------------------- | -------------------------------------- |
| `GET /api/blocking/sources`               | Any role              | Shows each source and its state        |
| `POST /api/blocking/sources/{id}/refresh` | `operator` or `admin` | The row takes the report, with a toast |
| `POST /api/blocking/sources/{id}/accept`  | `operator` or `admin` | The row takes the report, with a toast |

- `GET /api/blocking/sources` answers an array of `SourceReport`, in the order of `blocking.toml`.
  A server that keeps no lists answers 503 of type `/problems/blocking-not-running`.
- A `SourceReport` has:
  - `id`, `origin` and `state`. `origin` is a URL or a path inside the configuration root. `state`
    is `ok`, `refused` or `empty`. `refused` means that a gate refused the body, and nothing
    serves. `empty` is every other way to serve nothing. A source with an older copy that serves
    is `ok`, also when a gate refused its last body.
  - `serving?`: `{ rules, bytes, fetched_at?, counts }`. `counts` holds the counts of the lines of
    the body, and `unread` holds the shapes of rule that the server cannot read.
  - `last_attempt?`: `{ state, at, succeeded_at?, problem?, refused?, same_body_as?,
declared_expiry?, stored }`. Its `state` is `read`, `unchanged`, `recompiled`, `refused`,
    `unreachable` or `failed`. `refused` is the SHA-256 of the refused body, as 64 hexadecimal
    characters. A pass that does not reach the host keeps the `refused` of the pass before it. A
    `stored` of false means that the disk did not get the list. The server leaves out a `stored`
    of true.
  - `interval_minutes?`: how often the server reads the source.
  - Each time is in seconds since the Unix epoch.
- `POST /api/blocking/sources/{id}/refresh` takes `x-csrf-token` and no body. It answers the
  `SourceReport` of the source after the pass.
- `POST /api/blocking/sources/{id}/accept` takes `x-csrf-token`. The body is `{ checksum }`, the
  `last_attempt.refused` of the source. The server accepts it whenever the record of the last pass
  holds that checksum, whatever the `state` of the source. It answers the `SourceReport` after the
  pass. The server
  does not ask the four gates about content again for this one body. The two gates about bytes
  stay.
- The refresh and the accept share their other answers:
  - 202 of type `/problems/pass-running`: the pass takes longer than 20 seconds, and goes on. The
    body is a problem document with `status: 202`. `request` gives it as `ok: true`, because 202
    is a success of HTTP.
  - 400 of type `/problems/checksum-needed`, for an accept with no checksum or a bad one.
  - 403 for a `viewer`. 404 for an id that the configuration does not name.
  - 409 of type `/problems/pass-running` (one pass runs at a time), `/problems/nothing-refused`,
    `/problems/another-body` or `/problems/revision-moved`.
  - 500 of type `/problems/pass-failed`. 503 of type `/problems/blocking-not-running`.
- The server has no route that refreshes every source in one request. So "Refresh all" is a
  sequence in the console: it sends one refresh after the other. The request for such a route is
  in `docs/99-reference/server-requests.md`.
- The server has no read or write of `blocking.toml` yet (C1). So the page cannot add, change or
  remove a source or a rule.

## Design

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

The design stays small, so a change after the review is cheap.

### The route functions

- `refreshBlocklist(id, send?)` and `acceptBlocklist(id, checksum, send?)` live in
  `lib/api/blocklists.ts`, next to `readBlocklists`. Each one puts the id in the path with
  `encodeURIComponent`.
- Each one gives `Result<PassAnswer>`:
  - `{ kind: "done"; source: SourceReport }` for a 200.
  - `{ kind: "running" }` for a 202. The function tells the problem document of a 202 from a
    `SourceReport` by a string `type` and the number `status` 202.
  - Any other body of a success, such as an empty one, gives a problem of the console of type
    `console/bad-body`. So no caller gets `done` with no source.
- No change sends an `Idempotency-Key`. A second refresh reads the list again, which is safe.

### The header and the rows

The helpers are in `lib/blocklists/view.ts`. Each one that gives text gives a `Phrase`.

- The header line sums the lists, the rules of `serving.rules`, and the bytes of `serving.bytes`.
  A rule in two lists counts twice, as on the overview card.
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
  - If `stored` is false, "The server did not save this list to disk. A restart loses it.", in
    `ochre`.
  - "Read every 8 hours", from `interval_minutes`. A count of whole hours gives hours, and another
    count gives minutes.
- "Details" opens a disclosure under the row with the counts of `serving.counts`. A count of 0 is
  left out. `unreadParts(unread)` gives one `Phrase` for each shape above 0, such as "9 rules with
  a modifier". The time of the body, `fetched_at`, is there too.
- On a phone, each row stacks its parts in two lines, and the action buttons go under them.

### The states of the page

- The page reads on open, on "Read again", and after each refresh or accept. It does not poll,
  because ADR-009 names only the overview and the query log.
- Loading: gray rows. An error: the words of the server and "Try again".
- A 503 of type `/problems/blocking-not-running` of the first read is the empty state "This server
  keeps no blocklists.", with the words of the server. `isNotRunning(problem)` checks the status
  and the type, so a 503 of a proxy gives the error state.
- An empty array gives "No blocklists yet. Add a source to blocking.toml on the server." The
  console cannot write that file (C1).

### The actions

- `canWrite(role)` in `lib/session/store.ts` is true for `operator` and `admin`. Only they see
  "Refresh", "Refresh all" and "Accept this copy". ADR-007 refuses a disabled stand-in.
- "Refresh" of one row: the row waits for the answer. A `done` answer replaces the row at once. A
  failure or a 202 makes the page read the whole list again, because the state on the server can
  differ.
- While the pass of one row runs, the actions of the other rows and "Refresh all" wait for it too.
  The server runs one pass at a time, so a second pass only gets a 409.
- A read and a pass never run at the same time. While a pass runs, "Read again" waits. While a
  read runs, "Refresh", "Refresh all" and "Accept this copy" wait. So an older read never writes
  over the row of a newer pass.
- The page clears the wait at the end of each pass, also when the row or the button has gone. So
  no button stays disabled.
- When `last_attempt.refused` holds a checksum, "Accept this copy" shows, whatever the `state` of
  the source. The server accepts that body in each case: a gate that refuses an update keeps the
  old copy serving, and a pass that does not reach the host keeps the checksum. `acceptOf(source)`
  gives this rule. A refused pass with no checksum shows the line of `blocklists.noChecksum` in
  place of the button. That line says that the server cannot accept a copy that it did not read in
  full.
- "Accept this copy" asks first with `Ask`, because it serves a copy that a gate refused.
  `acceptQuestion(source)` gives the question: "Serve the refused copy of tiny?" Its description
  gives the problem of the server. It also says that the server skips four gates for this one copy.
  A pass with no problem gives the description of `blocklists.askAcceptDetailNone`, which has only
  the second sentence.
  After a 409 of type `another-body`, the page reads the list again.
- `passPhrase(id, answer)` gives the toast after a refresh or an accept:
  - A `done` answer with `state` `ok` and a pass that worked: "tiny serves 3 rules", in the
    `saved` toast.
  - A `done` answer with `state` `ok` and a last pass that is `refused`, `unreachable` or
    `failed`: "tiny still serves its last good copy", with the problem of the server. It is the
    `info` toast, because the new body did not arrive or the server refused it.
  - A `done` answer with another state: "tiny serves no rules", with the problem of the server. It
    is the `info` toast, because the request worked and the list did not.
  - A `running` answer: "The read of tiny goes on. Read again in a minute." It is the `info`
    toast.
- Another failure shows the `failed` toast with the words of the server.

### Refresh all

- `refreshAll(ids, refresh, signal, onProgress)` in `lib/blocklists/refresh-all.ts` sends
  `refresh(id)` for each id, in the order of the page, one after the other. The server runs one
  pass at a time, so two refreshes at once give a 409. It takes `refresh` as a parameter, so a test
  gives a stub. `onProgress(id, current, total)` runs before each refresh.
- It gives `{ done: SourceReport[]; stopped?: RefreshStop }`:
  - Each 200 adds its report to `done`, and the next id goes.
  - The first failure stops the run with `{ kind: "problem", id, problem }`. A 409
    `pass-running` from the timer of the server stops it too.
  - A 202 stops the run with `{ kind: "running", id }`. The next refresh gets a 409 while that
    pass goes on.
  - An aborted `signal` stops the run before the next id, with `{ kind: "aborted" }`. Leaving the
    page aborts it. A signal that stops during the last refresh gives `aborted` too.
- `refreshAllSummary(outcome, count)` gives the toast at the end. An aborted run gives no toast.
- The button shows "Refreshing 2 of 3" while the run goes on. The row that the run refreshes now
  fades and is busy for screen readers. While the run goes on, the "Refresh" and "Accept this
  copy" of each row wait for it.
- At the end, one toast: "3 lists refreshed", or "2 of 3 lists refreshed. far-away stopped the
  run.", with the problem. Then the page reads the list again.
- ADR-021 records this sequence.

### Words on the screen

| Key                                  | Text                                                                           |
| ------------------------------------ | ------------------------------------------------------------------------------ |
| `blocklists.title`                   | Blocklists                                                                     |
| `blocklists.totalLists`              | {{count, number}} lists                                                        |
| `blocklists.totalRules`              | {{count, number}} rules                                                        |
| `blocklists.readAgain`               | Read again                                                                     |
| `blocklists.list`                    | List                                                                           |
| `blocklists.state`                   | State                                                                          |
| `blocklists.rules`                   | Rules                                                                          |
| `blocklists.size`                    | Size                                                                           |
| `blocklists.lastRead`                | Last read                                                                      |
| `blocklists.stateOf.ok`              | Serving                                                                        |
| `blocklists.stateOf.refused`         | Refused                                                                        |
| `blocklists.stateOf.empty`           | No rules                                                                       |
| `blocklists.stateOf.other`           | {{state}}                                                                      |
| `blocklists.attempt.read`            | Read                                                                           |
| `blocklists.attempt.unchanged`       | Unchanged                                                                      |
| `blocklists.attempt.recompiled`      | Recompiled                                                                     |
| `blocklists.attempt.refused`         | Refused                                                                        |
| `blocklists.attempt.unreachable`     | Unreachable                                                                    |
| `blocklists.attempt.failed`          | Failed                                                                         |
| `blocklists.attempt.other`           | {{state}}                                                                      |
| `blocklists.attempt.none`            | Not read yet                                                                   |
| `blocklists.sameAs`                  | Same list as {{id}}                                                            |
| `blocklists.notStored`               | The server did not save this list to disk. A restart loses it.                 |
| `blocklists.everyHours`              | Read every {{count, number}} hours                                             |
| `blocklists.everyMinutes`            | Read every {{count, number}} minutes                                           |
| `blocklists.details`                 | Details                                                                        |
| `blocklists.fetchedAt`               | The copy of {{time}}                                                           |
| `blocklists.counts.lines`            | {{count, number}} lines                                                        |
| `blocklists.counts.candidates`       | {{count, number}} lines meant as rules                                         |
| `blocklists.counts.duplicates`       | {{count, number}} duplicates                                                   |
| `blocklists.counts.ignored`          | {{count, number}} comments and blank lines                                     |
| `blocklists.counts.unsupported`      | {{count, number}} rules in a syntax that the server cannot read                |
| `blocklists.counts.invalid`          | {{count, number}} lines with no usable name                                    |
| `blocklists.counts.cancelled`        | {{count, number}} rules that a badfilter line took out                         |
| `blocklists.counts.cancelsUnmatched` | {{count, number}} badfilter lines that matched no rule                         |
| `blocklists.unread.modifier`         | {{count, number}} rules with a modifier                                        |
| `blocklists.unread.regex`            | {{count, number}} regular expressions                                          |
| `blocklists.unread.wildcard`         | {{count, number}} rules with a wildcard                                        |
| `blocklists.unread.leadingDot`       | {{count, number}} rules that start with a dot                                  |
| `blocklists.unread.cosmetic`         | {{count, number}} rules for the elements of a page                             |
| `blocklists.unread.url`              | {{count, number}} rules for a URL                                              |
| `blocklists.unread.other`            | {{count, number}} rules of another shape                                       |
| `blocklists.notRunning`              | This server keeps no blocklists.                                               |
| `blocklists.empty`                   | No blocklists yet. Add a source to blocking.toml on the server.                |
| `blocklists.refresh`                 | Refresh                                                                        |
| `blocklists.refreshAll`              | Refresh all                                                                    |
| `blocklists.refreshing`              | Refreshing {{current, number}} of {{total, number}}                            |
| `blocklists.accept`                  | Accept this copy                                                               |
| `blocklists.noChecksum`              | The server did not read all of this copy, so it cannot be accepted.            |
| `blocklists.askAccept`               | Serve the refused copy of {{id}}?                                              |
| `blocklists.askAcceptDetail`         | {{problem}} The server skips four of its checks for this one copy.             |
| `blocklists.askAcceptDetailNone`     | The server skips four of its checks for this one copy.                         |
| `blocklists.askAcceptButton`         | Serve this copy                                                                |
| `blocklists.serves`                  | {{id}} serves {{count, number}} rules                                          |
| `blocklists.servesNone`              | {{id}} serves no rules                                                         |
| `blocklists.keepsOld`                | {{id}} still serves its last good copy                                         |
| `blocklists.running`                 | The read of {{id}} goes on. Read again in a minute.                            |
| `blocklists.refreshed`               | {{count, number}} lists refreshed                                              |
| `blocklists.refreshStopped`          | {{done, number}} of {{count, number}} lists refreshed. {{id}} stopped the run. |

A text with a count also has a form for one, in the key that ends in `_one`, such as
`blocklists.totalLists_one`: "{{count, number}} list". The size uses `formatBytes`, and the times
use `formatDayClock`. A count of 0 never shows in "Details", so no text needs a form for zero.

## Tasks

- [x] Write `refreshBlocklist`, `acceptBlocklist` and `PassAnswer`, with their tests.
- [x] Write the helpers of `lib/blocklists/view.ts`, with their tests.
- [x] Write `refreshAll` and its summary, with their tests. Write ADR-021.
- [x] Build the page with the header line, the table, the lines under each row and "Details".
      Write `manual/blocklists.md`.
- [x] Write "Refresh", "Refresh all" and "Accept this copy", with their toasts and errors.
- [x] Fix the findings of the review of phase 03: accept from `last_attempt`, a safe `passAnswer`,
      no read during a pass, and the toast of a list that keeps its old copy.

## Testing

- `tests/lib/api/blocklists.test.ts`: the path of a refresh with the id encoded, the forgery
  token, no body, and `done` with the report. The body `{ checksum }` of an accept. A 202 with a
  problem body gives `running`. An empty 202, a 202 that is not a problem document, and an empty
  200 each give a problem of the console. A 400, a 403, a 404, a 409 of each type, a 500 and a
  503 each give their problem.
- `tests/lib/blocklists/view.test.ts`: `stateOf` and `attemptOf` of each state, the totals, the
  lines under a row, the interval in hours or minutes, `unreadParts`, `acceptOf` of a serving and
  an unreachable source, `acceptQuestion`, `passPhrase` and `isNotRunning`. The tests of a time
  run inside `withZone("America/New_York", ...)`.
- `tests/lib/blocklists/refresh-all.test.ts`: three reports in order and never two at once, a 409
  on the second id, a 202, an aborted signal, a signal aborted during the last refresh, and the
  summary of each outcome.
- `tests/lib/blocklists/words.test.ts`: holds `common.json` to the table above.
- By hand: the page at 360 px and wide, in both themes, and with the keyboard only. Check the
  loading, empty and error states, a 503, and the actions as `viewer` and as `operator`.
- Task 15 of the plan checked the page in headless Chrome, against a scratch server with three
  sources and `pnpm serve:csp`. All checks passed:
  - `ours` showed "Serving", `tiny` showed "Refused" with "Accept this copy", and `far-away` showed
    "Unreachable" with the problem of the server.
  - "Refresh" of one row sent one `POST` and showed "ours serves 12 rules", with no new read.
    "Refresh" of `far-away` showed "far-away serves no rules" with the problem.
  - "Refresh all" showed "Refreshing 1 of 3", sent the three refreshes in page order, one at a
    time, and showed one toast "3 lists refreshed" and one read.
  - A 202 of a refresh, from the CDP Fetch domain, showed "The read of ours goes on" and read the
    list again.
  - "Accept this copy" asked first, with the focus on "Cancel". It sent the checksum, and `tiny`
    then showed "Serving" with "tiny serves 3 rules".
  - The loading state, the empty state, a 503 and a 500 with "Try again" each showed as designed.
  - The page had no sideways scroll at 360 px, in both themes. An operator saw the actions. A
    viewer saw the table with no action.
  - The browser console showed no policy violation and no error, other than the forced answers.
