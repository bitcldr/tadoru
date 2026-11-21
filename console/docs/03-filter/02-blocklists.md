# The Blocklists

> On 2026-10-25, the maintainer approved the three screens of `blocking.toml` (ADR-040). This page
> changes the sources. The rest of this design, from the first round of phase 03, is still a draft
> for the review of the maintainer.

## What

The blocklists page shows each blocklist source of the server, in the order of `blocking.toml`. Each
row gives the state of the source, its rules, its size and its last read. An `operator` or an
`admin` can refresh one list or all lists. They can also accept a copy of a list that a gate of the
server refused. The page does not poll. They also add, change, move and remove a source of
`blocking.toml`, and save the change after a review.

## Why

A user who sees "1 of 3 blocklists serve no rules" on the overview needs to know which list fails
and why. The user also needs to read a list again after its publisher fixed it. Sometimes the user
accepts a copy that the server refused, and needs the server to serve it. Without this page, the
user must call the API by hand.

## Routes

| Route                                     | Role                  | What the page does with the answer      |
| ----------------------------------------- | --------------------- | --------------------------------------- |
| `GET /api/blocking/sources`               | Any role              | Shows each source and its state         |
| `POST /api/blocking/sources/{id}/refresh` | `operator` or `admin` | The row takes the report, with a toast  |
| `POST /api/blocking/sources/{id}/accept`  | `operator` or `admin` | The row takes the report, with a toast  |
| `POST /api/blocking/refresh`              | `operator` or `admin` | One toast, then the page reads the list |
| `GET /api/blocking`                       | Any role              | Gives the sources of the file, in order |
| `PATCH /api/blocking`                     | `operator` or `admin` | Saves the changed list of sources       |
| `POST /api/blocking/check`                | `operator` or `admin` | Checks the change in the review         |
| `GET /api/clients`                        | Any role              | Gives the groups that name a source     |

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
    body is a problem document with `status: 202`. `call` gives it as `ok: true`, because 202
    is a success of HTTP.
  - 400 of type `/problems/checksum-needed`, for an accept with no checksum or a bad one.
  - 403 for a `viewer`. 404 for an id that the configuration does not name.
  - 409 of type `/problems/pass-running` (one pass runs at a time), `/problems/nothing-refused`,
    `/problems/another-body` or `/problems/revision-moved`.
  - 500 of type `/problems/pass-failed`. 503 of type `/problems/blocking-not-running`.
- `POST /api/blocking/refresh` takes `x-csrf-token` and no body. The server reads every source, one
  after the other, in the order of `blocking.toml`. It answers:
  - 200 with `RefreshAll`, `{ sources: SourceRun[] }`. Each `SourceRun` has `id`, `outcome`,
    `attempt?` and `report?`. `outcome` is `ran`, `superseded` (the source changed while the
    server read it, so nothing was kept) or `removed` (the configuration does not name it now). A
    source that the server could not reach is `ran` too.
  - 202 of type `/problems/pass-running`: the run takes longer than 20 seconds, and goes on.
  - 409 of type `/problems/pass-running`: a pass runs already, so the request started nothing.
  - 500 of type `/problems/pass-failed`: a pass panicked. The sources before it keep what they read,
    and the rest were not read in this run.
  - 503 of type `/problems/blocking-not-running` or `/problems/busy`. 403 for a `viewer`.
- `GET /api/blocking` answers `Blocking` with an `ETag`. Its `source` is the list of
  `BlockingSource`, in the order of the file. A member that the source leaves out reads as `null`,
  or as its default for `subtree`, `exceptions` and `format`. A server with no `blocking.toml`
  answers every default, so the list is empty.
- `PATCH /api/blocking` takes `If-Match`, `Idempotency-Key` and `x-csrf-token`, and the body `{
source: [...] }`. The list goes whole and replaces every `[[source]]` block. A list equal to the
  one that runs changes nothing. The answer is `Applied`. The other answers are those of the
  settings forms (`04-server/01-forms.md`). A refusal of a source names its place, such as
  `source[0].nosuch`. Or it names a member alone, such as `url` or `id`, or the list, `source`.
- A list that the file writes on one line, or a block with a table under it, cannot be replaced in
  place. The server then refuses the change with 422 and the setting `source`, with words such as
  "is written in this file as something other than [[source]] blocks, so it is not replaced here.
  Send the whole file". There are two ways out. `tadoru config edit` of `blocking.toml` works with
  the server stopped. On a running server, it waits for the server task of
  `05-blocking-and-clients.md` that gives `config apply`, `config edit` and `config show` of the two
  files. The other way is a `PUT /api/blocking` of the whole file, which the server builds as task 7
  of its feature 10.05. The console sends no file (ADR-008).
- `POST /api/blocking/check` is the dry run of the change. The server builds it as task 8 of its
  feature 10.05. The review sends it as it opens, and a 404 or a 405 means that the server has no
  dry run yet (ADR-036.6).
- A `null` inside an entry is the same as a member left out. The live check of 2026-10-25 sent
  `min_rules: null` and `path: null`, and the server took them.
- The server reads a new source at once after the save. The live check saw the state `empty` with no
  `last_attempt` at the save, and the first pass less than one second later.
- A group of `GET /api/clients` names a source where its `sources` is `named` and its
  `resolved_sources` holds the id. A removal of such a source gives a 422 about `clients.toml`.
- Rules and the single settings of the file are on other pages: `04-rules.md` and
  `05-blocking-settings.md`. ADR-040 records the split.

## Design

```
+----------------------------------------------------------------------------+
| Blocklists  3 lists, 224,572 rules, 5.2 MB in memory                       |
|                                                 [Read again] [Refresh all] |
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

The helpers are in `features/blocklists/view.ts`. Each one that gives text gives a `Phrase`.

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
- `stateInfoKey(word)` gives the tip of a word of the state or of the last pass, in a `CodeTip`.
  Only "Refused" has one, because the word alone does not say what was refused, or whether the
  list still blocks. In "State", the list serves nothing. Under "Last read", the list keeps the
  copy that it served before, if it has one.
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
- The page reads the file, `GET /api/blocking`, and the state, `GET /api/blocking/sources`, at the
  same time. The read of the file decides the rows and the empty state.
- Loading: gray rows. A failed read of the file: the words of the server and "Try again".
- An empty `source` is the empty state. It has words only: "No blocklists yet." for a writer, who
  keeps "Add a list" in the header, and "No blocklists yet." with "An operator can add a list." for
  a viewer. An absent file and an empty file look the same.
- A row with no report, such as a new source before its first pass, shows "Not read yet". The server
  reads a new source at once after the save, so the read after the save often shows the first pass
  already.
- A failed read of the state keeps the rows of the file. Each row shows "State unknown", and a line
  above the table gives the words of the server. For a 503 of type `/problems/blocking-not-running`,
  the line starts with "This server keeps no blocklists.". `isNotRunning(problem)` checks the status
  and the type.

### The actions

- `canWrite(role)` in `lib/session/store.ts` is true for `operator` and `admin`. Only they see
  "Refresh", "Refresh all" and "Accept this copy". ADR-007 refuses a disabled stand-in.
- "Refresh" of one row: the row waits for the answer. A `done` answer replaces the row at once. Then
  the page reads the whole list again after each answer, because the state on the server can
  differ (`passChange` in `features/blocklists/reads.ts`).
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

- `refreshAllBlocklists(send?)` in `lib/api/blocklists.ts` gives `Result<RunAnswer>`:
  `{ kind: "done"; sources }` for a 200, and `{ kind: "running" }` for a 202. A body that is
  neither gives a problem of the console of type `console/bad-body`.
- `refreshAll(page, options)` in `features/blocklists/refresh-run.ts` runs "Refresh all". The page
  gives the refresh, the read, a signal and callbacks, so a test gives stubs and no timer:
  1. It reads the list, so it has the time of the last pass of each source. If the read fails, it
     takes the list of the page.
  2. It sends the refresh once.
  3. A 202 gives the `info` toast "The run goes on. The page reads the lists again until it
     ends." Then it reads the list every 5 seconds, 120 times at most. Each read fills the table.
     The run ends when each source of the first read shows a newer pass, or is not in the list
     any more. `runProgress(before, now)` counts them. A read that fails for good ends the
     reads, with `refused` and `started`: a 503 `blocking-not-running`, a 401 or a 403. Another
     failed read, such as no network or a 429, waits for the next one.
  4. A 500 `pass-failed` reads the list once, and counts the sources with a newer pass.
- It gives a `RunOutcome`: `done` with the rows of a 200, `ended` or `late` after a 202, `failed`
  for a 500, `refused` for every other failure, and `aborted` when the signal stopped it.
- `refreshAllSummary(outcome)` gives the toast at the end:
  - Every source `ran`, or a run that ended after a 202: "3 lists refreshed", the `saved` toast.
  - A source `superseded` or `removed`: "2 of 3 lists refreshed", the `info` toast, with the line
    "Changed or removed during the run, so nothing was kept: far-away."
  - Reads that stopped before the run ended: "The run still goes on. Read again in a minute."
  - A 500: "1 of 3 lists refreshed. A fault ended the run. Read the log of the server.", with
    the problem. If the read after it failed, or if it counts every source: "A fault ended the run.
    The lists before it keep what they read. Read the log of the server."
  - A 409: "No list was refreshed. Try again in a moment." A 503: "No list was refreshed." Each
    has the problem. Another failure, such as a 403 or no network, and a read that fails for good
    after a 202, give the words of the problem alone.
  - An aborted run gives no toast.
- The button shows "Refreshing all lists" while the request waits. After a 202 and a read, it
  gives the place of the next source: one more than the sources with a newer pass, and at most
  their count, such as "Refreshing 2 of 3" after one source.
- While the run goes on, "Read again", the "Refresh" and "Accept this copy" of each row, and the
  save wait for it. The save bar then says "The save waits until "Refresh all" ends." "Refresh
  all" waits for a save too. At the end, the page reads the list again.
- Leaving the page stops the reads, with no toast. The run goes on in the server.
- ADR-044 records this design. It supersedes ADR-021, the sequence of one refresh per source.

### Change the sources

```
+----------------------------------------------------------------------------------+
| Blocklists  3 lists, 224,572 rules, 5.2 MB in memory                             |
|                                          [Read again] [Refresh all] [Add a list] |
+----------------------------------------------------------------------------------+
| hagezi-pro  (changed)     Serving    224,572   5.2 MB  10-18 21:40  [Refresh] [...] |
|  https://cdn.../pro.txt                                                          |
| new-list    (new)         Not read yet                                    [...]  |
| far-away    (removed)     struck out                                   [Undo]    |
+----------------------------------------------------------------------------------+
| 3 changes                                        [Discard]  [Review and save]    |
+----------------------------------------------------------------------------------+
```

- The rows follow the order of `source` in the file, and each row takes its state from the report of
  its id. "The states of the page" above gives the states of a row and of the page.
- The draft is the draft of lists of `lib/drafts/lists-draft.ts`, with the one list `source`
  (ADR-040). The Rules page uses it with three lists. The key rule, the merge after a 409, the save
  bar, the review and the leave guard are those of the settings forms.
- Each entry of the draft has a key of the console, set at the read or at the add, and never sent
  (ADR-040.3). The marks, the "Undo" of a removal and the review follow that key, not the place. A
  read again keeps the keys of a list that equals the old base by value. The merge compares the
  lists without their keys. A read equal to the draft is no conflict, and takes the keys of the
  draft. Any other read over the edits is a conflict. Until the pick, the rows, the count and the
  review keep the old base, and a line above the table offers "Keep your list" and "Take the list of
  revision N". The save bar says to pick a list first, and "Review and save" waits. "Take the list
  of revision N" gives the draft the keys of the new read. "Keep your list" gives each entry of the
  new read the key of an equal entry of the draft, then of the draft entry with the same id
  (ADR-042).
- "Add a list" opens the form of a new source, and "Done" puts it at the end of the list. The menu
  of a row holds "Edit", "Move up", "Move down" and "Remove". "Done" puts the entry in the draft,
  and nothing goes to the server before "Save changes".
- The form of a source opens in the form drawer (ADR-049):
  - "Name": the id, in the mono face, only for a new source. The id of a source does not change
    (ADR-040.5). The form refuses an id that the draft holds already.
  - "Where the list is": "A web address" (`url`) or "A file in the config root" (`path`).
    The body holds only the one that the user picks. The help of the file says that the file must be
    in the folder already, because the console cannot upload it (C10).
  - "Its allow rules cancel" (`exceptions`), right under "What the list does" (`action`) where
    the server offers it, then "Read as" (`format`), "Block the names under each name" (`subtree`)
    and "Read every" (`refresh_hours`, in hours). For an allow list, "Its allow rules cancel" is
    grayed out in place (07.04 task 8i).
    - "Checks of a new copy", a disclosure with the six gates of the source: `max_source_bytes`,
      `max_invalid_percent`, `min_rules`, `min_share_percent`, `max_compiled_bytes` and
      `max_count_drift_percent`. An empty field takes the gate of the file. For a source with a
      `path`, an empty "Fewest rules" (`min_rules`) is 1, whatever the file says, and its help says
      so.
  - The limits, the closed choices and the defaults come from the schema `BlockingSource`. A test
    holds the members to it.
  - The form tells the drawer whether it holds a change: `inputsEdited` of `lib/form-close.ts`
    compares the inputs with those that it opened with. With a change, the first Cancel, Escape or
    click outside arms "Discard changes", as "The form drawer" of `04-feedback.md` says. The page
    keeps the source that the form opened with while the drawer slides out (`nextShown`), and
    "Done" adds or edits only while the form is open (`takesDone`).
- An entry keeps the members that the console does not know (ADR-033.4). A member left empty is left
  out of the entry. A new entry leaves out `subtree`, `exceptions` and `format` while they hold the
  default of the schema. An entry of the read keeps them as the read gave them, unless the user
  changes them. So an entry that the user did not change equals the read.
- "Remove" asks first: "Remove far-away?", with "After the save, the server stops blocking the names
  of this list.". A group can name the source. Then the question also names the group. It says that
  the server refuses the save until the group stops naming the source. If `GET /api/clients` fails,
  the question has no line about groups, and the server still refuses such a save. Each open reads
  the groups again, and the question names no group while the read runs. A removed row
  stays, struck out, with "Undo", until the save.
- "Move up" and "Move down" move the entry one place. The focus stays on the menu button of the row.
  A changed row has a mark at its left edge, with the word "new", "changed", "moved" or "removed"
  for a screen reader.
- "Refresh" and "Accept this copy" stay on each row that runs, also while the draft holds a change.
  A new row has neither.
- The review lists each change by entry: "Add new-list", "Change hagezi-pro: url", "Move tiny from 2
  to 1", "Remove far-away". It matches the entries by their keys. A move is a change of order among
  the entries that stay, so a removal moves no other entry. Where the order allows more than one
  answer, the review names the entries that the user moved, and keeps the order of the others.
  "From" is the place among the entries of the read that stay, and "to" is the place among the sent
  entries that stay, both counted from 1 (ADR-041). So a, b, c with a removed and b moved below c
  gives "Move b from 1 to 2". A line whose "from" equals its "to" does not show. Under the list is
  the line about comments of ADR-040.3.
- A refusal at a place, such as `source[2].url`, marks that row with the words of the server. Every
  other refusal shows above the table with the words of the server (ADR-040.6). That covers a member
  alone, such as `url` or `id`, and the list alone, `source`. It also covers a member of a source
  that has the name of a single setting, such as `refresh_hours` or `min_rules`. A 422 whose `file`
  is `clients.toml`, such as `group.kids.sources`, adds a link to the Devices page.
- A refusal above the list of the review also shows the `file` and the `setting` that it names, in
  this order, each with its label: "File" `clients.toml`, "Setting" `group.kids.sources`. The values
  are in the mono type. The server sends the full path of the file, such as
  `/var/lib/tadoru/config/clients.toml`, and the line gives its name alone. A field that the server
  leaves out gives no line. `placeOfProblem` of
  `lib/drafts/problems.ts` gives the lines. So a user who removes a source sees which group still
  names it, because the `detail` of the server names no group.
- After "Back", a refusal of "Save changes" that names no row shows above the table with the same
  lines: `RefusalLines` of `components/forms/list-parts.tsx`, which the review uses too. The link
  to the Devices page comes under them. `refusalAbove` of `lib/drafts/lists-draft.ts` picks the refusal.
  A refusal whose key names a row, also a removed row, shows under that row alone. A refusal with
  a key that names no row shows above the table too. A refusal of the check that names no row goes
  when the review closes (ADR-040.6), so it shows only in the review.
- The row of a refusal at a place shows the words of the server under it, and an error mark at its
  left edge. An edit of the list clears the refusal.
- A 413 `body-too-large` shows the words of the server above the table, and the review stays open.
- A 409 of the save reads the file again and keeps the edits. The toast of the merge says so, and
  the review stays open with the line of a stale check.
- A place in a refusal of the check marks the line of that entry in the review. A new check wins
  over an older refusal. The review shows in the form drawer, with "Back", as "The form drawer" of
  `04-feedback.md` says. "Back" moves a check refusal that names an entry to its row, and moves
  the focus to the menu button of that row (ADR-040.6).
- A read that lands while the review is open runs the check again. A read that started before a save
  or a pick drops its answer (ADR-036.9).
- After a removal, the focus moves to the "Undo" of the row. After "Undo", it moves to the menu
  button of the row. A failed "Done" moves the focus to the first input with an error.
- After `saved`, the page reads both answers again.

- A viewer sees no "Add a list", no menu and no save bar (ADR-007).

### Words on the screen

| Key                                              | Text                                                                                                                                                                           |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `blocklists.title`                               | Blocklists                                                                                                                                                                     |
| `blocklists.totalLists`                          | {{count, number}} lists                                                                                                                                                        |
| `blocklists.totalRules`                          | {{count, number}} rules                                                                                                                                                        |
| `blocklists.totalSize`                           | {{size}} in memory                                                                                                                                                             |
| `blocklists.readAgain`                           | Read again                                                                                                                                                                     |
| `blocklists.list`                                | List                                                                                                                                                                           |
| `blocklists.state`                               | State                                                                                                                                                                          |
| `blocklists.rules`                               | Rules                                                                                                                                                                          |
| `blocklists.size`                                | Size                                                                                                                                                                           |
| `blocklists.lastRead`                            | Last read                                                                                                                                                                      |
| `blocklists.stateOf.ok`                          | Serving                                                                                                                                                                        |
| `blocklists.stateOf.refused`                     | Refused                                                                                                                                                                        |
| `blocklists.stateOf.empty`                       | No rules                                                                                                                                                                       |
| `blocklists.stateOf.other`                       | {{state}}                                                                                                                                                                      |
| `blocklists.attempt.read`                        | Read                                                                                                                                                                           |
| `blocklists.attempt.unchanged`                   | Unchanged                                                                                                                                                                      |
| `blocklists.attempt.recompiled`                  | Recompiled                                                                                                                                                                     |
| `blocklists.attempt.refused`                     | Refused                                                                                                                                                                        |
| `blocklists.attempt.unreachable`                 | Unreachable                                                                                                                                                                    |
| `blocklists.attempt.failed`                      | Failed                                                                                                                                                                         |
| `blocklists.attempt.other`                       | {{state}}                                                                                                                                                                      |
| `blocklists.attempt.none`                        | Not read yet                                                                                                                                                                   |
| `blocklists.sameAs`                              | Same list as {{id}}                                                                                                                                                            |
| `blocklists.notStored`                           | The server did not save this list to disk. A restart loses it.                                                                                                                 |
| `blocklists.everyHours`                          | Read every {{count, number}} hours                                                                                                                                             |
| `blocklists.everyMinutes`                        | Read every {{count, number}} minutes                                                                                                                                           |
| `blocklists.details`                             | Details                                                                                                                                                                        |
| `blocklists.fetchedAt`                           | The copy of {{time}}                                                                                                                                                           |
| `blocklists.counts.lines`                        | {{count, number}} lines                                                                                                                                                        |
| `blocklists.counts.candidates`                   | {{count, number}} lines meant as rules                                                                                                                                         |
| `blocklists.counts.duplicates`                   | {{count, number}} duplicates                                                                                                                                                   |
| `blocklists.counts.ignored`                      | {{count, number}} comments and blank lines                                                                                                                                     |
| `blocklists.counts.unsupported`                  | {{count, number}} rules in a syntax that the server cannot read                                                                                                                |
| `blocklists.counts.invalid`                      | {{count, number}} lines with no usable name                                                                                                                                    |
| `blocklists.counts.cancelled`                    | {{count, number}} rules that a badfilter line took out                                                                                                                         |
| `blocklists.counts.cancelsUnmatched`             | {{count, number}} badfilter lines that matched no rule                                                                                                                         |
| `blocklists.unread.modifier`                     | {{count, number}} rules with a modifier                                                                                                                                        |
| `blocklists.unread.regex`                        | {{count, number}} regular expressions                                                                                                                                          |
| `blocklists.unread.wildcard`                     | {{count, number}} rules with a wildcard                                                                                                                                        |
| `blocklists.unread.leadingDot`                   | {{count, number}} rules that start with a dot                                                                                                                                  |
| `blocklists.unread.cosmetic`                     | {{count, number}} rules for the elements of a page                                                                                                                             |
| `blocklists.unread.url`                          | {{count, number}} rules for a URL                                                                                                                                              |
| `blocklists.unread.other`                        | {{count, number}} rules of another shape                                                                                                                                       |
| `blocklists.notRunning`                          | This server keeps no blocklists.                                                                                                                                               |
| `blocklists.refresh`                             | Refresh                                                                                                                                                                        |
| `blocklists.refreshAll`                          | Refresh all                                                                                                                                                                    |
| `blocklists.refreshing`                          | Refreshing {{current, number}} of {{total, number}}                                                                                                                            |
| `blocklists.accept`                              | Accept this copy                                                                                                                                                               |
| `blocklists.noChecksum`                          | The server did not read all of this copy, so it cannot be accepted.                                                                                                            |
| `blocklists.askAccept`                           | Serve the refused copy of {{id}}?                                                                                                                                              |
| `blocklists.askAcceptDetail`                     | {{problem}} The server skips four of its checks for this one copy.                                                                                                             |
| `blocklists.askAcceptDetailNone`                 | The server skips four of its checks for this one copy.                                                                                                                         |
| `blocklists.askAcceptButton`                     | Serve this copy                                                                                                                                                                |
| `blocklists.serves`                              | {{id}} serves {{count, number}} rules                                                                                                                                          |
| `blocklists.servesNone`                          | {{id}} serves no rules                                                                                                                                                         |
| `blocklists.keepsOld`                            | {{id}} still serves its last good copy                                                                                                                                         |
| `blocklists.running`                             | The read of {{id}} goes on. Read again in a minute.                                                                                                                            |
| `blocklists.refreshed`                           | {{count, number}} lists refreshed                                                                                                                                              |
| `blocklists.refreshingAll`                       | Refreshing all lists                                                                                                                                                           |
| `blocklists.refreshPartly`                       | {{done, number}} of {{count, number}} lists refreshed                                                                                                                          |
| `blocklists.notKept`                             | Changed or removed during the run, so nothing was kept: {{ids}}.                                                                                                               |
| `blocklists.runGoesOn`                           | The run goes on. The page reads the lists again until it ends.                                                                                                                 |
| `blocklists.runLate`                             | The run still goes on. Read again in a minute.                                                                                                                                 |
| `blocklists.refreshFault`                        | {{done, number}} of {{count, number}} lists refreshed. A fault ended the run. Read the log of the server.                                                                      |
| `blocklists.refreshFaultUnread`                  | A fault ended the run. The lists before it keep what they read. Read the log of the server.                                                                                    |
| `blocklists.refreshBusy`                         | No list was refreshed. Try again in a moment.                                                                                                                                  |
| `blocklists.refreshNone`                         | No list was refreshed.                                                                                                                                                         |
| `blocklists.saveWaits`                           | The save waits until "Refresh all" ends.                                                                                                                                       |
| `blocklists.empty`                               | No blocklists yet.                                                                                                                                                             |
| `blocklists.emptyViewer`                         | An operator can add a list.                                                                                                                                                    |
| `blocklists.add`                                 | Add a list                                                                                                                                                                     |
| `blocklists.edit`                                | Edit                                                                                                                                                                           |
| `blocklists.moveUp`                              | Move up                                                                                                                                                                        |
| `blocklists.moveDown`                            | Move down                                                                                                                                                                      |
| `blocklists.remove`                              | Remove                                                                                                                                                                         |
| `blocklists.undo`                                | Undo                                                                                                                                                                           |
| `blocklists.rowActions`                          | Actions of {{id}}                                                                                                                                                              |
| `blocklists.notReadYet`                          | Not read yet                                                                                                                                                                   |
| `blocklists.stateUnknown`                        | State unknown                                                                                                                                                                  |
| `blocklists.conflict`                            | Another change of blocking.toml came first, in revision {{revision}}.                                                                                                          |
| `lists.keepMine`                                 | Keep your list                                                                                                                                                                 |
| `lists.takeTheirs`                               | Take the list of revision {{revision}}                                                                                                                                         |
| `blocklists.pickFirst`                           | Pick a list first: keep your list, or take the list of the newer revision.                                                                                                     |
| `blocklists.toDevices`                           | Open the Devices page                                                                                                                                                          |
| `blocklists.reviewAbout`                         | "Save changes" sends the new list of blocklists to the server.                                                                                                                 |
| `blocklists.askRemove`                           | Remove {{id}}?                                                                                                                                                                 |
| `blocklists.askRemoveDetail`                     | After the save, the server stops blocking the names of this list.                                                                                                              |
| `blocklists.askRemoveGroups_one`                 | The group {{groups}} names this list. The server refuses the save until it stops naming it.                                                                                    |
| `blocklists.askRemoveGroups`                     | The groups {{groups}} name this list. The server refuses the save until they stop naming it.                                                                                   |
| `blocklists.mark.new`                            | new                                                                                                                                                                            |
| `blocklists.mark.changed`                        | changed                                                                                                                                                                        |
| `blocklists.mark.moved`                          | moved                                                                                                                                                                          |
| `blocklists.mark.removed`                        | removed                                                                                                                                                                        |
| `blocklists.dialog.newTitle`                     | Add a list                                                                                                                                                                     |
| `blocklists.dialog.editTitle`                    | Change {{id}}                                                                                                                                                                  |
| `blocklists.dialog.id`                           | Name                                                                                                                                                                           |
| `blocklists.dialog.where`                        | Where the list is                                                                                                                                                              |
| `blocklists.dialog.url`                          | A web address                                                                                                                                                                  |
| `blocklists.dialog.path`                         | A file in the config root                                                                                                                                                      |
| `blocklists.dialog.urlLabel`                     | Web address                                                                                                                                                                    |
| `blocklists.dialog.pathLabel`                    | File                                                                                                                                                                           |
| `blocklists.dialog.format`                       | Read as                                                                                                                                                                        |
| `blocklists.dialog.formatOf.auto`                | Find the format of each line                                                                                                                                                   |
| `blocklists.dialog.formatOf.abp`                 | Adblock Plus                                                                                                                                                                   |
| `blocklists.dialog.exceptions`                   | Its allow rules cancel                                                                                                                                                         |
| `blocklists.dialog.exceptionsOf.source`          | Blocks of this list only                                                                                                                                                       |
| `blocklists.dialog.exceptionsOf.global`          | Blocks of every list                                                                                                                                                           |
| `blocklists.dialog.subtree`                      | Block the names under each name                                                                                                                                                |
| `blocklists.dialog.refresh`                      | Read every                                                                                                                                                                     |
| `blocklists.dialog.checks`                       | Checks of a new copy                                                                                                                                                           |
| `blocklists.dialog.idTaken`                      | Another list has this name.                                                                                                                                                    |
| `blocklists.dialog.gate.max_source_bytes`        | Largest copy, in bytes                                                                                                                                                         |
| `blocklists.dialog.gate.max_invalid_percent`     | Most unreadable lines, in percent                                                                                                                                              |
| `blocklists.dialog.gate.min_rules`               | Fewest rules                                                                                                                                                                   |
| `blocklists.dialog.gate.min_share_percent`       | Least share of the old copy, in percent                                                                                                                                        |
| `blocklists.dialog.gate.max_compiled_bytes`      | Largest compiled set, in bytes                                                                                                                                                 |
| `blocklists.dialog.gate.max_count_drift_percent` | Most rules short of the declared count, in percent                                                                                                                             |
| `blocklists.dialog.help.id`                      | Lower case letters, digits and hyphens, 40 at most. The query log names each block by it.                                                                                      |
| `blocklists.dialog.help.path`                    | A file in the config root of the server, such as lists/mine.txt. The config root is the directory that holds the settings files of the server. The file must be there already. |
| `blocklists.dialog.help.subtree`                 | A rule for example.com also blocks ads.example.com.                                                                                                                            |

Each tip and each help of the table below says what its word or its field means for a user who does
not know DNS well, and ends with an example where that helps (decision 241). A pipe of a text is
written `\|` in the table.

| Key                                              | Text                                                                                                                                                                                                                                                                                                                                                                                |
| ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `blocklists.stateInfo.refused`                   | The list blocks nothing now. A check of the server refused the copy that it read, and no older copy of the list serves now. The line under the row says which check. For example, a list from a web address with 3 rules fails "Fewest rules", which asks for 100 by default.                                                                                                       |
| `blocklists.attemptInfo.refused`                 | A check of the server refused the copy of the last read. The list keeps the copy that it served before, if it has one. The line under the row says which check. For example, an error page of a proxy in place of the list holds too many lines that are not names.                                                                                                                 |
| `blocklists.dialog.help.url`                     | The address of the list. It must start with https://, so that nobody on the way can change the list. For example, https://example.com/lists/ads.txt.                                                                                                                                                                                                                                |
| `blocklists.dialog.help.format`                  | How the server reads the lines of the list. "Find the format of each line" reads plain names, hosts lines such as 0.0.0.0 ads.example.com, and Adblock Plus rules such as \|\|ads.example.com^. "Adblock Plus" reads only Adblock Plus rules and counts the other lines, so a list that changed its format shows in the counts of "Details". Most lists work with the first choice. |
| `blocklists.dialog.help.exceptions`              | An allow rule of a list is a line such as @@\|\|good.example.com^. With "Blocks of this list only", it cancels only the blocks of this list. With "Blocks of every list", it cancels the blocks of all lists, so pick it only for a list that you trust. For example, an ads list can then allow a name that a malware list blocks.                                                 |
| `blocklists.dialog.help.refresh_hours`           | Hours between two reads of this list, from 1 to 8760. A number here wins over the time that the list names itself. Empty takes "Read the lists every" of the Blocking settings, 24 hours by default, and then a list that names a shorter time of its own is read more often. For example, 6 reads the list four times a day.                                                       |
| `blocklists.dialog.help.max_source_bytes`        | The most bytes that one copy of this list can hold. The server refuses a larger copy, and the list keeps its old copy. Empty takes "Largest copy" of the Blocking settings, 64 MiB by default. For example, 134217728 is 128 MiB, the highest value.                                                                                                                                |
| `blocklists.dialog.help.max_invalid_percent`     | How much of a copy can be lines that are not names. Empty takes "Most unreadable lines" of the Blocking settings, 20 percent by default, and 100 turns the check off. For example, an error page of a proxy in place of the list is many such lines, so the server refuses it.                                                                                                      |
| `blocklists.dialog.help.min_share_percent`       | How much of the rules of the old copy a new copy must still hold. Empty takes "Least share of the old copy" of the Blocking settings, 50 percent by default, and 0 turns the check off. For example, with 50, a copy that lost more than half of its names overnight is refused.                                                                                                    |
| `blocklists.dialog.help.max_compiled_bytes`      | The most memory that the rules of this list can take, after the server builds them from the copy. Empty takes "Largest compiled set" of the Blocking settings, 256 MiB by default, which is also the highest value. For example, a list of 2.4 million names takes about 50 MiB.                                                                                                    |
| `blocklists.dialog.help.max_count_drift_percent` | How far a copy can fall short of the count of rules that its own header gives. Empty takes "Most rules short of the count" of the Blocking settings, 5 percent by default, and 100 turns the check off. For example, a download that stopped half way falls short, so the server refuses it.                                                                                        |

A text with a count also has a form for one, in the key that ends in `_one`, such as
`blocklists.totalLists_one`: "{{count, number}} list". The size uses `formatBytes`, and the times
use `formatDayClock`. A count of 0 never shows in "Details", so no text needs a form for zero.

`blocklists.askRemoveGroups` takes `count`, the number of groups, so `_one` is the form for one
group. The lines of the review are keys of `settings.list`, in `05-blocking-settings.md`.

Task 1 of `docs/07-parity/03-blocklists.md` changes `blocklists.dialog.about`,
`blocklists.dialog.help.min_rules` and `blocklists.dialog.help.min_rules_path`, so their rows are in
the words table of that file now.

## Tasks

- [x] Write `refreshBlocklist`, `acceptBlocklist` and `PassAnswer`, with their tests.
- [x] Write the helpers of `features/blocklists/view.ts`, with their tests.
- [x] Write `refreshAll` and its summary, with their tests. Write ADR-021.
- [x] Build the page with the header line, the table, the lines under each row and "Details".
      Write `manual/blocklists.md`.
- [x] Write "Refresh", "Refresh all" and "Accept this copy", with their toasts and errors.
- [x] Fix the findings of the review of phase 03: accept from `last_attempt`, a safe `passAnswer`,
      no read during a pass, and the toast of a list that keeps its old copy.
- [x] Regenerate `lib/api/schema.d.ts` and `tests/fixtures/openapi.json` with `pnpm api:types`,
      about 1,700 generated lines, against the server release with task 7 of its feature 10.05.
      Write `readBlocking`, `changeBlocking` and `checkBlocking` in `lib/api/settings.ts`, with
      their tests. Add the file `blocking` to `SettingsFile`, and extend each record of it: `TABS`
      and `SECTIONS` of `lib/drafts/fields.ts`, `PAGE` of `features/settings/form.tsx`, `READS`,
      `CHANGES` and `CHECKS` of `features/settings/use-settings-form.ts`, `SCHEMAS` of `lib/drafts/rules.ts`,
      `COUNTS` of `tests/features/settings/words.test.ts`, and `SCHEMAS` and `SECTION_KEYS` of
      `tests/lib/drafts/fields.test.ts`. The tabs, the sections and the test schemas of `blocking`
      stay empty until `05-blocking-settings.md`. Add an optional scope of keys to
      `useSettingsForm`. The DNS page and the This node page use the hook with no scope, and their
      tests stay as they are. About 400 lines that a person writes.
- [x] Write the members of a source with their schema test, the inputs and the entry of the dialog,
      the keys of the entries, `listChanges` for the review, `entryOfProblem`, `fieldOfProblem` with
      a scope and `groupsNaming`, with their tests. About 400 lines.
- [x] Give the page its edits: the join of the two reads, "Add a list", the dialog, "Edit", "Remove"
      with its question, the moves, the marks, the save bar, the review by entry and the new empty
      state. Test that the merge after a 409 with a base list that did not change keeps the review
      lines and gives no conflict, and that "Take the list of revision N" gives the entries the keys
      of the new read. Move the words of the edits into "Words on the screen". Update
      `manual/blocklists.md`. About 400 lines.
- [x] Send "Refresh all" as one `POST /api/blocking/refresh`, with the reads after a 202, the
      toasts of 200, 202, 409, 500 and 503, and their tests. Write ADR-044, which supersedes
      ADR-021. Remove the row of `server-requests.md`. Update `manual/blocklists.md`.
- [x] Show the `file` and the `setting` of a refusal in the review, such as `clients.toml` and
      `group.kids.sources`. Then a user who removes a source sees which group still names it.
      The `detail` of the server names no group. About 50 lines.
- [x] Show the "File" and the "Setting" of a refusal above the table of Blocklists, and above the
      tabs of Rules, after "Back". Export `RefusalLines` of `components/forms/list-parts.tsx` for
      it. Show them only for a refusal that does not show under a row already.
- [x] Give "Refused" in "State" and under "Last read" a tip that says what was refused and
      whether the list still blocks, and give the helps of the panel an example each: an address
      of a list, the lines of each format, an allow rule, and the setting of the Blocking page that
      an empty number takes (the maintainer, 2026-11-06, decision 241).

## Testing

- `tests/features/blocklists/page.test.tsx` renders the page under Vitest (ADR-088), with the
  OpenAPI document of the fixture, while it loads and after its read failed. In each, the page
  shows "Add a known list", the column "Next read", the items of an uploaded list file, and "What
  the list does" and "A file from this computer" in "Add a list" (ADR-089).
- `tests/lib/api/blocklists.test.ts`: the path of a refresh with the id encoded, the forgery
  token, no body, and `done` with the report. The body `{ checksum }` of an accept. A 202 with a
  problem body gives `running`. An empty 202, a 202 that is not a problem document, and an empty
  200 each give a problem of the console. A 400, a 403, a 404, a 409 of each type, a 500 and a
  503 each give their problem.
- `tests/features/blocklists/view.test.ts`: `stateOf` and `attemptOf` of each state, the totals, the
  lines under a row, the interval in hours or minutes, `unreadParts`, `acceptOf` of a serving and
  an unreachable source, `acceptQuestion`, `passPhrase` and `isNotRunning`. The tests of a time
  run inside `withZone("America/New_York", ...)`.
- `tests/lib/api/blocklists.test.ts` also holds `refreshAllBlocklists`: the path, the forgery
  token, no body, `done` with the rows, `running` for a 202, a problem of the console for a body
  with no rows, and the problem of a 403, a 409, a 500 and a 503.
- `tests/features/blocklists/reads.test.ts`: a done pass replaces its row at once and reads the
  list again. An accept sends the checksum. A 202 and a refusal replace no row and read the list
  again. A pass that rejects still ends, so the page clears its wait. A pass that answers after the
  session ended changes nothing and reads nothing. Each read of
  a run fills the list, and the end reads it again. A run that the page stopped ends as aborted. A
  read of a run stops a read of the page in flight, so the older list does not land.
- `tests/features/blocklists/refresh-run.test.ts`: `runProgress` of a newer pass, a source that left
  and a source that lost its pass. A 200, a failed first read, a 202 with reads until each source
  has a newer pass, a 202 that outlasts the reads, a signal that stops during the reads and during
  the refresh, a 500 with and without its read, and a 409, a 503 and a network failure. The
  summary of each outcome.
- `tests/features/blocklists/words.test.ts`: holds `common.json` to the table above.
- `tests/features/blocklists/sources.test.ts`: the members against `BlockingSource` of the fixture, the
  inputs and the entry of a source with a `url` and with a `path`. A member that the console does
  not know, an empty gate left out, and an id that the draft holds. The help of "Fewest rules" for a
  `path`. A new entry with `subtree`, `exceptions` and `format` at their defaults leaves them out.
  An entry of the read that the user did not change equals the read. A source added in the draft
  drops `subtree`, `exceptions` and `format` at their defaults on each edit, and a source of the
  read keeps them. `groupsNaming` with a group of `named` sources and one of `all`.
- `tests/lib/drafts/list-changes.test.ts`: an add, a change, a move, a removal, a move and a
  change of one entry at once, and two equal lists. The removal of the first of three entries gives
  one removal and no move. One "Move up" gives one move line, which names the entry that moved. A
  move after a removal counts both places among the entries that stay, and a, b, c with a removed
  and b moved below c gives "Move b from 1 to 2". A source moved from first to last in a list of 300
  gives one move line. A list of 10,000 with `moves: false` gives its removal, its change and its
  add alone. Two entries with the same text stay apart by their keys.
- `tests/lib/drafts/lists-draft.test.ts`: the draft of the sources as a list of its own. Its add,
  edit, move, removal and "Undo", the merge after a 409, a conflict and both picks, the keys of
  "Keep your list" by value and by id, the save, the check and their refusals. `refusalAbove`
  gives a refusal with no key or with a key of no row, and null for a key of a row of either list,
  also of a removed row.
- `tests/features/blocklists/edits.test.ts`: the list of the sources, `joinRows`, `takenIds` and
  `aboutDevices`.
- `tests/features/blocklists/page-focus.test.tsx`, rendered: the "Undo" of a removed list takes
  the focus, and after "Undo" the menu of its row. A question that closes with no removal gives the
  focus back to the menu. An add gives the focus back to "Add a list", and an edit to the menu of its
  row. The delete of an uploaded list gives the focus to "Add a list", also while its row still
  shows, and a review of the delete that closes with no delete gives it back to the menu of its row.
- `tests/features/blocklists/page-screen.test.tsx`, rendered: the totals of the header, "Refresh"
  on each row of a report, "Accept this copy" and its question, "Refresh all", and the line of a copy
  with no checksum. The line of the setting off links to the setting, and shows only while the
  setting is off. A viewer gets no known lists, and "Download the file" alone in a menu. The form of
  a known list offers only a web address, goes back to the picker and asks first where it holds a
  change. Enter in the search of the picker sends nothing, picks nothing and opens no form. A delete
  with an unknown outcome sends its key again, and a read with a new tag gives a new key.
- `tests/features/blocklists/upload-form.test.tsx`, rendered: a move to the place of an upload gives
  the focus to the box of the place. The help of a path names the upload only where the form offers
  one. The line of a wait comes first, and the review waits while the draft holds a change. A refusal
  of the name moves under its field after "Back", with the focus. A 409 list-shrinks gives "Upload it
  anyway", which sends the file again with `accept`, and a resend after it keeps its accept and its
  key. The page keeps the key of an upload with an unknown outcome after the drawer closes. "Upload a
  new version" shows the name of its row as text and sends the file under that name. A 409
  stale-revision reads again and says so, the next send carries the new tag, and a new read that
  holds a list of the same name stops the send. A 202 gives the info toast. A file with a byte order
  mark goes as its text alone.
- `tests/lib/drafts/problems.test.ts`: `entryOfProblem` of `source[2].url`, of `regex[0].pattern`,
  of `url` and of `source`. `fieldOfProblem` with the scope `source` gives null for `refresh_hours`.
  `entryOfProblem` and `fieldOfProblem` give null for `group.kids.sources` of `clients.toml`.
  `entryOfProblem` gives for `source[1].url` the key of the second sent entry, also when the draft
  holds a removed row before it. `placeOfProblem` gives the name of the file of a full path, then
  the setting, each with its label, and no line for a field that is absent or empty.
- `tests/components/forms/refusal-lines.test.tsx`: the file and the setting of a refusal keep
  their labels, also in the review, where a refusal that names no line shows above the list.
  `tests/components/labels.test.ts`: the Blocklists page and the Rules page draw `RefusalLines` for the refusal of `refusalAbove`,
  and the Blocklists page keeps the link to the Devices page under it.
- `tests/lib/drafts/list-changes.test.ts` also holds the keys: a read again with a list that
  equals the base by value keeps the keys, and a list that differs takes new keys.
- By hand: the page at 360 px and wide, in both themes, and with the keyboard only. Check the
  loading, empty and error states, a 503, and the actions as `viewer` and as `operator`. Against a
  scratch server, check an add, an edit, a move, and a removal with a group that names the source.
  Check a 409 after a save of the DNS page, a refusal at a place, a 404 of the check and an absent
  file.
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
