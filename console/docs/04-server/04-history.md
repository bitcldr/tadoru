# The History Page

> This design is a draft for the review of the maintainer. The page map does not change until the
> maintainer approves it.

## What

The History page lists every revision of the settings files, newest first. Each row says when,
who, what changed, and whether the server applied it. What changed is the summary of the server,
then each file that changed, with the settings that changed in it. An `operator`
or an `admin` rolls the settings back to an older revision, after the question shows what the
rollback changes. A `viewer` reads the list.

## Why

A wrong save can stop name lookups for the whole network. Without this page, the user cannot see
who changed what, and cannot go back to a revision that worked.

## Routes

| Route                                      | Role                  | What the page does with the answer |
| ------------------------------------------ | --------------------- | ---------------------------------- |
| `GET /api/revisions`                       | Any role              | Shows the rows                     |
| `GET /api/revisions/{revision}/difference` | Any role              | Shows what a rollback changes      |
| `POST /api/revisions/{revision}/rollback`  | `operator` or `admin` | Rolls back, then reads the list    |

- `lib/api/revisions.ts` holds `readRevisions(page, signal?, send?)`,
  `readDifference(revision, page, signal?, send?)` and `rollBack(revision, guard, send?)`. `page` is the query of the route in the API types,
  `{ before?, limit? }`. `guard` is the one of `01-forms.md`: `{ ifMatch, idempotencyKey,
signal? }`. The revision goes in the path with `encodeURIComponent`.
- `GET /api/revisions` gives one page, the newest first, with no `ETag`. `before` asks for the
  rows with a smaller revision. `limit` is from 1 to 1000, and 200 without it. An empty page is
  the end of the list. A bad `before` or `limit` answers 400 `/problems/bad-request`.
- A `Revision` is `{ revision, command, summary, origin, actor?, state, problem?, at, tag?,
running, restorable, changed? }`. `tag` is the entity tag of the revision, as a read of it carries in `ETag`. A
  change that made no generation, such as a refused one, has no `tag` (ADR-029). `running` is
  true only on the row of the revision that runs now. A page that does not hold that row has no
  row with `running`.
- `changed` is `{ files, more? }`. Each file is `{ file, change, settings?, more_settings? }`.
  `change` is `added`, `replaced` or `removed`. `settings` gives the settings that differ, by
  dotted name and with no value, such as `zones.default_ttl`. An empty list means that only
  comments or the layout changed. `settings` is absent for a master file such as `records.zone`,
  and for a text that does not read. The server names at most 64 files and 32 settings of each.
  `more` and `more_settings` count the rest, and a name longer than 256 bytes is counted, not
  named. A refused change has `changed` too: what it tried to change.
- `changed` is absent for a row from a server before 10.04, for a change refused before it built
  a set of files, such as a stale `If-Match`, and where the server could not record it.
- `restorable` is true on a row that a rollback can reach now. The server still keeps the
  generation of that revision, its record reads and names the revision, the revision does not
  run, and the row is not `failed`. It is a fact of the moment of the read: a prune can remove
  the generation before the rollback, which then answers 422.
- If the server cannot list the generations that it keeps, `GET /api/revisions` answers 500
  `/problems/storage`, "The kept configurations could not be listed". It never answers a page
  where every row reads `restorable: false` for that reason.
- `origin` is `api`, `filesystem`, `cluster`, `dynamic-update`, `acme` or `witness`. `state` is
  `activated`, `failed`, `staged` or `received`. `summary` is the words of the server, such as
  "set max_retries to 4 in server.toml".
- A rollback sends `POST` with `If-Match`, `Idempotency-Key`, the forgery token and no body. It
  writes a new revision with the content of every settings file of the older one. It answers
  `Applied`.
- The server keeps the 10 generations before the one that runs. An older revision, a refused one
  and the running one answer 422. The 409 and 503 answers are the ones of a `PATCH`
  (`01-forms.md`).
- `GET /api/revisions/{revision}/difference` gives a `Difference`: `{ revision, running, tag,
files, next? }`. `files` is one page of the files that a rollback changes, in the order of their
  paths, with no bound of settings. Each is `{ file, change, settings? }`, and each setting is
  `{ setting, running?, restored? }` with the values as JSON. An absent value means that the
  default applies. `settings` is absent for a master file such as `records.zone`, and empty where
  only comments or the layout differ. The running revision gives no files.
- The page of the preview takes `after`, the `next` of the page before, and `limit`, from 1 to
  1000 and 200 without it. A later page can name another `running`, where a change landed in
  between. Then the reader starts again.
- `tag` is the entity tag of the running revision. A rollback that sends it in `If-Match` after
  the preview answers 409 where anything changed in between.
- The preview answers 404 for a revision that the server does not keep, and 422 for a `failed`
  row, the refusal of the rollback. It answers 503 `busy-comparing` when two comparisons run
  already, and 503 `unavailable` when the running revision went while it read. A server without
  the route answers 404 too.
- The preview does not check a frozen zone or a thaw that waits. The rollback can still refuse
  them, with 409 `zone-frozen` or a 422. A rollback can also move the serial of a zone, which the
  preview does not show.

C8: the server gives the pages of the list, marks the running row, and marks each row that a
rollback can reach with `restorable`. Each row names the files and the settings that it changed
in `changed` (tadoru#431). The preview gives what a rollback changes, with both values of each
setting. No release of the server has these two yet. The server gives no file text. An older server of
contract 2 sends no `restorable`. Then the page guesses the 10 generations from the rows loaded,
as before. A 422 of the server stays the fallback in both cases.

## Design

```
+----------------------------------------------------------------------------+
| History                                                        [Read again] |
| Every change of the settings files, newest first.                          |
+----------------------------------------------------------------------------+
| Revision  When            Who              What                    State   |
| 43        10-18 21:40:12  dana             roll back to rev...     Running |
| 42        10-18 21:31:05  dana             set max_retries t...    Applied |
|                                            Changed server.toml: max_re...  |
|                                                    [Roll back to this]     |
| 41        10-18 21:02:44  On the server    replace server.toml    Refused  |
|           The configuration would not be valid: ...                        |
+----------------------------------------------------------------------------+
[Load older revisions]
```

The design stays small, so a change after the review is cheap.

### The table

- `revisionRows(revisions)` in `features/history/view.ts` gives the rows in the order of the server.
  Each row has the revision, the time, the words of who, the summary of the server, what
  changed, and the state. Each text is a `Phrase`.
- Who: the `actor` for `api`, "On the server" for `filesystem`, "From the cluster" for `cluster`,
  "Dynamic update" for `dynamic-update`, "Certificate order (ACME)" for `acme`, "Serial witness"
  for `witness` (`06-serve/04-zone-replication.md`), and the word of the server otherwise. An
  actor such as `uid:998` stays as it is.
- The state: `activated` is "Applied" in `pine`, and `failed` is "Refused" in `crimson`. `staged`
  and `received` are "Interrupted" in `ochre`. Another state shows the word of the server in
  `ochre`.
- `runningRevision(revisions)` gives the row that the server marks `running`, or `null`. Its
  state says "Running" (ADR-034, which supersedes ADR-026.1).
- If no row carries `running` at all, as from an older server of contract 2, `runningRevision`
  keeps the old guess: the newest `activated` row. When any row carries the field, only the
  field counts.
- A `failed` row shows its `problem` under it, in the words of the server.
- `stateInfoKey(word)` gives the tip of a state word, and the table shows it in a `CodeTip`. Only
  "Refused" has one, `revisions.stateInfo.refused`, because the word alone does not say that the
  settings did not change, where the reason shows, or that a rollback cannot reach the revision.
- The table uses TanStack Table. On a phone, each row stacks: the revision, the state and the
  time on the first line, then who, then what changed.

### What changed

- The What column shows the summary of the server first, because it holds the values, such as
  "set max_retries to 4 in server.toml". A row without `changed` shows only the summary.
- For a row with `changed`, `whatOf(changed)` in `features/history/changes.ts` gives a line for
  each file under the summary, in `muted-foreground`. The line gives the change and the file, then
  the settings: "Changed server.toml: max_retries, failure_ttl". `added` says "Added", `replaced`
  says "Changed" and `removed` says "Removed". A change that a newer server sends shows its word
  as it comes.
- A file without `settings` gives the change and the file alone, such as "Added
  zones/lab/records.zone". A changed file with an empty list says "only comments or layout". A
  file with only `more_settings` says "with 3 settings".
- `changed` with no file and a `more` gives the count alone, "70 files changed". `changed` with
  no file and no count gives no `what`, and the row shows only the summary.
- File names and setting names use the mono face, one step smaller than the text around them.
  They break anywhere, so a long path never widens the table. The component asks `t` for the
  text with `MARKS` in place of the names, and `lineParts` cuts it at the marks. So a name is
  never read as markup, and a name such as `<0>` shows as it is.
- The list of the files has `role="list"`.
- The short form shows 3 files and 5 settings of each (`SHOWN_FILES`, `SHOWN_SETTINGS`). What it
  leaves out goes into the counts of the server: "and 4 more settings" after the settings of a
  file, and "and 2 more files" under the files.
- When the short form leaves out a name that the server gave, "Show all changes" under the lines
  shows every file and every setting in place, with the counts of the server only. "Show fewer
  changes" goes back. The button carries `aria-expanded`, and `aria-describedby` with the
  revision number, as "Roll back to this" does. A count of the server alone offers no
  button, because the full form can only show the same count.

### The pages

- The list is the infinite query `revisionsQuery` of `features/history/reads.ts`. The page reads
  the first page with `limit=200` (`FIRST_PAGE` of `lib/api/revisions.ts`).
- "Load older revisions" under the table reads the page below the smallest revision loaded, with
  `before` and `limit=200` (`pageBelow` of `lib/older-pages.ts`). `pagesLoaded` puts its rows
  under the rows loaded, and a row that is there already does not come twice.
- Only an empty page ends the list, because the contract of the server promises no more. A short
  page leaves the button, and the next click gives the empty page. A page with no new row ends
  the list too, because a new click would give the same rows. Then the button goes, and the line
  "No older revisions." takes the focus, so a keyboard user does not lose it.
- A server that marks no row `running` is an older server of contract 2. It has no pages and
  gives only the newest 200 rows, so the page offers no "Load older revisions" (`pageBelow`).
- A failed page keeps the rows loaded. The problem of the server shows above the button, and the
  button reads the same page again.
- "Read again" and a rollback read the first page, and the older pages go (`restartPages` of
  `lib/api/keys.ts`). The rows stay on the screen while the page reads, the list says that it is
  busy, and the rollback buttons and "Load older revisions" wait. A failed read keeps the rows,
  with the problem above them. So the
  running row and the rows that offer a rollback come from the rows loaded since the last read
  of the first page. The page does not poll.
- The rollback works on every row loaded. The running row is on the first page unless more than
  200 newer changes failed. Without it in the rows loaded, no row offers a rollback.

### The rollback

- `canRollBack(row, revisions, role)` is true for an `operator` or an `admin`, on a row with
  `restorable: true`, on every page loaded (ADR-035). A row with `restorable: false` offers no
  "Roll back to this", and no disabled stand-in (ADR-007). A running row with no `tag` leaves the
  rollback nothing to send in `If-Match`. Then no row offers it (ADR-029).
- If no row carries `restorable` at all, as from an older server of contract 2, `canRollBack`
  keeps the old guess: one of the 10 newest `activated` rows below the running revision
  (`marksRestorable`). When any row carries the field, only the field counts.
- "Roll back to this" opens the question `RollBack` of `features/history/roll-back.tsx`:
  "Roll back to revision 38?" The description says "Every settings file goes back to its content
  at revision 38, as a new revision. The changes after it are undone. Accounts do not change."
  The action is "Roll back". The focus starts on "Cancel".
- Under the description, "What the rollback changes" shows the preview (ADR-039). See
  [The preview](#the-preview).
- The rollback sends `rollBack` with a key, and with the `tag` of the running row of the list in
  `If-Match`, from `previewTag(preview, listedRunning(revisions))`. It sends it only where the
  `tag` of the preview is the same. So the user rolls back from the list that they see, and the
  preview compared with that list. If a newer change came first, the server answers 409. Where
  the server shows no preview, the tag of the list goes alone. The console never builds a tag
  from a revision number (ADR-029).
- The rollback uses the resend rule and the outcomes of `sendGuarded` in `01-forms.md`. The toast
  says "Rolled back to revision 38 as revision 44". A rollback that leaves settings in
  `waits_for_restart` also gives the toast of `restartNotices`. Then the page reads the list
  again.
- The key follows the rule of the form. After an `unknown` outcome, the page keeps the key for
  that revision. A second "Roll back" of the same revision then sends the same key.
- A 409 `/problems/stale-revision` reads the list again, with the toast "Another change came
  first. Look at the list again before you roll back."
- A 422 shows the words of the server. An example is a revision that the server no longer keeps.
- A 500 `/problems/storage` of the list shows the words of the server, as every other read error
  does. The page does not fall back to the guess then.

### The preview

- The question reads the first page of the preview as it opens, with `limit=200`
  (`PREVIEW_PAGE` in `features/history/preview.ts`). The page gives the question a new `key` at
  each "Roll back to this", so each question reads again. Closing the question stops the read.
- `previewOf(outcome)` gives the state: `ready`, `unknown` for a 404 or a 405, or `failed`. While
  it reads, gray rows and the line "Loading" for a screen reader show, and the section is
  `aria-busy`. "Roll back" waits until the preview has a tag that the list has too.
- `ready`: "Compared with revision 43, which runs now." Then each file, in the words of the What
  column (`previewFiles`): "Changed server.toml" with the file name in the mono face. Under it,
  each setting: its name, then "Now" and "After" with the two values. A value is the JSON of the
  server in the mono face, so a string keeps its quotes, and a long value breaks anywhere. An
  absent value says "Default". A file with only comments or layout changed says so, and a master
  file shows its line alone. No file says "No settings file changes." The line "Compared with"
  and the line of no file are in a `role="status"` element, so a screen reader hears them. That
  element stays mounted while the preview reads, is ready, or is not shown, and only its text
  changes.
- Where the `tag` of the preview differs from the tag of the list, a change landed after the list
  was read (`staleList`). Then the line "Revision 45 runs now. The list shows revision 43. Read
  the list again to see the changes in between." shows, with the button "Read the list again".
  The button closes the question and reads the first page. "Roll back" waits, because the
  rollback would also undo changes that the list does not show. Where the preview names the same
  running revision as the list with another tag, a restore brought the number back. Then the
  line says "The list is out of date. Read the list again before you roll back."
- The preview is the infinite query `differenceQuery(revision)` of `features/history/reads.ts`,
  under `["revisions", "difference", revision]`, with the `next` of a page as the page parameter
  of the next one. `previewOfPages` gives the preview of the pages read so far.
- A page with `next` offers "Show more files", which reads the page after it (`afterPage`). A
  next page with another `running` or another `tag` starts the preview again, and so does a 503
  `unavailable`. Then `restartPreview` reads the first page alone again. Another failed next
  page, such as a 503 `busy-comparing`, keeps the files, and shows the words of the server above
  the button. Any other failed read shows its failure.
- Closing the question stops the read and drops its pages (`closePreview`), so a new question
  about the same revision starts at its first page.
- A line under the list says "This list does not show a change of a zone serial. The server can
  still refuse the rollback, for example for a frozen zone."
- `unknown`: "The server did not show what this rollback changes.", then the `detail` of the
  server where the 404 has one, such as "revision 38 is not kept". "Roll back" works, with the
  tag of the list. A revision that the server no longer keeps then gets the 422 of the rollback,
  or the 409 where a change came first.
- `failed`: the words of the server and "Try again", which reads the first page again. A 422
  says that the revision failed, and a 503 that the server is busy. "Roll back" waits.
- The list scrolls inside the question, and the title and the buttons stay. The section that
  scrolls takes the focus with `tabIndex={0}`, so a keyboard can scroll it. The question is
  36rem wide at most, and fills a phone. Its title and description are left-aligned at every
  width.

### The link from a save

- After a save, the toast of a form links to `/settings/history/?revision=42`.
- `?revision=42` marks that row and scrolls to it. If the row is not in the rows loaded, a line
  says "Revision 42 is not in the revisions shown". A row that "Load older revisions" brings is
  marked too.
- The page reads `revision` from the search of its route, as text.

### The states of the page

- The page reads on open, on "Read again", and after a rollback. It does not poll (ADR-009).
- Loading: gray rows. An error: the words of the server and "Try again". An empty list: "No
  revisions yet."

### Words on the screen

| Key                                  | Text                                                                                                                                               |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `revisions.title`                    | History                                                                                                                                            |
| `revisions.intro`                    | Every change of the settings files, newest first.                                                                                                  |
| `revisions.readAgain`                | Read again                                                                                                                                         |
| `revisions.empty`                    | No revisions yet.                                                                                                                                  |
| `revisions.revision`                 | Revision                                                                                                                                           |
| `revisions.when`                     | When                                                                                                                                               |
| `revisions.who`                      | Who                                                                                                                                                |
| `revisions.what`                     | What                                                                                                                                               |
| `revisions.state`                    | State                                                                                                                                              |
| `revisions.origin.filesystem`        | On the server                                                                                                                                      |
| `revisions.origin.cluster`           | From the cluster                                                                                                                                   |
| `revisions.origin.other`             | {{origin}}                                                                                                                                         |
| `revisions.stateWord.running`        | Running                                                                                                                                            |
| `revisions.stateWord.applied`        | Applied                                                                                                                                            |
| `revisions.stateWord.refused`        | Refused                                                                                                                                            |
| `revisions.stateWord.interrupted`    | Interrupted                                                                                                                                        |
| `revisions.stateWord.other`          | {{state}}                                                                                                                                          |
| `revisions.rollBackTo`               | Roll back to this                                                                                                                                  |
| `revisions.askTitle`                 | Roll back to revision {{revision}}?                                                                                                                |
| `revisions.askDescription`           | Every settings file goes back to its content at revision {{revision}}, as a new revision. The changes after it are undone. Accounts do not change. |
| `revisions.askAction`                | Roll back                                                                                                                                          |
| `revisions.rolledBack`               | Rolled back to revision {{revision}} as revision {{created}}                                                                                       |
| `revisions.stale`                    | Another change came first. Look at the list again before you roll back.                                                                            |
| `revisions.notInList`                | Revision {{revision}} is not in the revisions shown                                                                                                |
| `revisions.older`                    | Load older revisions                                                                                                                               |
| `revisions.oldest`                   | No older revisions.                                                                                                                                |
| `revisions.change.added`             | Added {{file}}                                                                                                                                     |
| `revisions.change.replaced`          | Changed {{file}}                                                                                                                                   |
| `revisions.change.removed`           | Removed {{file}}                                                                                                                                   |
| `revisions.change.other`             | {{change}} {{file}}                                                                                                                                |
| `revisions.change.addedSettings`     | Added {{file}}: {{settings}}                                                                                                                       |
| `revisions.change.replacedSettings`  | Changed {{file}}: {{settings}}                                                                                                                     |
| `revisions.change.removedSettings`   | Removed {{file}}: {{settings}}                                                                                                                     |
| `revisions.change.otherSettings`     | {{change}} {{file}}: {{settings}}                                                                                                                  |
| `revisions.change.layout`            | Changed {{file}}: only comments or layout                                                                                                          |
| `revisions.change.moreSettings`      | and {{count, number}} more settings                                                                                                                |
| `revisions.change.moreSettings_one`  | and {{count, number}} more setting                                                                                                                 |
| `revisions.change.settingsCount`     | with {{count, number}} settings                                                                                                                    |
| `revisions.change.settingsCount_one` | with {{count, number}} setting                                                                                                                     |
| `revisions.change.moreFiles`         | and {{count, number}} more files                                                                                                                   |
| `revisions.change.moreFiles_one`     | and {{count, number}} more file                                                                                                                    |
| `revisions.change.filesCount`        | {{count, number}} files changed                                                                                                                    |
| `revisions.change.filesCount_one`    | {{count, number}} file changed                                                                                                                     |
| `revisions.change.showAll`           | Show all changes                                                                                                                                   |
| `revisions.change.showFewer`         | Show fewer changes                                                                                                                                 |
| `revisions.preview.title`            | What the rollback changes                                                                                                                          |
| `revisions.preview.compared`         | Compared with revision {{running}}, which runs now.                                                                                                |
| `revisions.preview.now`              | Now                                                                                                                                                |
| `revisions.preview.after`            | After                                                                                                                                              |
| `revisions.preview.default`          | Default                                                                                                                                            |
| `revisions.preview.same`             | No settings file changes.                                                                                                                          |
| `revisions.preview.unknown`          | The server did not show what this rollback changes.                                                                                                |
| `revisions.preview.staleList`        | Revision {{running}} runs now. The list shows revision {{listed}}. Read the list again to see the changes in between.                              |
| `revisions.preview.outOfDate`        | The list is out of date. Read the list again before you roll back.                                                                                 |
| `revisions.preview.readList`         | Read the list again                                                                                                                                |
| `revisions.preview.more`             | Show more files                                                                                                                                    |
| `revisions.preview.note`             | This list does not show a change of a zone serial. The server can still refuse the rollback, for example for a frozen zone.                        |

The tip of the table below says what its word means for a user who does not know DNS well, with
an example (decision 241).

| Key                           | Text                                                                                                                                                                                                                                                          |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `revisions.stateInfo.refused` | The server checked this change and did not run it, so the settings did not change. The line under the row says why, and a rollback cannot go back to this revision. For example, a change that removes a list that a group of devices still names is refused. |

## Tasks

- [x] Write `readRevisions` and `rollBack`, with their tests (task 3).
- [x] Write `revisionRows`, `runningRevision`, `canRollBack`, the words of the rollback and the
      header line of a form, with their tests. Write ADR-026 (task 17). Note: the header line of
      a form went on 2026-11-06 (`04-server/01-forms.md`, decision 225).
- [x] Build the page with "Read again", the table, the phone layout, the rollback, the row of
      `?revision=`, and the loading, empty and error states. Write the words test and
      `manual/history.md` (task 18).
- [x] Check the page in Chrome against a scratch Tadoru, and write what the check found under
      Testing (task 24).
- [x] Take the API types of the pages of `GET /api/revisions` and of `running`. Give
      `readRevisions` its page, with its tests.
- [x] Mark the running revision from `running`, in place of the guess from the states. Write
      ADR-034, with the tests of `runningRevision`.
- [x] Write `pageEnds`, `olderPage`, `afterOlder` and `loaded` in `features/history/paging.ts`, with
      their tests. Add "Load older revisions" to the page, and update `manual/history.md`.
- [x] Take the API types of `restorable` and of the 500 `/problems/storage` of the list.
- [x] Offer "Roll back to this" on the rows with `restorable: true`, and keep the guess for a
      server that sends no `restorable`, with the tests of `canRollBack`. Write ADR-035, remove
      the C8 rollback row of `server-requests.md`, and update `manual/history.md`.
- [x] Take the API types of `changed`. Write `whatOf` in `features/history/changes.ts`, with its
      tests and the words of the files.
- [x] Show what changed under the summary in the What column, with "Show all changes" for a
      long list, and on a phone. Update `manual/history.md`, and the C8 row of
      `server-requests.md`, which stays until the server release.
- [x] Take the API types of `GET /api/revisions/{revision}/difference`. Show what a rollback
      changes in its question, and send the `tag` of the preview in `If-Match`, with the tests of
      `features/history/preview.ts`. Write ADR-039, update `manual/history.md`, and add the C8 row
      of the preview to `server-requests.md`, which stays until the server release.
- [x] Give "Refused" a tip, `stateInfoKey` of `features/history/view.ts` in a `CodeTip`, that says
      the settings did not change, where the reason shows, and that a rollback cannot reach the
      revision (the maintainer, 2026-11-06, decision 241).

## Testing

- `tests/lib/api/revisions.test.ts`: `readRevisions` sends `GET /api/revisions` and gives the
  rows. `rollBack` sends `POST` to the path with the revision, with `If-Match`,
  `Idempotency-Key`, the forgery token and no body. A 409, a 422 and a 503 each give the problem
  of the server.
- `tests/lib/api/revisions.test.ts` also: `readRevisions` sends `before` and `limit` in the query
  string, and a 400 of a bad page and a 500 `/problems/storage` give the problem of the server.
- `tests/features/history/view.test.ts`: who and the state of each origin and each state, with the word
  of the server for an unknown one. `runningRevision` gives the row that the server marks
  `running`, not a newer `activated` row, and gives `null` when no row loaded runs. Then no row
  offers a rollback. With no `running` field on any row, it gives the newest `activated` row, and
  the rollback works from it. `rollBackTag` gives the `tag` of the
  running row, and `null` without one. With `restorable`, `canRollBack` offers exactly the rows
  that the server marks, a row of an older page too, and none where every row reads false. The
  role and the tag of the running row still count. With no `restorable` on any row, it keeps the
  guess: `canRollBack` of each role, the running row, a `failed` row and a running row with no
  `tag`. The 10th `activated` row below the running one gives true, and the 11th gives false.
  Each time inside `withZone("America/New_York", ...)`.
- `tests/lib/api/revisions.test.ts`: the first page asks for 200. The rules of the older
  pages are in `tests/lib/older-pages.test.ts` (`pageBelow`, `pagesLoaded`), and their reads in
  `tests/features/history/reads.test.ts`.
- `tests/features/history/changes.test.ts`: the word of each change, with and without settings, and
  the word of the server for an unknown change. An empty list of a changed file says only
  comments or layout. A count alone says the count. The short form shows 3 files and 5 settings,
  and counts the rest with the counts of the server. The full form comes only when the short one
  leaves out a name. No file with a count says the count alone, and no file with no count gives
  no what. A name that looks like markup comes out of i18next and `lineParts` as it is. A row
  with `changed` keeps its summary, and a row without it has no what.
- `tests/features/history/preview.test.ts`: the first page asks for 200 files. A first page gives
  the files, the running revision, its tag and the next page. A 404 or a 405 shows no preview,
  with the detail of the server, and a 422, a 503 and a 500 keep the problem. The rollback sends
  the tag of the list where the preview has the same tag. A preview of a newer running revision
  sends nothing and gives the line of `staleList`. The tag of the list goes alone only where the
  server shows no preview. `listedRunning` gives the running row and its tag, or null. A next
  page adds its files, and a next page of another running revision or tag, or a 503
  `unavailable`, starts again. A 503 `busy-comparing` or another failed next page keeps the
  files. Each
  file gives the words of the What column, and each value its JSON or "Default".
- `tests/lib/api/revisions.test.ts` also: `readDifference` sends `GET` to the path of the
  revision with `limit` and `after`, and a 404, a 422 and a 503 give the problem of the server.
- `tests/features/history/words.test.ts`: holds `common.json` to the table above, with each key of
  the files that a revision changed, and of the preview.
- By hand: a rollback, a stale rollback from a second tab, a row of `?revision=` in the list and
  out of it, and a `viewer` with no "Roll back to this". The page at 360 px and wide, in both
  themes, and with the keyboard only.
- Task 24 checked the page in headless Chrome against a scratch Tadoru, at 1280 px and 360 px in
  both themes, with no sideways scroll. "Show in History" after a save marked the row of the
  revision. A rollback asked first, sent one `POST` with `If-Match` and a key, and gave the toast
  with both revisions. A `viewer` saw no "Roll back to this".
- The check of the pages read 234 revisions of a scratch Tadoru in headless Chrome. The first page
  asked `limit=200` and held 200 rows. "Load older revisions" asked `before=35&limit=200` and got 34
  rows, and the focus stayed on the button. A second click asked `before=1`, got an empty page, and
  the button gave way to "No older revisions." with the focus on it. `?revision=20` showed the line
  first and marked the row after the older page. "Read again" went back to 200 rows. A rollback
  marked the new revision "Running" from `running`. No sideways scroll at 1280 px and 360 px, in
  both themes.
- The check of `restorable` moved the generation of revision 228 of a scratch Tadoru away, so
  the server marked that row `restorable: false`. The old guess offered "Roll back to this" on
  233 to 223 without 225, 228 included. The new page offered it on the same rows without 228.
  With the generations unreadable, the list answered 500 `/problems/storage`, and the page showed
  "The kept configurations could not be listed" with "Try again". No sideways scroll at 1280 px
  and 360 px, in both themes.
