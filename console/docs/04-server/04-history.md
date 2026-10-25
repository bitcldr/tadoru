# The History Page

> This design is a draft for the review of the maintainer. The page map does not change until the
> maintainer approves it.

## What

The History page lists every revision of the settings files, newest first. Each row says when,
who, what changed, and whether the server applied it. What changed is the summary of the server,
then each file that changed, with the settings that changed in it. An `operator`
or an `admin` rolls the settings back to an older revision. A `viewer` reads the list.

## Why

A wrong save can stop name lookups for the whole network. Without this page, the user cannot see
who changed what, and cannot go back to a revision that worked.

## Routes

| Route                                     | Role                  | What the page does with the answer |
| ----------------------------------------- | --------------------- | ---------------------------------- |
| `GET /api/revisions`                      | Any role              | Shows the rows                     |
| `POST /api/revisions/{revision}/rollback` | `operator` or `admin` | Rolls back, then reads the list    |

- `lib/api/revisions.ts` holds `readRevisions(page, signal?, send?)` and
  `rollBack(revision, guard, send?)`. `page` is the query of the route in the API types,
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
- `origin` is `api`, `filesystem` or `cluster`. `state` is `activated`, `failed`, `staged` or
  `received`. `summary` is the words of the server, such as "set max_retries to 4 in
  server.toml".
- A rollback sends `POST` with `If-Match`, `Idempotency-Key`, the forgery token and no body. It
  writes a new revision with the content of every settings file of the older one. It answers
  `Applied`.
- The server keeps the 10 generations before the one that runs. An older revision, a refused one
  and the running one answer 422. The 409 and 503 answers are the ones of a `PATCH`
  (`01-forms.md`).

C8: the server gives the pages of the list, marks the running row, and marks each row that a
rollback can reach with `restorable`. Each row names the files and the settings that it changed
in `changed` (tadoru#431), which no release of the server has yet. It gives no file text and no
value of a setting. An older server of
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

- `revisionRows(revisions)` in `lib/revisions/view.ts` gives the rows in the order of the server.
  Each row has the revision, the time, the words of who, the summary of the server, what
  changed, and the state. Each text is a `Phrase`.
- Who: the `actor` for `api`, "On the server" for `filesystem`, "From the cluster" for `cluster`,
  and the word of the server otherwise. An actor such as `uid:998` stays as it is.
- The state: `activated` is "Applied" in `pine`, and `failed` is "Refused" in `crimson`. `staged`
  and `received` are "Interrupted" in `ochre`. Another state shows the word of the server in
  `ochre`.
- `runningRevision(revisions)` gives the row that the server marks `running`, or `null`. Its
  state says "Running" (ADR-034, which supersedes ADR-026.1).
- If no row carries `running` at all, as from an older server of contract 2, `runningRevision`
  keeps the old guess: the newest `activated` row. When any row carries the field, only the
  field counts.
- A `failed` row shows its `problem` under it, in the words of the server.
- The table uses TanStack Table. On a phone, each row stacks: the revision, the state and the
  time on the first line, then who, then what changed.

### What changed

- The What column shows the summary of the server first, because it holds the values, such as
  "set max_retries to 4 in server.toml". A row without `changed` shows only the summary.
- For a row with `changed`, `whatOf(changed)` in `lib/revisions/changes.ts` gives a line for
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

- The page reads the first page with `limit=200` (`FIRST_PAGE` in `lib/revisions/paging.ts`).
- "Load older revisions" under the table reads the page below the smallest revision loaded, with
  `before` and `limit=200` (`olderPage`). `afterOlder` puts its rows under the rows loaded, and a
  row that is there already does not come twice.
- Only an empty page ends the list, because the contract of the server promises no more. A short
  page leaves the button, and the next click gives the empty page. A page with no new row ends
  the list too, because a new click would give the same rows. Then the button goes, and the line
  "No older revisions." takes the focus, so a keyboard user does not lose it.
- A server that marks no row `running` is an older server of contract 2. It has no pages and
  gives only the newest 200 rows, so the page offers no "Load older revisions" (`loaded`).
- A failed page keeps the rows loaded. The problem of the server shows above the button, and the
  button reads the same page again.
- "Read again" and a rollback read the first page, and the older pages go (`loaded`). So the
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
- "Roll back to this" asks with `Ask`: "Roll back to revision 38?" The description says "Every
  settings file goes back to its content at revision 38, as a new revision. The changes after it
  are undone. Accounts do not change." The action is "Roll back".
- The rollback sends `rollBack` with a key, and with the `tag` of the running row in `If-Match`,
  from `rollBackTag(revisions)`. So the user rolls back from the list that they see. If a newer
  change came first, the server answers 409. The console never builds a tag from a revision
  number (ADR-029).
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

### The link from a save

- After a save, the toast of a form links to `/settings/history/?revision=42`.
- `?revision=42` marks that row and scrolls to it. If the row is not in the rows loaded, a line
  says "Revision 42 is not in the revisions shown". A row that "Load older revisions" brings is
  marked too.
- The page reads the query string with `useSearchParams` inside a `Suspense` boundary, as the
  static export needs.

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

## Tasks

- [x] Write `readRevisions` and `rollBack`, with their tests (task 3).
- [x] Write `revisionRows`, `runningRevision`, `canRollBack`, the words of the rollback and the
      header line of a form, with their tests. Write ADR-026 (task 17).
- [x] Build the page with "Read again", the table, the phone layout, the rollback, the row of
      `?revision=`, and the loading, empty and error states. Write the words test and
      `manual/history.md` (task 18).
- [x] Check the page in Chrome against a scratch Tadoru, and write what the check found under
      Testing (task 24).
- [x] Take the API types of the pages of `GET /api/revisions` and of `running`. Give
      `readRevisions` its page, with its tests.
- [x] Mark the running revision from `running`, in place of the guess from the states. Write
      ADR-034, with the tests of `runningRevision`.
- [x] Write `pageEnds`, `olderPage`, `afterOlder` and `loaded` in `lib/revisions/paging.ts`, with
      their tests. Add "Load older revisions" to the page, and update `manual/history.md`.
- [x] Take the API types of `restorable` and of the 500 `/problems/storage` of the list.
- [x] Offer "Roll back to this" on the rows with `restorable: true`, and keep the guess for a
      server that sends no `restorable`, with the tests of `canRollBack`. Write ADR-035, remove
      the C8 rollback row of `server-requests.md`, and update `manual/history.md`.
- [x] Take the API types of `changed`. Write `whatOf` in `lib/revisions/changes.ts`, with its
      tests and the words of the files.
- [x] Show what changed under the summary in the What column, with "Show all changes" for a
      long list, and on a phone. Update `manual/history.md`, and the C8 row of
      `server-requests.md`, which stays until the server release.

## Testing

- `tests/lib/api/revisions.test.ts`: `readRevisions` sends `GET /api/revisions` and gives the
  rows. `rollBack` sends `POST` to the path with the revision, with `If-Match`,
  `Idempotency-Key`, the forgery token and no body. A 409, a 422 and a 503 each give the problem
  of the server.
- `tests/lib/api/revisions.test.ts` also: `readRevisions` sends `before` and `limit` in the query
  string, and a 400 of a bad page and a 500 `/problems/storage` give the problem of the server.
- `tests/lib/revisions/view.test.ts`: who and the state of each origin and each state, with the word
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
- `tests/lib/revisions/paging.test.ts`: the first page asks for 200. A short page leaves the list
  open, and an empty page or a page with no new row ends it. `olderPage` asks below the smallest
  revision. An older page goes under the rows loaded, with no row twice. A server that marks no
  row `running` gets no "Load older revisions". A failed page keeps the rows and its problem. A
  new first page leaves the older pages.
- `tests/lib/revisions/changes.test.ts`: the word of each change, with and without settings, and
  the word of the server for an unknown change. An empty list of a changed file says only
  comments or layout. A count alone says the count. The short form shows 3 files and 5 settings,
  and counts the rest with the counts of the server. The full form comes only when the short one
  leaves out a name. No file with a count says the count alone, and no file with no count gives
  no what. A name that looks like markup comes out of i18next and `lineParts` as it is. A row
  with `changed` keeps its summary, and a row without it has no what.
- `tests/lib/revisions/words.test.ts`: holds `common.json` to the table above, with each key of
  the files that a revision changed.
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
