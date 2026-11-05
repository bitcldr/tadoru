# Revision History

Tracked in [#359](https://github.com/Tadoru-DNS/tadoru/issues/359).

## What

This file gives the History page and the Accounts page of the console what they need from the API.

- Each row of `GET /api/revisions` says whether it runs, in `running`, and whether a rollback can
  still reach it, in `restorable`.
- Each row says which files the revision changed, and which settings of each, in `changed`.
- `GET /api/revisions/{revision}/difference` says what a rollback to that revision changes now: each
  file, each setting, and the value that runs beside the value that comes back.
- `GET /api/revisions` and `GET /api/accounts/history` read one page at a time, with `before` and
  `limit`, so an older row can be reached.

## Why

The server keeps the 10 generations before the one that runs (`KEEP` in
`crates/config/src/generation.rs`), and no route lists them. So the History page guesses: it offers
"Roll back to this" on the 10 newest applied rows below the running revision (console ADR-026). A
refused change also takes a revision number, and the guess counts the rows, not the kept
generations. A guess that is wrong ends in a 422 (gap C8 of
`docs/99-reference/admin-portal-gaps.md`).

A row holds a summary in the words of the server. A `PATCH` says "set max_retries to 4 in
server.toml". A `PUT`, an edit by hand and a rollback say "replace server.toml" or "roll back to
revision 38". So the page cannot say what changed, and it cannot say what a rollback restores.

Both lists answer the newest 200 rows and no more (gaps C8 and E14). A row older than that cannot
be read through the API.

The console takes the newest `activated` row as the running revision, because no answer of the
list names it. A newer row in another state makes that guess subtle, and a wrong guess sends a stale
`If-Match`.

## Spec

No RFC defines these routes. The paging follows the keyset form: a page names the last row that
the reader saw, not a count of rows to skip. A row that arrives between two reads then moves no row
of a later page, and no row comes twice. An offset moves every page by one for each new row.

[RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) section 8.8.3 defines `ETag` as a tag of
one representation of a resource. A refused change adds a row to the list of revisions, and the
running revision does not move then. So the running revision is not a tag of the list, and
this file gives the list no `ETag`.

## Design

The reads are in `crates/api`, the work behind them in `crates/config` and `crates/state`. Nothing
here changes a file of the config root. One write changes: a rollback refuses a revision whose row
says `failed`. That refusal is in the command write path, like every rollback (ADR-005, ADR-019).

### The running revision

`Revision` gains `running: bool`. It is true on the row whose revision the live snapshot runs, and
false on every other row. So the console sends that revision in `If-Match` on a rollback, and a
change that came first answers 409 `stale-revision`. Where the running row is not on a page, no row
of the page says `running`. Every read of a settings file names the running revision in its `ETag`
too (`routes::tagged`).

### The revisions that a rollback can reach

`Revision` gains `restorable: bool`. It is true where a rollback to the revision can find its
content now:

1. The row holds the record of a generation, and the record reads and names the revision of the
   row, as a rollback checks first. The applier writes it at the stage.
2. `generations/<revision>/` is on disk, from one listing of the directory per request.
3. The revision is not the one that runs.
4. The row does not say `failed`.

The listing is a new `ConfigManager::kept() -> Result<Vec<u64>, CommandError>`, over a new
`Generations::try_revisions`. `Generations::revisions` turns a directory that cannot be read into an
empty list, which is right for the prune that it serves and wrong here: storage damage then reads as
"nothing can be restored". The new listing fails on any error of the directory or of one of its
entries, and the route answers 500 `storage`.

The handler reads the listing once and the rows once, and joins them. It reads no file of a
generation. A generation can be pruned between the read and the rollback. The rollback then answers
422, as today, so `restorable` is a fact of the moment of the read and not a promise.

A rollback reads the content and holds it to its record. A directory that does not match its
record answers 422 then (`ConfigManager::next_files`). `restorable` reads no file. A hash of each
kept generation for each read of the list costs `KEEP` times the size of the files, zones included.

Point 4 is a change of the write path. A command can fail between its stage and its flip. Before
this change, a rollback to its revision found a record and a directory, and applied it. That
content never ran. The check of that content passed once, and a later step refused it, such as a
pointer that the applier failed to write. "Roll back" means going back to files that ran. So the rollback refuses
every row that says `failed` with 422: "revision N failed, so a rollback cannot reach it". Most
such rows never ran. Rarely, a start marks a row failed because a later change overtook it, and
that one may have run once: the refusal fails safe there, and its words stay true. A row in the state
`staged` or `received` is a change that a crash interrupted, and recovery finishes or supersedes it.
A rollback to one stays as today.

One such row is not a crash. The applier refuses a change after its stage, and the ledger refuses
the write of `failed` too, so the row still says `staged`. Every error of the stage and the flip
comes before the rename of the pointer, so that revision never ran. The applier then deletes
`generations/<revision>/` (`Generations::discard`), unless the pointer names it, and logs an error
that says whether the deletion worked. It first renames the directory to
`.staging.discard.<revision>`, a name that no reader takes as a revision, and flushes the store, and
only then deletes the tree. So a power failure in the middle leaves no part of it under the name
of the revision, and the next start deletes what is left with the other `.staging.` entries. So the next start meets a row whose directory is gone and
writes it off as `failed`, with the pointer where it was, and a rollback that the command line
makes with the server stopped finds no directory and answers 422. The process also keeps the id of
the command in memory (`ConfigManager::row_failed`), so until it stops, the row reads `restorable`
false, and the rollback and the difference answer the 422 of a failed row. Where the deletion
fails as well, that set is all that refuses, and the next start can still finish the row. The set
holds one id for each refusal whose write of `failed` failed too, for the life of the process,
and nothing prunes it. The row keeps saying `staged` in `state`. The review of the follow-up
hardening chose this on 2026-11-02 (findings RH-C01 and RH-A01).

A kept directory that is a symbolic link reads `restorable` false, and a rollback to it answers 422
with the words "is a symbolic link". The walk opens `generations/<revision>` with `O_NOFOLLOW`
(ADR-030), so it never reads what the link points at. The difference of such a revision answers
404, as for one that is not kept. The follow-up task first said that the rollback read through the
link. It did not, so that task added a test that holds the behavior.

### What each revision changed

`Revision` gains `changed`, the files that the revision changed and the settings of each:

```json
"changed": {
  "files": [
    {"file": "server.toml", "change": "replaced", "settings": ["max_retries", "zones.retry"]},
    {"file": "zones/home-arpa/records.zone", "change": "replaced"},
    {"file": "clients.toml", "change": "added", "settings": ["client", "group"]}
  ]
}
```

| Field               | Means                                                                 |
| ------------------- | --------------------------------------------------------------------- |
| `file`              | The path in the config root                                           |
| `change`            | `added`, `replaced` or `removed`                                      |
| `settings`          | The settings that differ, for a file of settings                      |
| `more_settings`     | How many settings past the first 32 differ, absent at 0               |
| `more` of `changed` | How many files past the first 64 changed, absent at 0                 |

- `settings` is there for a file that `config` reads as settings: `node.toml`, `server.toml`,
  `blocking.toml`, `clients.toml` and `zone.toml`. A key of a table goes by its dotted name, such as
  `zones.retry`. An array of tables goes by its name alone, such as `forward`, where any entry
  differs. A table that one side alone holds gives its keys, or its own name where it is empty,
  because an empty table has a meaning: an empty `[update.aging]` in `zone.toml` turns aging on.
  `zones.retry = 1` and `retry = 1` under `[zones]` give no name. An empty list means that only
  comments or the layout changed.
- For an `added` file, `settings` lists each key that the new file holds. For a `removed` file, it
  lists each key that the old file held. Their values now take the default, or come back from it.
  So a new `clients.toml` names its `client` and `group` arrays.
- `settings` is absent for a master file, `records.zone`, which holds records and not settings.
- `changed` is absent for a row recorded before this lands, and for a row whose change did not get
  as far as a file set, such as a stale `If-Match`.
- A refused change has `changed` too. The History page then shows what the refused change tried to
  change, beside its `problem`.
- Values do not go in `changed`. A row stays small, and the difference route below gives values. No
  secret is in a file of the config root (ADR-012 rule 5), so a value is not a secret. Names alone
  are enough for the column "What".

The work is two pure functions in a new module, `crates/config/src/changes.rs`:

```rust
/// What changed in one file, from its text before to its text after. `None` is a file that the
/// side does not have.
pub fn file_change(path: &Path, before: Option<&[u8]>, after: Option<&[u8]>) -> Option<FileChange>

/// The bounded record of a row: the files whose digests differ, each through `file_change`.
pub fn changes_between(before: &Side, after: &Side) -> Changes
```

A `Side` gives each file by its digest, and its text only where the caller read it.
`changes_between` compares the digests first, and asks for no text of a file whose digest is the
same on both sides. For a file that differs and that `config` reads as settings, `file_change`
reads both texts as TOML tables and walks them: the keys of each side, a table into its keys, and
every other value by equality. A text that does not read as TOML gives no `settings` for that file.
A refused `PUT` of broken text is one such case. `changes_between` keeps the bounds of a row, 64
files and 32 settings per file. The difference route calls `file_change` one file at a time, with
no bound of settings.

The applier calls it under its lock, from the final file set that step 1 of the save gives
(`next_set` in `03-settings-forms.md`): the files of a checkpoint and of every other payload. So a
checkpoint and a thaw get `changed` too. `before` is the running generation as its record gives it:
the digest of each file from its manifest, and the text of a settings file whose digest differs,
read from the running directory. For a rollback, a running file that does not match its record gives
no `settings` for that file. A rollback is the way out of a damaged generation, and it must not need
that generation to read.

The save writes `Changes` into the row of the command between step 1 and step 2, before the checks,
with a new `ControlStore::set_changes(id, text)`. The dry run runs the same steps and skips this
write, so a dry run writes nothing. So a refused change keeps it too. A failure of that write is
logged and does not fail the command: the row is a record for a reader, and the configuration does
not depend on it. The text is TOML, which `config` writes and reads and `state` keeps as opaque
text, the way it keeps the record of a generation. `control.sqlite` gains a column, `changes TEXT`,
in migration 16. This file first said migration 9, and migrations 9 to 15 went to the record
changes (ADR-095) and the prune of the ledger (ADR-157, ADR-166), which landed first.
`ALTER TABLE ADD COLUMN` touches no row, so the migration costs the same for any size of history.
A row of an older version has none.

What was built: `ConfigManager::write_changes`, in `crates/config/src/command/row_changes.rs`. It
runs `changes_between` on the digests alone first, which gives the bounded list of files. Then
each listed file of settings takes its running text, through the reader that holds it to its
record, one file at a time, so the save holds one running text beside its set. The plan pass found
that holding all of them could take 64 times 4 MiB. Where the record of the running revision does
not read, which only a rollback gets past step 1 with, the row gets no `changed`, and a warning is
logged. `ControlStore::set_changes` writes once, and only while the row is at `received`, so
nothing rewrites what a revision changed afterwards. It refuses a text over 64 KiB
(`MAX_CHANGES_BYTES`) and the id of a record change. The column lives and goes with the row of its
command, and only the reads of the history and of one command select it: the audit, the last
failure and the recovery do not.

The review found a name with no bound: one refused `PUT` with a key of 200 KiB kept it in its row,
and a page of 1000 rows could hold 256 MiB. So `changes_between` drops a name longer than 256
bytes (`Changes::MAX_NAME_BYTES`) and counts it in `more_settings`. It does not cut the name,
because a cut name names no setting, and the difference route gives it whole. A text that is still
over 64 KiB, as names that TOML escapes several times over can make it, is written again with the
files alone, so the row still names each file. Where long paths keep even that over the bound,
the last files go one at a time into `more`, so the row always fits.

The review also found the whole next set hashed once more under the lock. A payload that builds on
the running files takes the digest of the record for each path that it does not name, since step 1
checked that directory against its record (`verified_base`), and hashes only the paths that it
names. A checkpoint hashes its `records.zone` alone. A rollback, whose set is another revision's,
hashes every file. In the tests, each save holds this answer to the hash of the whole set.

The bounds keep a row small: 64 files, then `more`, and 32 settings per file, then
`more_settings`. A revision that adds a thousand zones still writes one short row.

### What a rollback restores

`GET /api/revisions/{revision}/difference` compares the running revision with an older one, and
gives what a rollback to it changes now. Role: any role, through `auth::reader_or_socket`. It is a
revisions route. ADR-025 point 1 admits the kernel's word on the revisions routes as a group, as it
does for `GET /api/revisions` today. It reads and changes nothing.

```json
{"revision": 38, "running": 43, "tag": "\"43.4f1c09a2be57d3e8106fa9c4d2b0e771\"",
 "files": [
  {"file": "server.toml", "change": "replaced",
   "settings": [{"setting": "max_retries", "running": 4, "restored": 2},
                {"setting": "rebind_allow", "running": ["nas.example.com"]}]},
  {"file": "zones/home-arpa/records.zone", "change": "replaced"}],
 "next": "zones/home-arpa/records.zone"}
```

- `files` uses the fields of `changed`, with the running revision as `before` and the revision of
  the path as `after`. So `added` names a file that the rollback brings back. It has no bound of 64
  files or of 32 settings: each setting of each file is there.
- Each setting gives `running` and `restored`, the values as JSON. A value that one side does not
  hold is absent, which means that the default applies there. An array of tables gives its whole
  array.
- The files come in the order of their paths, one page at a time, by `after`, a path, and
  `limit`, from 1 to 1000 files and 200 by default. `next` is the path to send as `after` for the
  next page, and it is absent on the last page. A list sorted by path is not newest first, so it
  pages with `after` rather than `before`, as `GET /api/cache` pages its labels.

The reads are bounded, for one request and for all of them:

- The handler takes the two records from `control.sqlite` and lists the paths of both manifests,
  in order. It pages over that list first, and reads no file to do it.
- It skips each file whose digest is the same on both sides, and reads no master file at all,
  because a master file gives no settings. Such a file is in the answer with its `change` alone.
- It takes the other files one at a time. For each, it reads the text of each side through
  `ConfigManager::file_of`, which holds it to its manifest and to `MAX_FILE_BYTES`, 4 MiB. It
  calls `file_change`, keeps the result, and drops both texts before the next file. So one
  request holds the texts of one file, at most 8 MiB, and the parsed tables of that file.
- A page stops at `limit` files, or after the file that takes the text it read past 16 MiB, so a
  page always holds one file at least. `next` then names that file, the last of the page. The
  answer of a page holds names and values of settings, with a bound of 16 MiB of its own.
- A permit bounds the requests: `ApiState::comparing`, a semaphore of 2. A request that finds none
  in 5 seconds answers 503 `busy-comparing`. So all the comparisons at once hold the texts of two
  files, and a zone of 64 MiB is never read.

The answers:

- 200 with `Difference`. The running revision itself gives no files.
- 400 for a revision in the path that does not read as a number, and for a bad `after` or `limit`.
- 404 where the revision has no record, or where `generations/<revision>/` is not on disk. The
  problem says that the revision is not kept.
- 422 where the row of the revision says `failed`: the refusal that a rollback to it answers,
  "revision N failed, so a rollback cannot reach it", with the same type and fields, from one
  function (`ConfigManager::failed_refusal`). So the two give one answer for such a row. It is
  checked first, as the rollback checks it. The maintainer chose it on 2026-10-25. Its `file` is
  `generations/N`, relative to the state root, for the route and the rollback alike, so a reader
  of any role never learns where the state root is. The maintainer chose that on 2026-10-25 too.
- 500 `storage` for a file that does not match its record, as `GET /api/server` with `text/plain`
  gives.
- 503 `busy-comparing`, and 401, 403 and 429 as every read.

The answer names the running revision in `running`, and its entity tag in `tag`, quotes and all.
The console sends `tag` in `If-Match` on the rollback. A change that lands after the preview is then
a 409, not a rollback of another difference. This file first said that the console sends `running`
there, which ADR-099 refuses as a bare revision. The maintainer chose the field `tag` on
2026-10-25.
The same `changes_between` makes the rows and this answer, so a row and a preview never disagree
about which settings a file holds.

The OpenAPI entry: `get` on `/api/revisions/{revision}/difference`, with the tag `revisions`, the
path parameter and the two query parameters. Its answers are the 200 with `Difference` and its
example, and the 400, 401, 403, 404, 422, 429, 500 and 503. `PATHS` gains the path.

What was built, in `crates/api/src/difference.rs`, after the plan pass with Codex:

- `next` is the last file of the page, which the next request sends as `after`: the page holds
  the files past `after`. The example above shows it so.
- The values of a page can take more room than its text: a `blocking.toml` of 4 MiB with small
  entries is many more MiB of values. So each file is written as JSON straight into the body
  once it is compared, its texts, tables and values are dropped, and a page stops after the file
  that takes the text it read, or the answer it holds, past 16 MiB. So a page holds 16 MiB of
  answer plus the answer of the file that crosses it, and one file's texts, tables and values at
  a time.
- The answer is a fact of the moment of the read, as `restorable` is. A row can turn `failed`
  during one apply after the read, as a change that a later step refuses does. Then the
  rollback's own check refuses it, and the `tag` of the preview answers 409 to a rollback after
  any change. The route reads the row once and not again at the end, since a second read closes
  no window.
- A value goes as JSON. A date and time goes as its text, as `GET /api/server` gives it. No
  setting is a float, so a float that JSON cannot hold cannot be in a kept revision; it goes as its
  TOML text.
- A read of a file that fails reads the listing again. A revision that a prune deleted meanwhile
  answers 404, and a running revision that stopped running and was deleted answers 503
  (`unavailable`), to read again. Anything else is the 500 `storage`.
- A rollback can move the serial of a zone that it puts back, even where its `records.zone` has the
  same digest on both sides (`rollback_serials`). The difference does not show that, and its
  OpenAPI description says so: it reads no journal and no live zone. Nor does it check the two
  refusals of the write path that do not depend on the files compared: a rollback that changes
  the files of a frozen zone answers 409 `zone-frozen`, and a thaw that waits for the start
  (`no_waiting_thaw`) refuses every change with 422.
- A damaged file that the difference does not read, one with the same digest or a master file,
  gives a 200 here and a 422 on the rollback, which checks every file. That is the rule of
  `restorable`: a fact of the moment of the read.

### Paging of the revisions

`GET /api/revisions` takes two query parameters:

- `before`: a revision. The page holds the rows with a smaller revision. Absent, the page starts at
  the newest row.
- `limit`: how many rows at most, from 1 to 1000, and 200 by default, which is the count of today.

The answer stays a JSON array, newest first, so a client of today reads the first page as before.
The next page takes the smallest `revision` of the page as `before`. An empty array is the end.

`ControlStore::revisions(before: Option<u64>, limit: usize)` adds `AND revision < ?` where `before`
is there. `revision` is `UNIQUE`, so SQLite reads its index, and the cost of a page does not grow
with the age of the page.

A parameter that does not read, a `limit` of 0 and a `limit` over 1000 each answer 400 with a
problem document. The handler takes each parameter as text and reads the number itself, as
`GET /api/cache` reads its `limit`. So the answer is not the plain text 400 of axum (gap F2).

The OpenAPI entry of `GET /api/revisions` gains both query parameters and the 400. `Revision` gains
the fields `running`, `restorable` and `changed`. The console probes for them with `hasParameter`
and `hasField` (console ADR-013).

### Paging of the account history

`GET /api/accounts/history` takes `before` and `limit` with the same rules, and the answer stays a
JSON array. A row of the history has no number of its own today, and its order is
`at DESC, rowid DESC`.

- The cursor is the `rowid` of the row, which the answer gives as `seq`. The order becomes `rowid
  DESC`, which is the order of the writes. So no migration rewrites the history, and no index is
  built: the `rowid` is the key of the table already. Opening the store costs the same for any size
  of history.
- `at` is the wall clock. Where the clock stepped back, the order of today puts a newer change
  below an older one, so the order of those rows changes once. Every other row keeps its place.
- `AccountChangeRow` gains `seq`, and `before` is a `seq`.
- SQLite keeps the `rowid` of a row unless a full `VACUUM` numbers the rows again, on a table with
  no `INTEGER PRIMARY KEY`. Nothing runs a full `VACUUM` on `auth.sqlite`: only the telemetry store
  runs one. `auto_vacuum = INCREMENTAL` moves pages and keeps every `rowid`, and the online backup
  API that a backup uses copies the pages as they are. So the `rowid` holds. `AuthStore` gets a
  doc comment that says so: a change that runs a full `VACUUM` on this store first gives
  `account_changes` an `INTEGER PRIMARY KEY` of its own.
- No code deletes a row of the history, so while the store runs a `seq` never moves and is never
  handed out twice. A restore of an older backup puts `auth.sqlite` back whole: the history is the
  archive's, later changes take the numbers after it, and a reader starts again at the first page.
  A `seq` is a cursor of one server, as each node writes its own `auth.sqlite` (ADR-023).

The OpenAPI entry of `GET /api/accounts/history` gains both query parameters, `seq` of
`AccountChangeRow`, and the 400.

The role stays `admin` (ADR-021). Accounts are not configuration, so their history is not in the
revisions, and the two lists page apart.

`Revision`, `AccountChangeRow` and the new `Difference` change the types of the document. So
`info.version` of the OpenAPI document moves, once for the phase, at the last task of the phase that
changes a type.

## Tasks

The exit criterion "Each request of features 02 to 07 is a route or a field of the OpenAPI
document" needs tasks 1 to 7.

Each task that adds a route or a field writes `manual/api.md` again in the same commit, with
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`, or `crates/api/src/reference.rs` fails
the build. It also updates the manual page that names the route.

- [x] Paging of `GET /api/revisions`: `before` and `limit`, the query of `ControlStore`, the 400 as
      a problem, and `running` in `Revision`. `manual/api.md` written again.
- [x] `restorable` in `Revision`, with `Generations::try_revisions`, `ConfigManager::kept` and the
      500 on a listing that fails. `manual/api.md` written again. (#334)
- [x] The refusal of a rollback to a `failed` revision, and the description of the rollback route
      in the schema. `manual/troubleshooting.md` names the refusal "revision N failed, so a
      rollback cannot reach it".
- [x] `changes_between` in `crates/config/src/changes.rs`, with `Side`, `Changes`, the bounds and
      the TOML form, and its tests.
- [x] `control.sqlite` migration 16, `ControlStore::set_changes`, the write between step 1 and
      step 2 of the save, which the dry run skips (needs task 12 of `03-settings-forms.md`, the
      three steps of the save), and `changed` in `Revision`. `docs/00-project/05-storage-layout.md` says that
      the row of a command holds what it changed, by file and setting. `manual/api.md` written
      again.
- [x] `GET /api/revisions/{revision}/difference` with `Difference`, its pages, the reads by digest,
      `ApiState::comparing`, `PATHS`, and `manual/api.md` written again. (#335)
- [x] Paging of `GET /api/accounts/history`: `seq` from the `rowid`, the order of the `rowid`,
      `before` and `limit`, and the doc comment of `AuthStore` on `VACUUM`. No migration.
      `manual/accounts.md` says how to read an older page. (#336)
- [x] The pinned console uses `running`, `restorable`, `changed`, the difference and the pages
      (needs a console release that does). The browser check of `01-console-listener.md` covers it.
      - Done on 2026-11-04 with the pin `0.1.0-alpha.2`, by a read of its code: the History page
        reads the three fields, a rollback reads the difference first, and "Load older revisions"
        reads the next page with `before`. The browser check of this release is in
        `99-reference/manual-tests.md`.
- [x] Follow-up hardening: a rollback to a kept generation that is a symbolic link. The fear was
      that the rollback reads `generations/<revision>/` through the link while `restorable` reads
      false. It does not: `walk::Directory::root` opens the directory with `O_NOFOLLOW`, as ADR-030
      opens a path, so the rollback answers 422. A test now holds it: it links a kept directory to
      a copy of itself, the row reads false, the difference answers 404 and the rollback 422.
- [x] Follow-up hardening: a row stays `staged` where the write of `failed` after a refusal fails
      (`let _ = self.control.set_state(..)` in `ConfigManager::apply_locked`). That revision never
      ran, yet it read `restorable` true, and a rollback, the offline CLI or the next start could
      apply it. Now the generation that never ran is renamed aside, the rename is flushed, and the
      tree is deleted; the process also keeps the id, so the row reads false and the rollback and
      its difference refuse it, as for a `failed` row. The next start marks it `failed`. Its tests
      fail the write of `failed` after a refusal past the stage, and fail the deletion after the
      rename, with a restart: the row reads false, the rollback answers 422, and the start writes
      `failed` and moves no pointer.

## Testing

- **The pages cover the list once.** Make 450 revisions, with refused ones among them. Read pages
  of 200 by `before` until an empty page. Every revision comes once, in order, and the pages are
  200, 200 and 50 long. Then make one more revision between two reads: the next page has no row of
  the page before.
- **A bad page is a problem.** `limit=0`, `limit=1001` and `before=x` each answer 400 with
  `application/problem+json`.
- **One row runs.** After a revision that a later refused change follows, the applied revision is
  the one row with `running` true, and the refused row reads false. A rollback with that revision
  in `If-Match` applies, and with the revision before it answers 409.
- **`restorable` follows the disk.** After 12 applied revisions, the 10 below the running one are
  `restorable`, and the running one and the oldest are not. Delete one generation directory by
  hand: its row reads false at the next read, and a rollback to it answers 422. Control: a row
  whose directory stays reads true.
- **A listing that fails is not "nothing kept".** With `generations/` made unreadable, the read
  answers 500, not a list where every row reads false.
- **A revision that failed is not restorable, and the rollback refuses it.** Fail a command
  after its stage, with a pointer that cannot be written. Its row reads `restorable` false, and a
  rollback to it answers 422 with "failed, so a rollback cannot reach it". Control: an applied
  revision of the same content rolls back.
- **`changes_between` names what changed.** The cases are written by hand:

  | Case                                | Gives                                         |
  | ----------------------------------- | --------------------------------------------- |
  | One setting                         | Its name                                      |
  | A key of `[zones]`                  | `zones.retry`                                 |
  | An added `[[forward]]`              | `forward`                                     |
  | A comment alone                     | An empty `settings` list                      |
  | A new `clients.toml` with two keys  | `added`, and both names                       |
  | A removed `blocking.toml`           | `removed`, and the names it held              |
  | `records.zone` changed              | `replaced`, with no `settings`                |
  | 40 settings changed, with the bound | 32 names and `more_settings` 8                |
  | 40 settings changed, with no bound  | 40 names                                      |
  | The same set on both sides          | No file                                       |

- **The order of keys is not a change.** A file whose keys are moved, with the same values, gives
  an empty `settings` list for it.
- **A file with the same digest is not read.** `changes_between` gets a side whose unchanged file
  has a digest and no text, and it answers without asking for the text.
- **The row of a `PUT` names its settings.** A `PUT` of `server.toml` that changes `max_retries`
  and a comment has `changed` with `server.toml` and `["max_retries"]`. A refused `PUT` has it too.
  A rollback has the settings that it restored, and a checkpoint names its `records.zone`. A row of
  a migrated store with no column value has no `changed`.
- **A failed write of `changed` does not fail the command.** With `set_changes` made to fail, the
  change applies, and its row has no `changed`.
- **The difference is what the rollback does.** For a kept revision, the difference names the
  settings and the values. A rollback to it, and then `GET /api/server`, gives each `restored`
  value. A revision whose directory is gone answers 404. The running revision answers no files.
  `x` in the path answers 400.
- **The difference reads only what differs.** A revision that changed `server.toml` alone, beside
  a zone whose `records.zone` is the same on both sides, answers without a read of that master
  file. A test reader of `file_of` counts the reads.
- **The difference pages by path.** 250 changed files, with `limit=100`, come in three pages by
  `next`, each file once.
- **The difference keeps to its budget.** Five settings files that differ, each 4 MiB on each
  side, come in two pages. Each file reads 8 MiB of text. So the first page stops after the third
  file, at 24 MiB, and the second page holds the last two. A test reader of `file_of` sees at most
  the two texts of one file held at once.
- **The account history pages by `seq`.** Make 250 changes. The pages of 100 cover each change once,
  in the order of the writes.
- **The order follows the writes.** A history with one row written after a clock step back
  lists that row at its place in the order of the writes. Every other row keeps the place that
  `at DESC, rowid DESC` gave it.
- **A backup keeps the cursor.** A backup of a store with 50 changes, restored, answers the same
  `seq` for each row, so a page that a reader had open goes on after the restore.
- **The OpenAPI document has each change.** The test of `PATHS`, and `manual/api.md` written again,
  hold the new route, the parameters and the fields.

## References

- `03-settings-forms.md` - the `PATCH` and the dry run, whose revisions this page lists.
- `03-config-store-and-api/03-generations.md` - generations, `KEEP` and the prune.
- `03-config-store-and-api/04-command-write-path.md` - the rows of commands, and the rollback.
- `03-config-store-and-api/09-http-api.md` - `If-Match` and the `ETag` of a read.
- `03-config-store-and-api/10-auth-tokens.md` - the account history.
- `docs/99-reference/admin-portal-gaps.md` - gaps C8, E14 and F2.
- ADR-013 (generations), ADR-019 (a rollback is a new generation), ADR-021 (an account is not
  configuration), ADR-022 (one marker per aggregate), ADR-025 (the socket), ADR-026 (migrations).
- The console: `docs/04-server/04-history.md`, `docs/04-server/05-accounts.md` and console
  ADR-026.
- [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) section 8.8.3 - `ETag`.
