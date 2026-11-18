# Query Log

Tracked in [#361](https://github.com/bitcldr/tadoru/issues/361).

## What

`GET /api/queries` gains three things:

- Filters by the name, the record type, the response code, the source, the policy, the group, the
  client name and failure, beside the time and the address of today.
- A cursor that gives each row once, in both directions: older pages, and the rows written since
  the last read.
- The path of an answer: each exchange that forwarding or recursion had with a server for the
  query, and the outcome of each. The `upstream` column names the server that answered: a
  forwarded row has it, and a recursed row gets it once the walk records its steps.

The rows gain an identifier that the database never gives twice. The cursor stands on it, and the
hourly folding of `07-hourly-stats.md` stands on it too. The query log opens beside the start of the
server, and not in front of it. So a long upgrade of the database does not hold DNS.

This file covers the console requests D4 and D5 of `docs/99-reference/admin-portal-gaps.md`, part
of D10, and the request for the servers that recursion asked.

## Why

The query log filters by time and by address alone (gap D4). A person who asks "why did this name
fail" reads every row of the hour. The console does not filter the rows in the browser, because a
filter over one page looks complete and is not (console ADR-015). The index `queries_by_name`
exists, and no route uses it.

Paging skips rows (gap D5). The documented step moves `to` to one millisecond before the oldest row,
so the rows of that millisecond past the limit never appear. The console works around it with a
count of the rows it holds at that millisecond. A newer poll also misses a slow answer: the row
carries the time the query arrived, and the server writes it after the answer. So a poll that
already passed that time never sees it (gap D10).

The path of one answer on the console ends at "resolved". The log does not record which servers the
resolver asked, so "why is this name slow" and "which server answered SERVFAIL" have no answer
there. The metrics count failures per upstream, but not per query.

A defect of today sits under the cursor. `queries` has no `INTEGER PRIMARY KEY`, so a new row gets
the largest rowid plus one, and 1 in an empty table. Two things reuse a rowid that was given before:

- A prune by age that removes every row, on a quiet server.
- A prune by size, which deletes `ORDER BY at`. Where the row with the largest rowid has one of the
  oldest times, as after the wall clock stepped back, it goes while other rows stay.

`stats_watermark.folded_rowid` names a rowid. After either event, `aggregate` reads
`rowid > watermark`. It skips every new row until the rowids pass the old watermark, and the hours
of those rows get no bucket. Nothing says so. A cursor on the rowid has the same defect.

`VACUUM` is not a third trigger in this build. The
[SQLite VACUUM](https://www.sqlite.org/lang_vacuum.html) page allows it to renumber a table with no
`INTEGER PRIMARY KEY`. The bundled SQLite keeps the rowids of a table that has an index, and
`queries` has three. The design does not lean on that, because the page does not promise it.

## Spec

No RFC. The response codes and the record types are the numbers of the
[IANA DNS parameters](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml)
registry. Their names are the names that `dns-proto` writes.

## Design

Crates: `state` for the table, the reader and the filters. `resolver` for the path. `pipeline` for
the row. `api` for the parameters and the answer. `tadoru` for the start.

This file changes types of the OpenAPI document. `info.version` moves once for the phase, at the
last task of the phase that changes a type.

### The query log opens beside the start

`TelemetryStore::open` runs on the start path today, before any listener serves
(`tadoru/src/main.rs`). A migration that copies the table there holds DNS for as long as the copy
takes. On a small board with an SD card, that can be minutes.

So the open moves into the writer thread, and the store gains a state that every handle reads.

`Lifecycle` is one value behind an `Arc`, shared by `TelemetryStore`, `QueryLog` and the writer
thread. It is `Opening`, `Ready` or `Failed`, and only the writer thread moves it, in that order.

1. `TelemetryStore::start(state_root, retention) -> Telemetry` returns at once, with the state
   `Opening`. The queue exists, so `QueryLog::record` works from the first query.
2. The writer thread opens the database and runs the migrations. Then it sets `Ready` and drains
   the queue as today. An open that fails sets `Failed`, logs why, and ends the thread.
3. While the state is `Opening`, rows wait in the bounded queue. A full queue drops and counts, as
   today. The writer records the interval of the drops once it is ready, so a range over the start
   says that it is incomplete. After `Failed`, the queue is closed, so `record` counts each row as
   dropped, which `try_send` already does for a closed queue.
4. `record` is the one call that works while the state is `Opening`. `TelemetryStore::reader`,
   `carrying`, `QueryLog::fold` and `QueryLog::redact` read the state first. They answer
   `StoreError::Starting` for `Opening` and `StoreError::Off` for `Failed`, and they send nothing to
   the queue. So a redaction never waits behind a migration, and never meets a closed queue as a
   storage failure.
5. The routes map the two errors to 503. `Starting` is `query-log-starting`, with the words "the
   query log is opening". `Off` is the answer of today for a log that is not running. That covers
   `GET /api/queries`, `POST /api/queries/redact`, the three statistics routes, and the count of
   what the log still carries in `PATCH /api/server`.
6. `ApiState::queries` and `ApiState::query_log` stay `Some` from the start, and their `None`
   keeps its meaning for a build with no query log at all, such as a test.

The server goes on answering in every state (`03-config-store-and-api/08-state-stores.md`).

### The identifier of a row

Migration 10 rebuilds `queries` with `id INTEGER PRIMARY KEY AUTOINCREMENT`:

1. `CREATE TABLE queries_new` with `id` first and every column of today after it.
2. `INSERT INTO queries_new SELECT rowid, ...`, so each row keeps the identifier it has. The
   watermark of the folding then still stands for the same row.
3. `DROP TABLE queries`, `ALTER TABLE queries_new RENAME TO queries`, and the three indexes again.
4. The high-water mark. The sequence of `queries` in `sqlite_sequence` is set to the larger of
   `MAX(id)` and `folded_rowid`. So no later row gets an identifier at or below the watermark, in an
   empty table too.
5. The repair. Where `folded_rowid` is larger than `MAX(id)`, the defect above hit this store
   already, and the rows past the drop were never folded. The migration sets `folded_rowid` to 0,
   and the next passes of the folding rebuild every hour that has rows.

`INTEGER PRIMARY KEY` makes `id` the row identifier itself, which `VACUUM` keeps by contract.
`AUTOINCREMENT` keeps the largest identifier ever given, so a table that every row left does not
give an old one again. The cost is one write to `sqlite_sequence` for each batch, inside the
transaction of the batch.

The repair of step 5 rebuilds the oldest hour that still has rows. That hour lost some rows to
pruning, so its bucket can count fewer queries than before. The repair runs only on a store that the
defect hit, and an hour of lost buckets is worse than one hour that counts low.

The copy runs once, in the one transaction of the migration, in the writer thread. So the file is at
version 9 with the old table, or at version 10 with the new one, and never between. A stop that
gives up on the open rolls the copy back, and the next start copies again from the start. A crash
inside the transaction leaves the file at version 9 too: a test kills a process there, finds the
file at 9 with its rows, and copies again
(`a_crash_inside_the_copy_leaves_version_9_and_a_retry_upgrades`). Frames of the copy in the
write-ahead log with no commit are SQLite's to skip when it opens the file again. The test does not
reach them: the page cache of a migration (128 MiB) keeps a copy of a test's size in memory until
its commit.

#### Before the copy

`open.rs` lets a store prepare each step of a migration before its transaction begins. A refusal
there leaves the file at the version it was, with nothing written, and the open answers that
refusal. The query log is `Failed` for this run of the server, its routes answer 503 `unavailable`,
and each row counts as `log_off`. The server answers DNS all the same, and the next start checks
again. The query log prepares the step of migration 10, in `telemetry/room.rs`, in this order:

1. **What depends on `queries`.** The copy drops the old table. So the step is refused where
   `sqlite_master` holds a trigger or an index on `queries` other than its three indexes, a view or
   a trigger whose text names `queries`, a foreign key to it, or a table `queries_new`. No build
   makes any of them, so each is a hand edit. The refusal is `MigrationFailed` for version 10, and
   it names the object. The match on the text is broad on purpose: a refusal that names the object
   costs less than a copy that breaks it.
2. **A table with no row** goes on at once. It copies in milliseconds.
3. **The write-ahead log.** A checkpoint in `TRUNCATE` mode, with the busy wait at 0 for it and set
   back after it. While migrations run, the wait is 10 minutes, and a checkpoint waits that long for
   a reader. A log that a reader holds stays, and its bytes count as no free space: the copy can
   append to it.
4. **The free space.** `f_bavail * f_frsize` of `statvfs` on the directory of the file, after the
   checkpoint. Where the call fails, the copy runs with a warning, and a disk that fills during it
   rolls it back.
5. **The size.** The live pages of the whole file first, which reads no row. Where that does not
   fit, or a pragma gives numbers that cannot be a file, the exact size of `queries` and its
   indexes from `dbstat`, because the statistics tables can be larger than the log. A pragma that
   cannot be read refuses the copy.
6. **The rule.** The copy needs twice that size and 8 MiB. Its new pages go to the write-ahead log
   first, and the checkpoint after it grows the file by them while the log still holds them. Short
   of that, the open answers `NoRoom`, with the bytes needed and the bytes free.

Before any refusal, the prepare reads the version again. It runs before the lock of the step, so
another opener can have made version 10 meanwhile. Then it answers `Ok`, and the step finds the
work done under its lock.

Free pages already in the file are not counted as room, though the copy fills them before it grows
the file. So the check can refuse a log that would fit. That fails safe: the operator frees space
or moves the log away, and the next start copies.

The names in the check of the objects compare without case, as SQLite compares names.

The check does not count the temporary files of the sort of an index. Past the page cache of the
step, 128 MiB, SQLite writes them in `SQLITE_TMPDIR`, `TMPDIR`, `/var/tmp`, `/usr/tmp` or `/tmp`.
That can be another file system, and a full one makes the copy fail and roll back. The manual says
so, and how to point `SQLITE_TMPDIR` at a disk.

`tadoru restore` opens a query log in the archive, so a log of an older build is copied there,
on the staged copy in the temporary directory of the restore (`TMPDIR`). So the room it measures is
the room of that directory. The note of the restore tells three cases apart. A `NoRoom` names the
room it needs and the room of that directory, and says that the restored server upgrades the log
at its start. A failed upgrade names the directory and the error, and the version of the last
step that committed. Only a file of a newer build, or one that is not a database, is a file that
this build cannot read. The directory is gone when the restore ends, so the note points at the
disk of `TMPDIR`. After the open, the restore folds the write-ahead log of the staged copy into
its file. Where frames stay, it refuses, because the install copies the main file alone and a
file without its frames mixes two versions. Found by review.

#### After the copy

The copy leaves the old pages free in the middle of the file and the new ones at its end. A file
twice its size is not what the limit asks, and the first prune would rewrite it whole with
`VACUUM`. So before the log is ready, the writer gives the free pages back in chunks of 4096 pages:
`incremental_vacuum`, then a checkpoint with no wait, until no page is free. It does this where the
file is mostly free pages, and where `auto_vacuum` is incremental. Every build has made the file
that way. A file made another way gets no give-back, and the prune's `VACUUM` stays its way back.
The give-back stops early where a reader holds the write-ahead log, where the checkpoint after a
chunk fails, and where a stop comes. Each chunk is a transaction of its own, and changes where pages
are and no row. A reader that holds the log lets it grow by a few times one chunk at most, since a
chunk moves its pages and writes the pages that point at them. What is left goes back at the next
prune, a minute later, or at the next start, while the file is still mostly free pages, because the
trigger is the shape of the file and not the migration. Below that, new rows reuse the free pages.

Since task 23 of `11-console-parity/04-logs-and-stats.md` (ADR-364), the give-back of the open
has the budget of a pass of the writer, 100 ms, because rows wait in the queue while it runs. A
give-back that the budget pauses goes on at the first pass of the writer, and at each pass after
it, within the same budget, while any page is free: the share of free pages starts a give-back,
and does not end one. After a reader held the log, or a checkpoint failed, it waits a minute of its
own. A restart loses the give-back that goes on, and the next start begins one again only where
the file is still mostly free pages.

The prune gives pages back the same way. Where the file is mostly free pages and has incremental
vacuum, it runs the give-back, in chunks. Before review it ran a full `VACUUM` there, which
rewrote the file on a disk that the copy had just filled (CA-01). Only a file without incremental
vacuum takes the `VACUUM`. After each deletion of a prune by size, the prune frees up to 1024 pages
with the same stepped pragma.

The pragma frees one page each time it is stepped, so the give-back reads every row it answers.
`execute_batch` and `pragma_update` step a statement once, and free one page. The prune freed one
page a pass that way until review found it (CA-02). Each way the give-back ends writes one line: at
`info`, the bytes given back, a reader that held the log, a stop, or a file without incremental
vacuum. At `warn`, a chunk that failed, or a checkpoint that failed, which is not blamed on a
reader. A line that says what stays counts the size of the file past its live pages, so a last
chunk that no checkpoint folded in counts too. The give-back ends as done only where the checkpoint
after its last chunk folded it in. Where a reader holds that checkpoint, or it fails, the end is the
held one or the failed one, as after any other chunk (SM-01). None of them is an error, and none keeps the log
from being ready. A stop that gives up while the give-back runs leaves the upgrade done at version
10, and the log is off for the run as for any stop while it opens. So the warning of that stop says
that a step that had not committed runs again, and that a give-back that had not ended goes on at
the next start. A stop within its wait ends the give-back at the next chunk too, and the log then
reaches ready and writes its queue.

`stats_watermark.folded_rowid` keeps its name and now reads `id`. Every statement that reads `rowid`
of `queries` reads `id`.

### Names in lower case

`write_batch` in `state` folds `name` to lower case for every row, before it writes it, and after
the switch of `store_names`, so a name that is off stays off. Both writers of rows pass there:
`row_for` for a question, and `update::row` for a dynamic update. No other code inserts into
`queries` but migration 10 and the fixtures of tests. A restore puts back the file of the database
as it is, and an older file then goes through migration 10. The fold is ASCII alone: the letters A
to Z, and every other byte stays. DNS compares names in the same way
([RFC 4343](https://datatracker.ietf.org/doc/html/rfc4343)). The presentation form escapes every
byte outside printable ASCII as three digits, so no escape changes. Migration 10 writes
`lower(name)` in its copy, and SQLite `lower` folds ASCII alone too, a NUL included. A test holds
the two to one result on every character. Text that another tool wrote into the file and that is
not UTF-8 is out of scope. So the filter by name reads the index with no fold at query time.
`block_name`, `block_rule` and `chain` keep their case.

The builds from migration 10 up to the fold of `write_batch` wrote new rows with the name as the
client sent it, after the copy had folded the old ones. No release holds those builds, but a
database that one of them opened keeps such rows. So migration 11 also folds them in place, with
`UPDATE queries SET name = lower(name) WHERE name <> lower(name)`, in the same step as
`client_group`. Until migration 11 lands, a row of such a database can keep its case.

Before the fold, migration 11 counts the rows whose name is not in lower case. A log with no such
row, which is every log of a release, is not measured. Otherwise the step needs the lesser of a
bound per row and twice the live pages, plus the margin of migration 10. With less room free, it
refuses with the `NoRoom` of migration 10, the log stays at version 10, and the next start tries
again. The maintainer chose the check on 2026-10-30.

A row of a build before the fold of `write_batch` held the name as the client wrote it, and the
log now shows it in lower case. The buckets of `stats_domains` that such a build folded keep their
keys as they are, for
up to 400 days (`BUCKET_DAYS`), and since `07-hourly-stats.md` for `Retention::stats_max_age`, five
years by default. So `top` sums the keys by `lower(name)` as it reads them, and a top
list across the upgrade shows one name once. The cut to 1000 keys of such an hour still ran per
case. The maintainer chose the sum at the read on 2026-10-30, over a migration that rebuilds the
old buckets. The manual says so in the note of the upgrade.

### The filters

| Parameter       | Takes                                 | Matches                               |
| --------------- | ------------------------------------- | ------------------------------------- |
| `name`          | One name                              | `name`, with the case folded          |
| `subtree`       | `true` or `false`, `false` by default | With `name`: the names under it too   |
| `name_contains` | Part of a name, 1 to 255 characters   | `name` holds it, with the case folded |
| `qtype`         | Types by name or number               | `qtype`                               |
| `rcode`         | Codes by name or number               | `rcode`                               |
| `failure`       | `true` or `false`                     | A failed answer, below                |
| `source`        | Words of `source`                     | `source`                              |
| `policy`        | Words of `policy`                     | `policy`                              |
| `group`         | One group name                        | `client_group`, a new column          |
| `client_name`   | One client name                       | `client_name`                         |
| `client`        | One address, as today                 | `client`                              |

The rules:

- Different filters combine with AND. A filter that takes several values takes them separated by
  commas, and they combine with OR: `rcode=SERVFAIL,REFUSED`. One filter takes 16 values at most.
- `qtype` reads a name with `dns_proto::RecordType::parse` or a number. `rcode` reads a name with
  `dns_proto::Rcode::parse`, which this file adds beside `Display`, or a number. `parse` reads every
  name that `Display` writes, `RCODE23` included, so the two cannot drift.
- `source` takes `cache`, `stale`, `synthesized`, `forwarded`, `recursed`, `local` and `blocked`.
  `policy` takes `applied`, `bypassed`, `disabled` and `group-off`. They read with the `from_label`
  of each type, so a word that a later build adds is a word of the filter at once.
- `failure=true` matches a failed answer: a question (`kind = 'query'`), not blocked
  (`source <> 'blocked'`), with a code other than NOERROR and NXDOMAIN (`rcode NOT IN (0, 3)`). That
  is the "Failed" of the console (`docs/02-monitor/03-query-log.md` in the console repository):
  an update is "Update", a blocked row is "Blocked", and every other code is a failure, a code the
  console does not know included. `failure=false` matches every other row. `07-hourly-stats.md`
  counts the same predicate as `failures`.
- A word or a value that does not read is 400, and the problem names the words that it takes.
- `name` is read as a name with `dns_proto::Name::from_text`, so an escaped dot is a character of
  a label. It is folded and written back in the presentation form that the column holds, with its
  last dot. The fold is the one of `write_batch`, ASCII alone, and it applies to every row, an
  update included. Every name is stored in lower case, so a filter that kept the case of the
  caller would find no row for `WWW.Example.COM`.
- `subtree` without `name` is 400, and `subtree` with the root is 400: the root covers every name,
  so the caller leaves the filter out.
- A filter on a column under a privacy switch matches nothing in a row written with that switch
  off. The manual says so: a name filter with `store_names` off finds no new row.

`subtree=true` matches the name and every name under it, on a boundary of labels. SQL narrows the
rows first, with `name = ?1 OR substr(name, -length(?2)) = ?2`, where `?2` is `.` and the name. The
comparison of `substr` is exact, so `_` and `%` are characters and no wildcard. The reader then
reads each candidate with `Name::from_text` and keeps it where `Name::is_subdomain_of` holds. That
check drops a name such as `a\.example.com.`, whose last dot before the suffix is escaped and so is
not a boundary. `xexample.com.` never passes the first step, because `?2` begins with a dot. A
text that does not read as a name is under no zone. For this check `state` depends on `dns-proto`.
In `state`, `NameFilter::exact` and `NameFilter::subtree` take a `Name`, so the filter holds no text
that is not a name, and `subtree` refuses the root.

`name_contains` finds part of a name (decision 620, `11-console-parity/04-logs-and-stats.md` task
21). As built: `state::NamePart` holds 1 to 255 bytes from `!` to `~`, folded with
`to_ascii_lowercase`, which are the only bytes that the presentation form writes. SQL reads it
with `instr(name, ?) > 0`, so no character is a wildcard and the text needs no escape. A row with
no name gives NULL there, and does not match. It is a filter of its own beside `name`, and the two
combine with AND. It serves no index, so it applies inside the walk, as `qtype` does, and the
bound of a page holds. The route checks the rules in this order, each with its own detail: empty,
past 255 characters, outside ASCII, then a space or a control character. 255 is a limit of the search,
not of DNS: the presentation of a name can reach 1,004 characters. A server before task 21 does
not know the parameter. The console that it builds and serves does not send it (ADR-351, and
ADR-071 of the console), and a request that sends it reads as without it.

The cost was measured for review NC-P-003, on 262 144 rows of the longest names (labels of 63,
63, 63 and 61 bytes of `\000`, 1,004 characters), with texts of 4 to 255 characters that miss by
their last byte, on an AMD EPYC 9R14 of 16 cores that other builds also used. One page read about
185 ms along the time, 80 ms in a window of the sort by duration, 200 ms along
`queries_by_duration` and 215 ms by `after`. About half of it is the read of the rows: the same
page with `qtype=99`, which matches nothing and serves no index either, read in 86 ms. Eight
pages at once took about 1.1 seconds each, while the writer's batches stayed under 51 ms. So `ApiState::scanning`
lets `SCANNING_AT_ONCE`, two, such reads run at once (task 21).

Task 22 gives the same two places to every read that can read many rows that it does not give
(decision 653, reviews RL-P-001, RL-P-006 and RL-A-001). Each walk seeks its index, and SQLite
checks every other condition on each row that the walk reads. `Filter::scans` names such a read:

| Cursor   | Sort     | Filter                               | Range                           | Place |
| -------- | -------- | ------------------------------------ | ------------------------------- | ----- |
| None     | Time     | None, `name` alone or `client` alone | Any: the index seeks it         | No    |
| None     | Time     | Any other, `name` with `client` too  | Any                             | Yes   |
| None     | Duration | Any, none too                        | Any                             | Yes   |
| `before` | Either   | Any, none too                        | Any                             | Yes   |
| `after`  | Either   | None                                 | `from` 0 or less, `to` the most | No    |
| `after`  | Either   | Any but none                         | Any                             | Yes   |
| `after`  | Either   | None                                 | `from` above 0, or a lower `to` | Yes   |

The plans of SQLite show it (review RL-P-002, `EXPLAIN QUERY PLAN` in both directions, deep
cursors, steps with their far end). Sorted by time, the index of the first page holds the range
and the key of `name` or `client`, and its ceiling is the newest row, so the page reads about its
own rows. A `before` comes from the caller, and the walk checks its ceiling on each entry rather
than seeking it. A ceiling below the rows passes over every entry above it: a walk oldest first
that reaches the rows written since its first page, or a cursor made by hand with a ceiling of 0.
So every `before` takes a place (review RL-A-001). The index of the sort by duration holds no
filter, and a small range is read whole and sorted. The newer walk seeks `id` alone, so it reads
every other condition on the rows past `after`, and a cursor past the sequence starts from the
first row, so its value says nothing.

A test counts the work of SQLite for each line of the table, in a log of 2,000 rows and then
8,000. The reads with no place do the same work in both. The others that match nothing, or that
have a ceiling below the rows, do about four times as much. On 262 144 rows of short names, a page
with no place took about 2 ms. A page with a place that matched nothing took 28 to 108 ms, the
most by duration, and an `after` from the first row about 10 ms. One gap stays: rows of one
millisecond. The seek of a deep page bounds `at` alone, so it passes over every row of that
millisecond before its place, and a page reads more than `MAX_EXAMINED` counts (task 22b of
`11-console-parity/04-logs-and-stats.md`).

The route takes the permit after the filters read and before the read starts. A read that finds
no place free waits in turn, up to `SCANNING_WAIT`, one second, as the place of the large bodies
does, and answers 429 `busy` with `Retry-After: 1` where it got none (review NC-A-006). The waits
are served in order, but that promises no place: a read behind many others can get none, and a
try again can wait again (review RL-P-003). The permit goes into the blocking read and ends with
it, so a caller that goes away holds it for one page at most. A console of an earlier version shows
its words of a search by part of a name for every such 429.

`group` reads a new column, `client_group`, by migration 11. `block_group` names the group of a
blocked query alone, and before migration 11 no column named the group of a query that no rule
blocked (gap D8). So
"every query of the kids group" needs the group of every row. `row_for` fills `client_group` from
`asker.group` for every question, and the row of a dynamic update names the group of its client
too, both under `store_clients`. A row of an older build has no `client_group`, and the filter does
not match it.

`client_name` is the filter for a device. The devices page of the console links each device to its
queries by its name (`05-blocking-and-clients.md`). That works for a device picked by a subnet too.

The probes of the console are `name`, `qtype` and `rcode` (`docs/99-reference/server-requests.md`
in the console repository). This file takes the three names as they are. `failure`, `source`,
`policy`, `group` and `client_name` have no probe yet.

The statement is built from fixed fragments, one for each filter, and every value is a bound
parameter. No text of a request goes into the SQL.

### Each answer reads a bounded number of rows

A filter that no index serves reads rows until it finds `limit` of them. A rare match over a month
reads the month. So one answer counts at most `MAX_EXAMINED` entries, 65 536, along the index it
walks: the entries that each step asks for, matched or not. It stops at `limit` matches or at that
bound, whichever comes first. One case reads more than it counts: where the place of a deep page is
inside many rows of one millisecond, the seek passes over each row of that millisecond before the
place, and none of them is counted (review RL-C-001, task 22b of
`11-console-parity/04-logs-and-stats.md`). Where it stops at the bound, it
answers the rows it found and a cursor at the place it reached. The next request goes on from
there.

The index that the walk uses:

| Filters in the request   | Index               |
| ------------------------ | ------------------- |
| `name` without `subtree` | `queries_by_name`   |
| `client`                 | `queries_by_client` |
| Neither                  | `queries_by_time`   |

`name` wins over `client`, because a name is rarer than an address on a home network. The other
filters apply inside the walk, in SQL, and the check of `subtree` in Rust after it. The walk reads
in steps of 4096 rows at most. The first step reads `limit + 1` rows, and 64 at least, and each step
after it is twice the one before. So a page that every row matches reads about its own rows. A step
finds its lower end with a read of the index alone, and then reads the
matching rows between the two ends. A `LIMIT` alone cannot bound the rows that SQLite reads, and a
progress handler that stops a statement cannot say where it stopped.

The read of the index alone counts every row along the index, those above the ceiling of the
walk too, because the step reads them. Where a walk stops at the bound, its cursor is the last row
that it read, whether that row matched or not. The newer read steps along the primary key in the
same way. In `state`, the filters are one `Filter`, and `Reader::filtered` takes it in the place of
the client of `Reader::page`.

The bound keeps a viewer from holding the read connection for a month of rows. The read runs on a
blocking thread, as today, so the writer is not held either way.

### The cursor

The answer gives two cursors, and each request sends one of them, or neither.

| Field / parameter | Holds                                                      |
| ----------------- | ---------------------------------------------------------- |
| `before`          | Where the walk to older rows goes on                       |
| `after`           | Where the read of newer rows goes on                       |
| `caught_up`       | `true` where the read of newer rows reached the newest row |

The rules:

1. A first read sends neither. It reads one snapshot, and in it `ceiling`, the largest `id`. It
   answers the newest rows with `id <= ceiling`, newest first by `at` and then by `id`. `before`
   carries the position that the walk reached, and `ceiling`. `after` carries `ceiling`.
2. An older read sends `before`. It answers the rows after that position in the same order, with
   `id <= ceiling` still. It answers a new `before`, and leaves `before` out where the walk reached
   its end: `from` newest first, and the last row of the range in every other order.
3. A newer read sends `after`. It answers the rows with `id > after`, in the order of `id`, up to
   `limit` and the bound of rows read. It answers the new `after` and `caught_up`.

So each row comes once. A row with `id <= ceiling` comes from the first read or an older read, and
those walk one order with no step back. A row with `id > ceiling` comes from a newer read, and those
walk `id` with no step back. No later row gets an `id` at or below `ceiling`. The single writer
commits its batches in order, and `AUTOINCREMENT` gives no `id` twice. A slow answer that the
server writes late has a large `id`, so a newer read finds it whatever its `at`. That is the part of
D10 that this closes: the console sees every row, at the cost of one poll of delay.

The rows of a newer read are answered in the order of the page, like every answer: newest first by
`at` unless a sort asks for another ("The sort"). The order of the walk is in the cursor, not in the
list.

In `state`, `Reader::page` takes the range, the client, a `Cursor` and `limit`. `Cursor` is
`Newest`, `Before(Position)` or `After(id)`, so a read with both cursors cannot be asked of it, and
`Position` holds `at`, `id`, `ceiling` and the order of its walk ("The sort"). The older walk
names its index, `queries_by_time` or
`queries_by_client`, and binds one upper end on `at`, the smaller of `to` and the position. With two
upper ends, SQLite started the range at `to`, and a deep page read every row above it. The newer
read names no index, so it walks the primary key: with a range of `at`, SQLite took
`queries_by_time` and sorted the rows by `id`. A cursor past the largest `id` that the log ever gave,
from `sqlite_sequence`, comes from another log: the log made again from nothing, or an older backup
restored. No row of this log had that `id`, so the read starts again, as a first read. A newer read
that gives every row past `after` answers that largest `id` as its `after`. A position whose row
pruning removed still bounds the walk. `limit` reads as 1 to 1000, 0 included, and the page answers
the number it used. Each read takes one row past `limit`, so a walk whose last page is full leaves
`before` out on that page. A row that this build cannot read, such as one of a kind that a newer
build wrote, is passed over and counted in `unreadable`, and the cursors move past it, so one such
row does not stop a walk. The promise that each row comes once ends at a restore of the query
log: a backup can hold a lower sequence, so a held cursor reads as from another log, and it can see
rows of the restored log again. That fails safe, as a repeat and never a loss, and a restore runs
with the server stopped, so the console starts a fresh read.

A cursor is text that the server writes and reads back. It is opaque to a caller. Newest first,
`before` is `v1.at.id.ceiling`, as before the sort, so a cursor that a console held reads as it
did. Every other order writes `v2.sort.order.value.at.id.ceiling`: the words of `sort` and `order`,
the value of the column of the sort, and then the place and the ceiling. A time sort repeats `at`
as its value. `after` is `v1.id` in every order, because an `id` is the same place in every order.
Each cursor has one spelling. A number reads only as the server writes it, newest first reads only
as `v1`, and a time sort reads only with its value equal to `at`. Text that does not read is 400
`bad-cursor`. A `before` that reads, but in another order than the request asks for, is 400
`bad-cursor` too, and its detail says that the cursor is "of another sort". Both `before` and
`after` in one request is 400. A cursor carries no filter, so a caller that changes a filter and
sends an old cursor gets the new filter from that position. A row that pruning removed between two
reads is not in the second one. A redaction between two reads shows in the rows that the second one
reads.

Moving `to` back still works, as today. The manual names the cursor as the way to page, and the old
note about the millisecond goes. This is the paging of every list of the phase that runs newest
first: `before` and `limit`.

`limit` above 1000 is still read as 1000. The answer gains `limit`, the number that the server used,
so the change is no longer silent.

### The sort

The console loads one page at a time, newest first, so it cannot sort rows that it has not loaded.
So the server sorts. The maintainer chose this on 2026-11-01, "definitely by time taken".

Two columns sort, each in two directions:

| Sort       | Key                     | Index                 |
| ---------- | ----------------------- | --------------------- |
| `time`     | `(at, id)`              | The index of the walk |
| `duration` | `(elapsed_us, at, id)`  | `queries_by_duration` |

Every part of a key runs in one direction, so one index serves it with no sort. Descending gives
the slowest first and, among equal durations, the newest. Ascending gives the fastest first and,
among equal durations, the oldest. Neither `at` nor `elapsed_us` changes after the write: no switch
and no redaction touches them. So a row keeps its place in the order across the pages of a walk,
and each row comes once, as for the cursor of today.

The other columns do not sort. `name` and `client` have indexes, but a redaction sets them to NULL,
so a row would move between two pages. It would come twice in one direction and never in the
other. `qtype`, `rcode` and the rest have a few common values, and the filters already give the
group. Each would need an index too.

In `state`, `Order` is a `Sort`, `Time` or `Duration`, and a `Direction`. `Reader::sorted` takes it
beside the `Cursor`, and `Reader::filtered` is `sorted` with `Order::NEWEST_FIRST`. `Position`
carries its `Order`, and `value`, the value of the column of the sort, beside `at`, `id` and
`ceiling`. A page refuses a `Before` position of another order with `StoreError::Refused`, because
its place means nothing there. So a cursor is never read under an order that it was not made in,
whatever the caller checks. An `After` is an `id`, the same in every order. The newer read takes
the rows past it along the primary key as today, and only their order on the page follows the
sort.

The walk keeps its bound. A time sort walks the index of the filter, ascending as descending. A
duration sort first counts the entries of its range in the index of the filter. The count reads
the index alone and stops at 32,769. Where it counts 32,768 or fewer, the page reads that range
whole along the same index. SQLite sorts the rows past the position by the key and keeps the first
`limit + 1`. So the count and the read stay within 65,536 entries, and the page is full at once.
`subtree` is the one exception. Where it passes over rows that SQL kept, the read runs again past
the last row it read. It runs again while the bound has room for one more read, and else stops
there with a `before`. So with `subtree`, a range of more than about 21,845 entries can give a
short page and a `before`.

A larger range walks `queries_by_duration` from its position, with what the count left of the
bound. The position is one comparison of row values, `(elapsed_us, at, id) < (?, ?, ?)`, and
SQLite reads it as a range of the index. The range of `at`, the ceiling and every filter apply
inside the walk. Its bound counts every entry that it reads, the ones outside the range too. So a
range of more than 32,768 rows in a larger log can give a page with few rows, or none, and a
`before`. Each such page moves the walk past the entries that it read, and a walk of `before`
cursors reaches every row and ends. Both reads give the first rows past the position in the order
of the key. So one page can take one read and the next page the other, and each row still comes
once.

The plan of the sort was challenged once by Codex before the code. Its findings shaped the check
of the order in `state`, the room of the index, and the property test, which compares the pages
of every order with the sorted rows.

### The index of the sort by time taken

Migration 12 builds `queries_by_duration ON queries (elapsed_us, at)`, for the sort by the time an
answer took ("The sort"). The maintainer chose that sort on 2026-11-01. The index ends in `id`
like every index, so it holds the whole key `(elapsed_us, at, id)`. `at` in it lets a step drop the rows outside the
range before it reads them. The prepare of the step checks its room in `room.rs`:

1. A stop that gave up on the open refuses it, as for the copy and the fold.
2. A table with no row goes on at once.
3. The rows are counted, a read of the smallest index. A bound from the span of the ids counted
   the gaps that pruning leaves, and refused a log whose index fits. Review found it (QS-C01).
4. An entry takes 64 bytes at most: three integers of up to 8 bytes, the headers of its record
   and its cell, and its pointer, 32 bytes, twice over for half-full leaves and the pages above
   them. The new pages go to the write-ahead log first, each with the header of its frame. The
   checkpoint after the step moves them into the file, which reuses its free pages first and
   grows by the rest. So the room is the pages of the log, the growth of the file past its free
   pages, and the margin of migration 10. Without the credit for the free pages, a refusal kept
   them, because the give-back runs only after an open that succeeds, and each start refused
   again (QS-A01). With less room free, the step answers `NoRoom`. The log stays at version 11
   and is off for the run, and the next start tries again.

The temporary files of the sort that builds the index are not counted, as for the copy of
migration 10. A full disk there fails the step with the error of SQLite for version 12, and the
step rolls back. The step is one transaction, so a crash leaves version 11 with no index, and the
next start builds it again. A restore of an archive at version 9, 10 or 11 builds it in the
staging directory, and the note of the restore covers it as it covers the copy.

### The path of an answer

#### What the resolver records

`resolver` gains the module `path`: `Path`, the list of the exchanges that one resolution had, and
`Step`. `resolver::Step` already names how the walk reads a reply, so the new types keep their names
inside the module, as `path::Step`, and only `Path` is at the root of the crate:

```rust
/// The exchanges that one resolution had, in the order it started them.
pub struct Path {
    steps: Vec<Step>,
    /// Steps past `room`, counted and not kept.
    left_out: u32,
    /// The steps this path can still keep: `MAX_STEPS` for the path of a query, and what the
    /// parent had left for a child.
    room: usize,
    /// Whether it records. `false` for `Path::off()`.
    on: bool,
}

pub struct Step {
    pub server: std::net::SocketAddr,
    pub protocol: UpstreamProtocol,
    /// The zone that the walk asked. `None` in the forwarding mode.
    pub zone: Option<Name<'static>>,
    pub name: Name<'static>,
    pub qtype: RecordType,
    pub outcome: Outcome,
    /// The queries that this exchange charged, as `Exchange::queries` counts them.
    pub queries: u32,
    pub elapsed: std::time::Duration,
    pub purpose: Purpose,
}

pub enum Outcome {
    Answer, Referral, NoData, NxDomain, Code(Rcode), Unusable, Timeout, Failed, Lost,
}

pub enum Purpose { Answer, Lookup, Chain, Probe }
```

A step is one exchange with one address: one `Exchange` of `UpstreamClient`, or one half of a
hedge. It is not one packet. Inside one exchange, the client can send the question again: over TCP
after a truncated datagram, or without an OPT record after FORMERR. One `Exchange` returns for all
of them. `queries` says how many queries the exchange charged, so a step with 2 tells a reader
that a second send happened. Which second send it was is not recorded. A record of each packet needs
`UpstreamClient` to report each send, and nothing reads that detail today. `protocol` is the
transport that carried the last query of the exchange: a truncated datagram asked again over TCP is
one step with `tcp` and 2 queries. A stream whose query never left keeps the transport of the
datagram.

An exchange is a step where a query left, a reply came, or the server cost the exchange its wait
before a query could leave: a connect that timed out, a handshake that failed, a certificate that was
refused. A stream or an encrypted transport counts a query as sent only once its connection is up,
so without this rule those waits would not show. A shortage of this machine sends nothing and waits
for nothing, so it is no step: no socket left, a busy connection, an upstream known to be down, the
bound of queries before the first query, a socket error before anything left.

`Outcome` says what the reply was to the resolver. `Code` is a failure code, such as SERVFAIL or
REFUSED. `Unusable` is a reply that the rules of the reader refused, such as a lame referral, a
stream reply with TC, or a truncated datagram whose stream the bound of queries withheld.
`Timeout` is no reply in time, and `Failed` is a connection that failed. `Lost` is the half of a
hedge that the walk did not read: it was dropped while it waited, or its reply came after the other
half won. A walk never reads the data of such a reply, so no step says what it held. A half that
ended in an error has the word of its error. The queries of a dropped half are those of its
`Sends` whose bytes began to leave (`Sends::left`). A query it took and had not sent, such as the
stream after a truncated datagram while its connection was still opening, is given back when the
half drops, and neither the step nor the charge of the address counts it. `Purpose::Lookup` is the
address of a name server, and `Purpose::Chain` is a question of the DNSSEC chain
(`07-dnssec-validation/01-chain-of-trust.md`). `Purpose::Probe` is the question of the server's own
that `Resolution` sends to an upstream at rest before it asks the question of the client
(`02-forwarder-and-cache/05-latency-based-selection.md`). It costs the client time and counts in the
budget, so the path shows it. The maintainer chose this on 2026-11-01.

`MAX_STEPS` is 64, the bound on queries of one walk (`Limits::queries`). The forwarding mode has
fewer: one attempt per upstream, or the retry count plus one.

One resolution of a query can start other resolutions, and each one records into the path of the
query. So the path travels by argument, and no entry point returns its own.

Each entry point gains a form that takes `path: &mut Path`. The form of today calls it with
`Path::off()`, a path that records nothing and allocates nothing. So the tests and the probes keep
their calls, and only the callers that write a row pass a real path:

| Entry point                   | Traced form                  |
| ----------------------------- | ---------------------------- |
| `Resolution::resolve`         | `Resolution::resolve_traced` |
| `Iteration::resolve`          | `Iteration::resolve_traced`  |
| `stub::StubWalk::resolve`     | `StubWalk::resolve_traced`   |

`Resolution::resolve_before` and `Resolution::resolve_spending` have one caller each outside the
tests, `Forwarder::forward` in `pipeline` and `Iteration::ask_forwarders`, so they take `path: &mut
Path` themselves and have no traced twin. `Forwarder::forward` passes the path of the query, and the
chase passes `resolve_before` the child of each chain question. `Iteration::ask_forwarders` passes
a child of the path of its walk, and the deadline of its lookup. `Iteration::resolve_unjudged` and `Iteration::resolve_sharing` have
one caller each too, `Forwarder::ask_unjudged` and `Forwarder::recurse`, so they take the path
themselves. `Forwarder::recurse` passes it on to the walk and to the chase of a stub's reply.
Each traced form gives its `Walk` a child of the path (`Walk::tracing`), and absorbs it when the
walk ends, before it reads the result, so a walk that fails keeps its steps. The walk of a chain
question of the chase takes the deadline of the chase as its own, so it ends with its steps rather
than being cut. The cut from outside stays as the net under a step that does not look at the
deadline, such as a check of signatures. It waits 50 milliseconds past the deadline
(`CUT_GRACE`), so the walk's own deadline wins where both fall at the same moment, and a walk cut
that way loses its steps.

A forward and a recursion build a real path only where the query log will store it: the log is
on and `store_names` is on, read from the settings of the query. Otherwise the path is
`Path::off()`, which costs nothing.

A nested resolution records into a child path. `Path::nested()` makes the child, and
`Path::absorb(child, purpose)` appends its steps to the parent. Each step of the child whose
purpose is `Answer` takes the purpose of the call: `Lookup` or `Chain`. A step with another purpose
keeps it, so a lookup inside a chain question stays a lookup. `MAX_STEPS` bounds the parent and the
child together. The child gets the room that the parent has left when it is made, and `absorb`
checks the room of the parent again, so a parent that recorded in between still keeps 64 at most.
Steps past the room of a path, which is `MAX_STEPS` or the room of a child, go to its `left_out`,
and the `left_out` of the child adds to that of the parent. Each
step that a path or one of its children recorded is kept once or counted once.
`Step` is built in a closure that `record` calls only where the path records, so a path that is
off clones no name.

The steps come from the places that hold each fact today:

- **Forwarding.** `resolve_traced` records one step for each attempt of its loop, where it has the
  address, the protocol, the `Exchange` and the time of the attempt. A failure that every upstream
  caused has its steps too. An attempt that the loop skips, for an address past its count of
  transmissions, sends nothing and records no step.
- **The walk.** `Walk` gains `path`. `ask` in `iterate.rs` records a step for each exchange that it
  books, both halves of a hedge included, where the code books its cost today. The walk looks up
  the addresses of servers and asks its chain questions through `ask` with the same `Walk`, so they
  record their steps too. `look_up` sets the purpose of the walk to `lookup` for its nested walk,
  and `chain_reply` sets it to `chain`, and each puts the one before back when its walk ends
  (`Walk::replace_purpose`), so a lookup inside a chain question is a lookup. The priming of the
  root inside a walk records its steps with their purposes too:
  the question `. NS` and the addresses of the servers of the root as `lookup`, and the question of
  the root's keys as `chain`, each in the zone `.`. `resolve_traced` absorbs the path of its
  `Walk` into the path of the caller at its end, on an error too. A walk that waits for a chain
  question that another walk asks records no step for it, because it sent nothing. A step of the
  walk names the zone it asked and the name that went out, the shortened one where the walk
  minimised it. What the reply was comes from what the walk read of it: an answer or an alias it
  follows is `answer`, a referral it takes is `referral`, a denial is `nodata` or `nxdomain`, and a
  reply it passed over is its failure code, such as `SERVFAIL`, or `unusable`, such as a lame
  referral. The case escalation is one step over TCP. An exchange whose retry without the client
  subnet option the bound withholds is still a step, with what its first reply said. `Walk` holds
  the purpose of the exchanges it asks now, and each step takes it. Both halves of a hedge are
  steps, in the order they started: the half the walk reads takes the word of its reply, and the
  other is `lost`, with the queries that left, or the word of the error it ended in. A half that
  sent nothing, such as one with no socket, is no step. Where that half found no socket and the
  half read said nothing useful, the walk ends with the limit of this server, after the step of the
  half read is recorded.
- **A race of forwarders.** Where a route races, a forwarded question that a client waits for
  races two upstreams (`11-console-parity/05-resolver-and-forwarders.md`, "The path of a
  race"). Each exchange is a step, and so is each chain question of the judgement of a candidate.
  The steps of the other members go first, in the order they started: a member whose reply did not
  go out is `lost`, a member that failed keeps the word of its error or its code, and the chain
  questions of a candidate follow its step. The step of the reply that went out comes last, the
  winner or the reply that the rank picks where none passed, so the upstream of a row names the
  server whose reply the client got. A SERVFAIL that this server wrote names no upstream. One
  place of the 64 is kept for the last step, and the steps past the rest count in `left_out`.
- **Stub servers by forwarders.** `Iteration::ask_forwarders` resolves the address of a stub server
  through `Resolution`. It calls `resolve_spending` with a child of the path of its `Walk`, and
  absorbs it as `Lookup`, on an error too. It passes the deadline of the lookup into the resolution
  rather than cutting it from outside, so the attempt in flight at the deadline ends as one that its
  deadline cut short and keeps its step, a timeout. As for a later half (ADR-179), such an attempt
  gives the forwarder a sample at the timeout and no rest. A probe cut there gives its claim back,
  as one cancelled there did, so the next resolution probes the forwarder again. The lookup still
  ends at the deadline with the error of the walk's deadline, a failure code that an earlier
  forwarder sent before it included, so the server of the stub is not marked as one with no
  address.
- **The chain of a forwarding route.** In `pipeline`, `Forwarder::forward` holds the path of the
  query and passes it to `resolve_traced`, or to `resolve_before` for a later half. The chase that
  follows asks each chain question through `Forwarder::ask_chain`, which calls `ask_unjudged`. Both
  gain a path argument and the deadline of the chase. The chase makes a child of the path for each
  question and absorbs it as `Chain`. `ask_unjudged` passes the child to the branch that it takes:
  `Resolution::resolve_before` of the upstreams, with the deadline of the chase as its bound, and
  the walk of the root or of a stub. The deadline goes into the
  resolution of the upstreams rather than cutting it from outside, so an attempt in flight at the
  deadline ends as one that its deadline cut short and keeps its step, a timeout. As for a later
  half (ADR-179), such an attempt gives the upstream a sample at the timeout and no rest, because
  it did not wait its whole timeout. Before, the attempt was dropped, with no sample. The walk
  takes the deadline as its own, inside the net above. The chase asks one chain question at a time, so one `&mut Path` is enough. A waiter on a chain
  question that another query leads records no step, and neither does a question that a zone of
  this server answers. The probe of the routes (`ask_with_dnssec`) passes `Path::off()`, because it
  writes no row. A forward whose path holds no step, such as one of a route at rest, gives an
  answer with no path.
- **The recursive mode.** `Forwarder::recurse` passes the path of the query to
  `Iteration::resolve_sharing` or `Iteration::resolve_traced`, or to `StubWalk::resolve_traced`
  for a stub, and on to the chase of a stub's reply.
- **A chase across two routes.** Where an alias leaves a validating route and the route of its
  target answers the rest (ADR-179), each half is a resolution with its own path. The answer that
  joins them carries both paths, the first route first, in one path that `MAX_STEPS` bounds:
  `absorb` of the second with the purpose `Answer`. So the row shows the route that sent the alias
  and the route that answered its end. The maintainer chose this on 2026-11-01. A chain across
  more routes joins the path of each route in turn. One limit: the chase waits for the second half
  until the one deadline of the question, and where that deadline cuts the second half from
  outside, its answer and its path are lost. The row then holds the path of the first route alone,
  and a SERVFAIL.

Every caller outside the tests is in this table or in the list above: `pipeline` calls the four
entry points from `forward`, `recurse` and `ask_unjudged`, and `resolver` calls `Resolution` from
`ask_forwarders`. The NTA probe of `Iteration::probe` keeps `Path::off()`, because it writes no row.

The path costs a few small allocations for each resolution that leaves the server. Those already
cost a round trip on the network. A cache answer makes no path.

#### What the row records

Migration 13 adds `path TEXT`, JSON in the manner of `chain`:

```json
{
  "steps": [
    {
      "server": "192.0.2.1:53", "protocol": "udp", "zone": "com.", "name": "example.com.",
      "qtype": 2, "answer": "referral", "queries": 1, "elapsed_us": 11873, "for": "answer"
    }
  ],
  "left_out": 0
}
```

`answer` holds the word of `Outcome` in lower case, such as `referral`, `timeout` or `lost`. A
failure code gives its name, such as `SERVFAIL`. `for` holds the word of `Purpose`: `answer`, `lookup`,
`chain` or `probe`. The text is cut at `MAX_PATH_TEXT`, 8192 bytes, by
dropping steps from the end and counting them in `left_out`. So the bound on the queue of rows holds
(`03-config-store-and-api/11-query-log.md`).

`row_for` fills `path` for a forwarded and a recursed row, and for a stale row where the resolution
of this query failed. Every waiter of a coalesced resolution gets the path of that resolution,
because it is the work that answered it. The `Answer` of `pipeline` carries the path behind an
`Arc`, so a copy for a waiter costs a count.

`upstream` is filled at last. It is the server of the last step with the purpose `answer` that a
server replied to, a failure code included (`Path::answered`). In the forwarding mode, that is the
address of the attempt whose reply the client got, such as `9.9.9.9:853`: a later attempt that timed
out does not hide it. In the recursive mode, it is the server whose reply ended the walk, and not a
server that stayed silent after it. A SERVFAIL that this server writes has no upstream, such as
one for a walk that failed, a budget that ran out or a chain question that failed. It is no
server's reply, and its path says what happened. Where the path left steps out, a recursed row has
no upstream, because the step that ended the walk can be one of them. The answer of a chase across
two routes takes the upstream of its second half where a server replied to that half, and the
upstream of the first half otherwise. The task of `03-config-store-and-api/11-query-log.md` that
waits for this is ticked in the commit that fills it.

#### Privacy

The steps of a walk name the zones that the walk crossed, and the servers of a zone name the zone
too. A forwarder names part of the name as well: a `[[forward]]` entry sends one suffix, such as
`home.lan`, to its own servers. So its address tells which suffix the name was under. So `path` and
`upstream` follow `store_names` in every row: with names off, a row carries neither.

The privacy is enforced twice, as for every other column
(`03-config-store-and-api/12-privacy-levels.md`):

- `row_for` leaves out what a switch turns off, from the snapshot of the query.
- `write_batch` leaves it out again, from the one `Reading` of the switches that it takes for each
  row. A query in flight read the old settings, and this is the last point before the disk. The
  writer clears `client_group` where `clients` is off, and `path` and `upstream` where `names` is
  off.

The redaction of `client` clears `client_group`, and the redaction of `name` clears `path` and
`upstream`. `carrying` counts each column that a redaction clears.

#### The bytes of a redaction

A cleared column left its bytes in the file: in the free space of each page that the update
changed, in the overflow pages of the long paths that it freed, and in older copies of its pages
in the main file and in the write-ahead log, until the log was cut. A backup copies free pages as
they are. ADR-324 decides what a redaction clears from the file, and what it does not: the unused
space inside pages still in use can keep copies, in this build too.

- `open.rs` opens the query log with `Freed::ZeroedInPlace`, which sets `secure_delete = FAST`
  before the migrations. Every write zeroes the cell that it drops, at no extra write. The other
  stores open with `Freed::Left`, as before.
- `scrub::Redacting` runs the transaction of a redaction with `secure_delete = ON`, which zeroes
  the pages that it frees too, and with `synchronous = FULL`, so the answer is on the disk. It is
  set before the `BEGIN`, because SQLite refuses a change of `synchronous` inside a transaction,
  and its drop sets back the two settings that the writer had. So `ON` for every write is a change
  of `Freed` alone. SQLite reads a number for `secure_delete` as a boolean, so the drop sets it by
  its word.
- The tests claim what ADR-324 claims: no row of a backup at the commit keeps a cleared value, and
  no free page of it holds one. A copy in a page in use is allowed, and the tests say why.
- `scrub::Scrub` is owed after every redaction, failed or not, and at every start. After the
  answer, each pass of the writer gives back free pages with `incremental_vacuum`, 1024 pages a
  chunk, and folds the write-ahead log with a `TRUNCATE` checkpoint that does not wait, for up to
  0.1 s. A step that fails waits `PRUNE_EVERY`. The scrub ends `complete` with no free page and the
  log cut, or `limited` for a file without auto-vacuum, and every pragma that it reads is read with
  its error. `complete` says nothing of the unused space inside pages in use.
- No page moves unless a checkpoint without a wait has just cut the log: in a step of the scrub,
  in the prune by size after its deletes, in `room::give_back`, and before the `VACUUM` of a file
  without auto-vacuum (`room::held_now`). A page that moves while a reader holds the log is a frame
  that the reader keeps, and the size prune counts the log, so it would delete rows for it (plan
  pass SD-P-003, reviews R-SD-002 and R-SD2-001). A read that begins on a log that was just cut does
  not stop that checkpoint, so one chunk can still move; the checkpoint after it is held, and no
  page moves after that until the read ends. The `VACUUM` moves every page at once, so it checks a
  second time after the forget of the count, a commit that such a read does stop.
- `dns_querylog_scrub_pending` and `dns_querylog_scrubs_total` say when it ended, and a log line.
  The gauge is set at each pass, because the server installs its recorder after the writer starts
  (review A-SD-003), and when a redaction owes a scrub, before its answer, so a scrub that ended
  does not leave it at 0 (review R-SD2-002).

The plan said one step a pass. The tests take chunks of 16 pages, and one step a pass of 0.5 s made
a scrub of a few hundred pages take a minute, so a pass runs steps for up to 0.1 s. A chunk on a
slow disk still runs past it, so a pass there does one.

### `GET /api/queries`, whole

- **Role:** `reader`, any role. The socket proves nobody, as today.
- **Request:** no body. The parameters `from`, `to`, `client` and `limit` of today, the filters
  above, and `before` or `after`. Each one is in the `IntoParams` of `Range`, with its type and its
  closed words as a schema enum.
- **200, `application/json`:** `Queries`. No `ETag`: the log is not a resource that a caller sends
  back.
- **400, `application/problem+json`:** a range, a filter, a cursor or a pair of parameters that this
  cannot read.
- **401, 429, `application/problem+json`:** as on every route.
- **500, `application/problem+json`:** reading the query log failed.
- **503, `application/problem+json`:** the log is off, or `query-log-starting` while it opens.

`Query` gains:

| Field          | Holds                                                                     |
| -------------- | ------------------------------------------------------------------------- |
| `id`           | The identifier of the row, in the order the server wrote rows             |
| `client_group` | The group of the client. Absent with `store_clients` off, and in old rows |
| `path`         | `{ steps, left_out }`. Absent where no resolution ran or names are off    |

`Queries` gains `before`, `after`, `caught_up`, `limit` and `unreadable`. `unreadable` counts the
rows that this build cannot read and the page passed over. So the answer shows such a gap, as
`dropped_in_range` shows a drop. The text of `upstream` loses the
sentence that says it is always absent, and says that it follows `store_names`.

## Tasks

The tasks from the cursor in `api` to the console are what an exit criterion of the phase needs:
"Each request of features 02 to 07 is a route or a field of the OpenAPI document". The tasks before
them are under all of them, and the health report comes after. Each task that adds
a parameter or a field writes `manual/api.md` again, in the same commit:
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`. It changes `manual/query-log.md` for
what it adds too.

- [x] The gates of the open of the query log for tests, under `test-support`: before the open and
      inside a migration step, in process and across processes. `dns_querylog_dropped_total` gets
      the label `reason`: `queue_full`, `log_off` and `write_failed`.
- [x] The open in the writer thread: `TelemetryStore::start`, `Lifecycle`, `StoreError::Starting`
      and `StoreError::Off` from the reader, `carrying`, `fold` and `redact`, the drops of the start
      recorded once the log is ready, a log that did not open counting each row as `log_off` until
      the stop, and a stop while it opens that waits 5 s and leaves the rest to the exit. `open`
      keeps opening before it returns.
- [x] The routes map `Starting` to 503 `query-log-starting` and `Off` to the 503 of a log that is
      not running: the query log, the redaction, the two statistics routes and the count of `PATCH
      /api/server`. Tests of each route while the log opens and after an open that failed.
- [x] The binary starts the log with `start`. Tests of the server answering while the log opens,
      and of a stop while it opens leaving the log at a whole step.
- [x] Migration 10: `queries` rebuilt with `id INTEGER PRIMARY KEY AUTOINCREMENT`, with the
      identifiers kept and `lower(name)`. The sequence is set to the larger of `MAX(id)` and the
      watermark, and a watermark past every row is repaired. The folding reads `id`.
- [x] The prepare of migration 10: a hook in `open.rs` before each step, and an object that depends
      on `queries` stops the step. The log is off for the run.
- [x] The room check of migration 10: free space below twice the table and its indexes and a margin
      stops the step, with `NoRoom`. The sort's temporary files are not checked, and the manual says
      where SQLite puts them.
- [x] The give-back of the free pages after the copy, in chunks, before the log is ready. A reader
      that holds the write-ahead log, and a stop, leave the rest to the next start.
- [x] `write_batch` folds `name` for every row, and the note of the upgrade in
      `manual/query-log.md`. `top` sums the domains by `lower(name)`.
- [x] The cursor in `state`: `Reader::page` with `before`, `after` and `ceiling`, and its property
      test.
- [x] The cursor in `api`: the parameters, `Query::id`, and the five fields of `Queries`.
- [x] Migration 11 in `state`: the column `client_group`, cleared by `write_batch` and by the
      redaction, and counted by `carrying`. It folds the names that builds since migration 10
      wrote.
- [x] The check of the room that the fold of migration 11 needs, and its `NoRoom`.
- [x] `client_group` in `api`: filled by `row_for` and by the row of a dynamic update, and
      `Query::client_group`.
- [x] The restore folds the write-ahead log of the staged query log into its file, and refuses
      where frames stay, because the install copies the main file alone. Found by review.
- [x] The note of a restore tells an upgrade that fails in the staging folder from an archive that
      this build cannot read, with restores of archives at versions 9 and 10.
- [x] The filters of the columns in `state`: `Filter`, `Values` with its cap of 16, one fixed fragment
      for each filter with every value bound, and `Reader::filtered`.
- [x] The filter of the name in `state`: `NameFilter::exact` and `NameFilter::subtree`, folded to lower
      case, and the check of `subtree` with `Name::is_subdomain_of` after the SQL.
- [x] The bounded walk of the filters in `state`: steps over the index of the design table, 65,536 rows
      read at most for a page, and the cursor where the bound stops.
- [x] `Rcode::parse` in `dns-proto`, with a test over every code that `Display` writes.
- [x] The filters in `api`: their parsing, and `failure`. (#340)
- [x] `resolver::path`: `Path`, `Step`, `Outcome` and `Purpose`, with `Path::off`, `nested` and `absorb`, and
      `MAX_STEPS` over a path and its children together.
- [x] `Resolution::resolve_traced` with the steps of the forwarding mode and the check of a resting upstream as
      `probe`. `resolve` calls it with `Path::off()`, and `resolve_before` and `resolve_spending` take a path.
- [x] `DnsService::forward` passes the path of the query, and the chase passes a child through `ask_chain` and
      `ask_unjudged`, absorbed as `Chain`. The answer of a chase across two routes joins both paths.
- [x] `upstream` of a forwarded row, under `store_names` in `row_for` and in `write_batch`, and the redaction of
      `name` clears it.
- [x] The steps of the walk: each exchange of `ask` and of the case escalation. `Iteration::resolve_traced` and
      `StubWalk::resolve_traced`, `resolve_unjudged` and `resolve_sharing` take a path, and `recurse` passes it.
- [x] The steps of a hedge: both halves, and the half that the walk did not read as `lost`.
- [x] The steps of the lookups of server addresses and of the chain questions of the walk, with their purpose,
      bounded by `MAX_STEPS`.
- [x] `ask_forwarders` resolves a stub server through `resolve_spending` with a child, absorbed as `Lookup`.
- [x] `upstream` of a recursed row, from the last step with the purpose `answer` that replied.
- [x] Migration 13 in `state`: the column `path`, cleared by `write_batch` and by the redaction, counted by
      `carrying`, and left out whole past `MAX_PATH_TEXT`.
- [x] `path` written by `row_for`, cut at `MAX_PATH_TEXT` by dropping steps from the end, with its property test.
- [x] `Query::path` in `api`. `03-config-store-and-api/11-query-log.md` and `12-privacy-levels.md` name the new
      columns. (#341)
- [x] Follow-up hardening: a redaction leaves the bytes of what it cleared in the free pages of
      `telemetry.sqlite` and in an online backup, because `state` sets no `PRAGMA secure_delete`.
      The path makes it the largest such column, but `name`, `chain` and `upstream` have it too.
      The redaction runs with `secure_delete` on, or is followed by a vacuum of the freed pages.
      Its test: after the redaction of names, the bytes of `telemetry.sqlite` and its `-wal` hold no
      marker that was in a path. The review of the path found it.
      - What it built, beyond the line. Both, as ADR-324 decides: `FAST` at every open of the log,
        `ON` and `synchronous = FULL` for the transaction of a redaction, and a scrub after it that
        gives back the free pages and cuts the write-ahead log, owed at each start too ("The bytes
        of a redaction"). The tests read the bytes of the file, its `-wal` and its `-shm`, and of an
        online backup taken at the commit, before the scrub, and hold them to what ADR-324 claims:
        no free page and no frame of the log keeps a cleared value, and a copy in a page in use is
        allowed. Two kill a child process, after the commit and inside a chunk of the scrub. Each
        break of the plan fails a test. Review R-SD-001 and A-SD-001 found that SQLite keeps copies
        in pages in use, so the claim was narrowed (overnight decision 27).
- [x] A command that rewrites each state store with the server stopped, the query log,
      `auth.sqlite`, `control.sqlite`, `serials.sqlite` and `record_times.sqlite`, so the unused
      space inside pages still in use goes too (ADR-328 point 5). Every build leaves copies there: a page that a balance rebuilds,
      a free page that comes back as a trunk of the free list, the tail of an overflow page that a
      new row reuses (ADR-324 point 6). A release before ADR-324 left more: rows that it pruned,
      columns that it cleared, and the old spelling of the names that migration 11 folded.
      - What it built (2026-11-05, ADR-330): `tadoru rewrite [--only STORE]...`, with the server
        stopped. It copies each store with `VACUUM INTO` under an exclusive hold, checks the copy
        row by row (telemetry with the quick check, the four small stores with the full integrity
        check, decision 152), and puts the copy in place with an exchange through the pinned root
        that keeps the displaced file until its identity is proven (decision 178). A start refuses
        a store whose publication is unresolved, and recovery keeps both files where either holds
        later changes (decision 191). The command trusts its own process and the folders of the
        state root; a hostile process with write access to them is outside its promise.
        `manual/cli.md`, `manual/troubleshooting.md` and `manual/databases.md`.
      - [x] The tests `a_parent_replaced_and_put_back_keeps_the_locks_of_the_opened_root` and
            `a_path_that_names_another_root_after_the_locks_is_refused` of `tadoru/src/cli/rewrite.rs`
            failed in about one run in two of the tests of `cli::rewrite::tests` (decisions 614
            and 621): "the rewrite waits for the lock of the opened root: Disconnected", and
            "/proc/self/fd/5: Permission denied (os error 13)". Find why, lock the accounts in
            the opened root with no path, and make the first test say how the rewrite ended.
            - As built. The rewrite ended because the open of the path
              `/proc/self/fd/N` itself, with `O_RDONLY | O_DIRECTORY` or `O_PATH`, was refused with
              `EACCES` while the tests ran on four threads. It failed again at once on retries,
              while `/proc/PID/fd/N` and `/proc/PID/task/TID/fd/N` opened in the same thread at the
              same moment, and `/proc/self/fd/N/<name>` was still walked. The claim and the list
              of `/proc/self/fd` of the same thread had worked just before. The refusal ended the
              rewrite before it took the lock, so the thread of the test dropped its sender and
              the test saw "Disconnected". The cause of that refusal remains unknown. The trace
              could not be made: `strace` is not on the machine, and in more than 40 runs under
              `gdb` the refusal did not come. What the machine shows, apart from the cause: Linux 5.10.273-289.1133.amzn2int, with the security
              modules `capability, lockdown, yama, selinux, bpf`, `ptrace_scope` 0, no `selinuxfs`,
              one seccomp filter and `NoNewPrivs`, and the audit log is not readable by the user
              of the lane. So the code no longer opens that path. The gate and the lock of the
              accounts are made and held with `openat` under the descriptor of the opened root,
              with no link followed (`Root::take_accounts_waiting`, `AuthLock::take_waiting_in`,
              `flock::make_in` and `flock::hold_in`), by the command and by the sweep of the
              start. Only SQLite keeps `/proc/self/fd/N`, for `owner.sqlite`, which it opens by a
              path. `holds_open` returns an error for a refusal of the look at a descriptor, other
              than a descriptor that closed, in place of "not held" (RW-A-001). The first test
              joins the rewrite where its sender is gone, so it prints how the rewrite ended
              (RW-C-003), and a test holds that. A test of `state` holds that the lock files go
              to the opened directory, though a path above it names another one. Under a busy loop
              on each core, the five tests of `cli::rewrite::tests` failed 16 of 30 runs with the
              lock files opened by `/proc/self/fd/N`, and passed 30 of 30 runs with this change.
- [x] A check of the room of a redaction before its `UPDATE`, with a refusal that names the
      figures, as the migrations have. The `UPDATE` can write about as much as the table, and `ON`
      adds the pages that it frees. ADR-333, decisions 169, 186 to 189 and 194, plan pass RC-P-001
      to RC-P-008, reviews RC-001 to RC-004, RC-A-001 to RC-A-013 and RC-R2-001 to RC-R2-007.
      - [x] The quick figure of the table and the index, measured inside the transaction of the
            redaction after a checkpoint and before its first write, and written to the log.
            - What it built. `room::redaction::room_of` sums upper bounds, one a part: each page of
              `queries` and of the index of the column once in the write-ahead log, and the pages
              of that index again as new pages; the lists that a purge zeroes; the rows of
              `stats_kept`; the pointer-map pages and the `-shm`; the growth of the file at the
              checkpoint; one chunk of the scrub at three pages a moved page; a margin of 8 MiB;
              and 64 bytes a row of temporary files for the `UPDATE`. It reads the header, the
              count of the lists and four seeks, each a query of its own, which a test holds to a
              few SQLite steps at any size (RC-001).
      - [x] The fold of a redaction of `client` in the quick figure.
            - What it built. The waiting hours run from the hour before the first waiting row to
              the last, from two more seeks. Each counts with full lists of the longest keys,
              written and freed, which a test holds to what SQLite takes for 1,001 keys of 1,004
              bytes at pages of 4, 8 and 16 KiB (RC-002). The sorts: the one over every waiting
              row, an update too, and those of one hour at a time, whose rows are counted up to
              200,000 an hour in at most 24 hours (RC-R2-002, RC-R2-005). A log of 1 GiB with a
              small waiting hour fits a half-full disk of 32 GiB, which a test holds. The hours
              of this bullet are replaced: the task of the waiting hours below takes them from a
              walk of the waiting rows (RC-R3-001, RG-004).
      - [x] The exact figure, where the quick one does not fit the free space.
            - What it built. A measure of the trees, page by page, and of each waiting hour: the
              keys of its questions, which bound the new lists, and the lists that it holds now,
              which the fold frees whatever their size (RC-R2-001). No statement of it sorts, so it
              writes no temporary file of its own (RC-R2-003). It stops at 5 s, past which the
              quick figure stands, and finds a column that no row carries any more.
      - [x] The refusal: 507 `no-room` where the disk of the log does not hold the redaction.
            - What it built. `Room::refusal` decides on the free space read again after the
              measure, or on the first reading where the second fails; a first reading that fails
              is read again (RC-R2-004). Nothing is cleared, the fold does not run, and no
              redaction is written down. The route answers 507 `no-room` with both figures and no
              path. The tests watch the steps of a redaction through a hook (the decision, the
              fold, the `UPDATE`). A child process measures, at pages of 4, 8 and 16 KiB, each
              part against its own term: the frames at the commit, the growth of the file at the
              first cut, the log of a chunk of the scrub, and the temporary files, beside 3 x 1024
              free pages, with a fold of three hours of the longest names past a small cache, and
              under a reader that holds the log. Not built: a statement that fails late, which no
              path of the server has, and a refusal decided after the 20 s of the route, which
              answers `still-clearing` as for every redaction.
      - [x] SQLite's temporary directory checked on its own disk.
            - What it built. The directory is found in SQLite's own order. Where it is on another
              disk than the log, its files are checked against that disk, on its own even where
              the log's disk cannot be read, and a refusal names it. Where its disk cannot be read,
              its files go unchecked with a warning and do not count against the log (RC-004).
- [x] The waiting hours of the quick figure from the rows that wait, not from a range of hours.
      After the clock of the machine steps back, a waiting row can belong to an hour before the
      range, which the fold rebuilds and the figure leaves out. Find the hours with bounded work,
      and charge the whole log where the bound is reached (RC-R3-001, the maintainer, 2026-11-05).
- What it built (plan pass RG-P-001 to RG-P-009, reviews RG-001 to RG-005 and RG-A-001 to
        RG-A-009, decisions 217, 219, 228 and 229). `room::redaction::walk` reads the times of the
        waiting rows in the order of their identifiers, with no sort, and follows the passes of
        `pending` over them: 24 hours a pass, and the row of one more hour starts the next. Each
        hour of each pass is a rebuild, so an hour that comes back in a later pass counts twice
        (RG-P-004). The quick figure walks at most 65,536 rows, with a budget of 2 s that it checks
        after each read and before it answers, so a read that blocks can pass it (RG-C-001), charges
        each rebuild, and probes the rows of each hour that it walked (RG-A-008). Past its bound or
        its time, it counts every hour of the log, each waiting row as a rebuild and every row of
        the log in one hour, and the log says so. Where that figure does not fit, the exact measure
        runs, and where the exact measure does not end in time, the refusal names that figure
        (`manual/troubleshooting.md`). The exact measure takes the same walk, or walks again with no
        bound. `hour_of` takes the hour as `pending` does, truncated toward zero, and the hours of
        the shape too (RG-P-003). `hour_end` saturates, and the measure and the six reads of an hour
        in the fold use it, so no row panics a build, and a row at `i64::MAX` is in no bucket
        (RG-P-008, RG-003). `docs/99-reference/benchmarks.md` has the measures of the walk, cold and
        warm (RG-P-009). A test holds the frames and the growth of a fold that rebuilds an hour
        twice to their terms of both figures. It shows no extra page for the second rebuild, since
        SQLite rebuilds it in the pages that the first freed, so "count each hour once" is caught by
        the property test of the walk alone (RG-002, RG-A-001).
- [x] The lists that a fold frees in the quick figure, apart from the privacy switches. With both
      switches off, a fold of `client` clears the old lists of hours whose rows are gone, and the
      quick figure counts none of them. Charge the lists that the file holds, and let the exact
      figure narrow it (RC-R3-002, the maintainer, 2026-11-05).
      - What it built (plan pass RG-P-001, RG-P-002, RG-P-005 and RG-P-006, reviews RG-001 and
        RG-A-002 to RG-A-006, decisions 217, 226 and 227, ADR-335). The fold of each rebuild has
        three parts in both figures. The lists that it writes are all three, whatever the switches:
        a reload does not wait for the writer, so it can land after the measure, between two passes,
        or as the first reload, and the fold of `client` is counted where the switches are not known
        yet too (RG-P-002). The lists that it frees are every list page of the file (ADR-323, or
        every live page where that count is not known) and what it writes, in both figures: no bound
        for each hour holds the lists of an older build, and a count and a longest key do not bound
        the pages of the rows of an hour that a file holds scattered through a tree, which a test
        writes (RG-P-005, RG-001). The count trees (`stats_hourly`, `stats_kept`, `stats_qtypes`,
        `stats_rcodes`) are charged apart for each rebuild, an empty hour too, at five pages a
        level, the most that a balance of SQLite gives back, of a tree as deep as the bits of the
        live pages, a depth with much slack (RG-P-001, RG-A-003). Tests hold the frames of a fold of
        empty hours over large count tables, and of a fold that inserts into dense ones, to both
        figures. The quick figure is at least the exact one in the fold and its sorts, which the
        property test of the walk holds (RG-P-006). The caveat of `manual/query-log.md` goes, and
        ADR-335 records the change to ADR-333.
- [x] A redaction of `client` before the first reload of the privacy switches folds none of the
      rows that wait (`fold_pending` returns at once), so their devices and transports are not
      kept in `stats_kept` before the rows are cleared. Fold them, or refuse the redaction until
      the switches are known (finding 8 of the plan of the room check).
      - What it built (decision 237: refuse). The writer refuses a redaction of `client` while
        the switches are not known. The check comes before the pragmas of the redaction, its
        checkpoint and the measure of its room. So the refusal owes no scrub, clears nothing and
        records nothing. It answers `StoreError::PrivacyNotRead`, and the route answers 503
        `privacy-not-read`, which says to try again in a moment. The switches never go back to
        not known, so a redaction that passes the check folds. `fold_pending` now refuses with the
        same error, where it returned at once. So a call of `redact_column` past the writer cannot
        clear rows whose counts it did not keep. A redaction of `name` folds nothing and keeps no
        count, so it runs before the first reload as before. The server serves the API only after
        its first commit. That commit reloads the switches first (`Reload::commit`). So a running
        server does not send this refusal: it is a guard. Where it comes, the manual says to
        report it (review ER-A-001).
- [x] `auth.sqlite` and the other state stores zero what they delete: a deleted account or session
      leaves its bytes in the free pages of the file, and a backup copies them (ADR-324 point 7).
      - What it built (ADR-328, maintainer decision 144, plan pass AZ-P-001 to AZ-P-010).
        `auth.sqlite` opens with `secure_delete = ON`, and each call that deletes a row or
        replaces a verifier cuts the write-ahead log after its commit with a TRUNCATE checkpoint
        that never waits. A reader or a failure makes the cut pending, with its reason:
        `AuthStore::log_cut_pending`, the gauge `dns_auth_log_cut_pending`, one `WARN` line, and
        a line of `tadoru accounts` and of `tadoru restore`. `journal_size_limit` keeps at most
        1 MiB of the log after SQLite resets it. The server tries again at its start and every
        minute (`tadoru/src/auth_log.rs`), wherever the cut is owed or the log holds frames, so it
        also cuts what a `tadoru accounts` command or a killed process left. `control.sqlite`,
        `serials.sqlite` and `record_times.sqlite` open with `FAST`. Each store names its setting
        through `open_as`. `open` keeps the default of SQLite, and only a test build has it, for the
        fixtures that write a file as an older build did.
        There is no `VACUUM`: the unused space inside pages in use stays until the rewrite with the
        server stopped (the task above), and the manual says so. The history keeps account names,
        actor names and token identifiers by design.
- [x] Move the reads of accounts, sessions and tokens of the API off the workers of the runtime, so
      that a cut of the log of auth.sqlite (ADR-328) or a slow disk holds no worker (Codex AZ-001,
      decided by Zeus on 2026-11-04).
      - What it built (ADR-336, decisions 207, 208, 210, 223 and 234, plan pass AR-P-001 to
        AR-P-012). The reads of `AuthStore` by the API go through `auth::read`: the proof of each
        request in the guard, in the handler and in `GET /api/health`, the lists and the history,
        the account and the token that a change names, the state of setup, the first check of a
        setup token and the account of a login. The reads inside the step of a write stay in that step.
        A read runs on a blocking thread. It takes one of 16 places before it waits for a thread,
        and keeps it from its start to its end. The reads of one request share 3 seconds, which the
        guard scopes around the request, so the body and the change keep their room in the 35
        seconds of a request. Past it the request answers 503 `accounts-busy`, and
        `dns_auth_reads_late_total` counts it by stage. The proof keeps its order and reads the
        clock after each read. A try of a credential books the keys of its address before the
        read, and the key of its identifier after it, with the verdict: the plan held all of them
        over the read, and 16 requests of one token at once then answered 429 with no stall. The
        settle of the setup token runs in the step of the change.
- [ ] A read connection of its own for the auth reads, only where `dns_auth_reads_late_total`
      shows stalls (decision 207).
- [x] The console uses the filters, the cursor and the path, and the pin of `01-console-listener.md`
      moves to a console release that has them (needs the release workflow).
      - Done on 2026-11-04: the pin `0.1.0-alpha.2` has the filters, the pages by `before` and
        the panel of the path.
- [x] Migration 12 in `state`: `queries_by_duration`, the check of its room from the count of the
      rows and the free pages of the file, and the note of a restore of an archive at version 11.
- [x] The sort in `state`: `Sort`, `Direction`, `Order` and `Reader::sorted`, the walk of the
      duration index, and the time sort oldest first. A position of another order is refused.
- [x] The read of a small range whole for a sort in `state`: a count of the index alone, and a
      read that SQLite sorts, both inside the bound of 65,536 rows.
- [x] The cursor of a sort in `api`: the `v2` text with its order and value, its parse and its
      refusals, with newest first still `v1`.
- [x] The sort in `api`: `sort` and `order` in `GET /api/queries`, the answer fields, and the
      refusal of a cursor of another sort.
- [x] The health report says the state of the query log: `opening`, `ready` or `off`, from
      `TelemetryStore::lifecycle`, in `GET /api/health` and in `tadoru health`.
- [x] A manual page of the databases, `manual/databases.md`: each store of the state root, what it
      is for, whether a backup copies it and what a restore does, its journal and sync setting, what
      a delete costs, and a table for each SQL table with its row, its reason and its retention,
      held by a test (the maintainer, 2026-11-05, decision 166).
      - What it built. The page lists `owner.sqlite`, `control.sqlite`, `serials.sqlite`,
        `record_times.sqlite`, `auth.sqlite` and `telemetry.sqlite`, and says that `leases.sqlite`
        comes with DHCP. The test `crates/state/tests/databases_page.rs` opens each store in a
        temporary state root, reads the table names from `sqlite_master`, and fails when a table has
        no row in the section of its file or the section names a table the file lacks. A new table
        needs its row on the page in the same commit.

## Testing

- **Each row once.** The property test of the cursor writes rows in a random order of `at`, with
  late rows between reads. Pages of random size in both directions give each row once. The bound of
  rows read is set low, so that walks stop at the bound as well as at `limit`.
- **A late row is found.** A row written after a newer read, with an `at` older than the last row
  that the read gave, comes in the next newer read. The old paging by `to` misses it, which is the
  control.
- **The high-water mark holds.** Two cases at the upgrade. An empty table with a watermark of 1000:
  the next rows get identifiers past 1000, and they fold. Rows 1 to 5 with a watermark of 1000: the
  repair sets the watermark to 0, and those rows fold. Today's code fails both, which is the
  control. Break: drop the step that sets the sequence, and the first case fails.
- **The prune by size does not reuse an identifier.** Rows whose largest `id` has the oldest `at`:
  the prune removes it, and the next row gets a larger `id`.
- **The identifier survives `VACUUM`.** Fill the table, prune half, run `VACUUM`, and a cursor from
  before goes on with no row twice and no row lost. This holds the contract of the SQLite page. The
  bundled SQLite keeps the rowids of an indexed table anyway, so this test cannot tell the old table
  from the new one.
- **The start does not wait.** With the open held in a test, the server answers a query.
  `GET /api/queries`, `POST /api/queries/redact` and `GET /api/stats/hourly` answer 503
  `query-log-starting` at once, and the redaction sends nothing to the queue. After an open that
  fails, the same routes answer the 503 of a log that is not running, not 500.
- **Short space stops the copy.** With the free space reported short, the copy does not start, the
  log stays off, and the database is as it was.
- **Each filter matches what it names and nothing else.** One row for each value of each column,
  and each filter alone, then two filters at once. A list of values matches any of them.
- **`failure` is the Failed of the console.** A SERVFAIL, a REFUSED, a code 23, a blocked SERVFAIL,
  an update with REFUSED, a NOERROR and an NXDOMAIN: `failure=true` matches the first three alone.
- **Migration 11 folds the names since migration 10.** A database at schema 10 that holds a row
  with `WWW.Example.COM.` and one with `www.example.com.`: after migration 11 both read
  `www.example.com.`, and a missing name stays missing. Break: leave out the `UPDATE`.
- **The fold checks its room.** With one byte less free than it needs, a log at version 10 stays
  at 10 with its names as they were, and `NoRoom` names the figures. With the room, it folds. A
  log with no name to fold is not measured. Break: let the check answer `Ok`.
- **The name filter folds the case.** `name=www.example.com` finds a query for `WWW.Example.COM`,
  and a dynamic update for `Home.Arpa` is found by `name=home.arpa`.
- **`subtree` keeps to labels.** `name=example.com&subtree=true` finds `www.example.com.` and
  `example.com.`, and not `xexample.com.` or `a\.example.com.`. `_dmarc.example.com.` is found,
  and `_` is not a wildcard: `_x.example.com` does not find `ax.example.com.`.
- **The bound holds.** With `MAX_EXAMINED` at 100 and no row that matches, the answer has no row and
  a `before` past 100 rows. A walk of `before` cursors reaches `from` and ends.
- **A bad value names the good ones.** `source=cached` is 400, and the problem lists the words.
- **The path of a forward.** Two upstreams, the first silent, the second answering: the row holds a
  `timeout` step and an `answer` step, and `upstream` is the second address.
- **A fallback is counted.** A test upstream that truncates its datagram gives one step with
  `queries` 2.
- **The path of a walk.** A walk over test servers for the root, `test.` and `example.test.` holds
  two referrals and one answer, each with its zone, and `upstream` is the last server. A hedge
  gives a `lost` step for the half that lost.
- **Nested resolutions join the path.** A forwarding route that checks DNSSEC: the chain questions
  of its chase are in the row as `chain` steps. A stub whose servers are found through forwarders:
  the address lookups are in the row as `lookup` steps.
- **The path follows `store_names`.** With names off, a recursed row and a forwarded row carry no
  `path` and no `upstream`. The redaction of `name` clears both.
- **The writer clears what the switch turned off.** A row made with names on, written after names
  went off, has no `path` and no `upstream`. A row made with clients on, written after clients went
  off, has no `client_group`.
- **The bound on the path.** A walk of 64 steps writes a path of at most 8192 bytes, with
  `left_out` above 0. A path text that does not read answers `None`, as `chain` does.
- **A viewer reads every filter and the path**, and a caller with no credential reads nothing.

## References

- `03-config-store-and-api/08-state-stores.md` - the database and what a failed open does.
- `03-config-store-and-api/11-query-log.md` - the row, the queue and the indexes.
- `03-config-store-and-api/12-privacy-levels.md` - the switches and the redaction.
- `03-config-store-and-api/13-stats.md` - the watermark that the identifier fixes.
- `05-recursive-resolver/01-iterative-resolution.md` - the walk, its hedge and its bounds.
- `02-forwarder-and-cache/01-upstream-client.md` - the attempts of the forwarding mode.
- ADR-030 - `rustix` for the calls that `std` does not expose.
- [SQLite VACUUM](https://www.sqlite.org/lang_vacuum.html) and
  [SQLite AUTOINCREMENT](https://www.sqlite.org/autoinc.html).
- [RFC 4343](https://datatracker.ietf.org/doc/html/rfc4343) - DNS case insensitivity.
