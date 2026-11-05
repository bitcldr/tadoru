# Statistics

Tracked in [#30](https://github.com/bitcldr/tadoru/issues/30).

## What

Hourly aggregates built from the query log: how many queries, how many were
blocked, how many the cache answered, the busiest clients and the most-asked
domains. Kept longer than the rows they come from, and served as endpoints a
dashboard can draw.

## Why

The query log answers questions about one client or one name. The questions
people actually open a dashboard for are about all of them at once, and
answering those from the raw rows means scanning a month of them every time
somebody refreshes a page.

Aggregates also outlive their source. The rows are pruned at 30 days, and "how
much did this network grow this year" needs something that is not pruned with
them. An hourly bucket is a few hundred bytes, so a year of them is smaller than
a day of rows.

## Spec

No RFC.

### The buckets

One row per hour per counted thing:

| Table            | Key                        | Holds                          |
| ---------------- | -------------------------- | ------------------------------ |
| `stats_hourly`   | hour                       | Totals: queries, blocked, cached, failed, the latency percentiles, and since migration 15 the devices, the sources, the failures and the transports (`10-web-console/07-hourly-stats.md`), and since migration 18 the bands of time (ADR-329) |
| `stats_kept`     | hour                       | The devices and the transports of an hour as a redaction of `client` found them |
| `stats_clients`  | hour, client               | Queries and blocked, per client |
| `stats_domains`  | hour, domain               | Queries and blocked, per domain |
| `stats_qtypes`   | hour, qtype                | Queries per record type: the 32 most frequent, and -1 for the rest (since migration 16, `10-web-console/07-hourly-stats.md`; without a rowid since migration 18) |
| `stats_rcodes`   | hour, rcode                | Queries per response code: the 16 most frequent, and -1 for the rest (without a rowid since migration 18) |
| `stats_blocked`  | hour, name                 | Blocked queries, per name: the 1000 most blocked, and `other` for the rest |
| `stats_lists_pages` | one row                 | The pages of `stats_domains`, `stats_clients` and `stats_blocked`, which each write of them counts (since migration 17, ADR-323) |

The hour is the truncated timestamp, so a bucket is addressable rather than
found by a range.

### The live hours

The folding runs every five minutes, so the newest hour has no bucket, or a short one. A read of a
range counts the clock hours that the folding has not reached from the rows, and marks each
`counting`. It writes nothing, and it counts an hour only up
to `LIVE_ROWS` (30,000 rows). `LIVE_WAIT` (1 s) is how long a read waits for the count that another
read is making; a count is not stopped by it. Past either, the bucket answers
(`10-web-console/07-hourly-stats.md`, "The current hour"). `stats_qtypes`, `stats_rcodes` and
`stats_blocked` are written by the same fold as the rest of the bucket, in its transaction, and the
live count builds the same three lists from the rows.

### What the buckets weigh, and what the folding costs

Measured at the default size, 512 MiB of rows (`99-reference/benchmarks.md`, "The live read at the
default size"):

- The count of two live hours of 30,000 rows takes 0.3 s, for `top` and for `hourly` alike, about 10 µs a row, and the old rows do
  not slow it.
- The fold of an hour of 1,000,000 rows and 100,000 names takes 11 to 16 s in one transaction.
  An hour of 20,000 rows takes 0.15 s. The fold rebuilds an hour that has a new row from all its
  rows, so a busy hour that is still current pays this again at each pass of five minutes. A thread
  of its own reads it (ADR-325): under 2000 rows a second, the writer commits every 130 to 140 ms
  as without a fold, and drops no row, where the same fold on the writer stops the commits for
  about 12 s and drops 20,000 rows. The write of one hour and the cut of the log after it take about
  55 ms, and of 24 hours of full lists about 0.44 s (`99-reference/benchmarks.md`, "The fold of a busy hour on a snapshot of its
  own").
- An hour of lists, with 1000 names, 1000 clients and 1000 blocked names, takes 217 to 307 KB
  of pages, by the length of the names. An hour of counts takes 207 bytes of data in a log with
  three record types and one code, with its bands of time (175 before them). The worst hour takes
  1,478 bytes of pages, under the 2,560 that the 60 KiB a day of ADR-320 gives it. A test writes it
  as the fold writes the current hour, 12 times, at 2000 hours: every count grows from 1 to the
  widest, the types and the codes join from one key to 32 and 16 with the largest keys, one tail
  key leaves and one joins at each pass, and the bands grow from 43 bytes to 176
  (`telemetry/budget_tests.rs`). In rowid tables, as before migration 18, the types and the codes
  took that hour to 2,842 bytes: a key that leaves leaves a hole, a key that joins takes a larger
  rowid, and each table keeps an index of its key beside it. So migration 18 copies them into
  tables without a rowid (decision 168). The fold also rewrites them in place (decision 164).
- The measure of the lists by `dbstat` reads every page of the three tables: about 0.1 s at the
  default share of 128 MiB (an estimate from the run at 552 MiB), 1.8 s at 2 GiB of lists, and from
  about 20 s to 164 s at 16 GiB, the share at the top
  of `retention_mib` (65536 MiB). So the pass reads the count of the pages of the lists in its
  place (ADR-323): under a millisecond at every size, and a cut of one pass takes about 70 ms. Where
  the count is not known, a thread of its own measures them: up to about 3 minutes at 16 GiB from
  the disk, while the writer folds (`99-reference/benchmarks.md`, "The count of the pages of the
  lists").

### Aggregation is a job, not a trigger

A task runs every five minutes and folds the rows since the last watermark into
buckets. It is idempotent: running it twice over one range produces the same
buckets, because it writes with an upsert keyed by the bucket.

Each hour with a new row is rebuilt from the rows of that hour, rather than added
to. Adding makes a second pass over one range count everything twice. The percentiles
are not something two passes can add up anyway. The cost is reading the
current hour again on every pass, which for the networks this server is for is
thousands of rows. A histogram per bucket makes it incremental, at the price of
percentiles that are approximate. Exactness comes first here. This paragraph names the other way, for
whoever finds the cost too high. Since ADR-329, a bucket also counts its questions in bands of time,
beside its exact percentiles, so a range of hours has figures of its own ("The bands of time"
below). The fold still rebuilds each hour from its rows, and the percentiles of an hour stay exact.

Not a trigger on insert, for the reason `11-query-log.md` gives about pruning:
an insert on the query path must be one insert.

The watermark is stored, so a restart resumes rather than rebuilding. It follows
**insertion** order rather than the row's own time. Rows are written in the order the
answers finished. A row's time is when its query arrived. So a slow query is written
after rows with a later time, and a watermark on the time skipped that row for ever.
Found by review.

The watermark names the `id` of a row of `queries`, though its column keeps the name
`folded_rowid`. Before migration 10, it named a rowid, and SQLite gave a rowid again after a prune
that removed the largest one: the next rows took rowids at or below the watermark, and no pass read
them. Migration 10 gave the table `id INTEGER PRIMARY KEY AUTOINCREMENT`, which never gives an
identifier twice, and set its sequence above the watermark. Where the watermark was past every row
of a table that had rows, the migration set it to 0, so the next passes rebuild every hour
(`10-web-console/06-query-log.md`).

A pass reads the rows past the watermark in the order they were written, and the hours of those
rows, up to 24 hours. The 25th hour ends the pass just before its first row, so the watermark never
passes a row whose hour the pass did not rebuild. A pass that took its 24 hours by time could move
the watermark past a question of a later hour, where an update row was written late into an early
hour. Found by review.

A pass rebuilds a day of hours at most, and a pass that reaches that bound is
followed by another at once. One transaction over a month of hours is a stall the query path pays
for in dropped rows.

A thread of its own reads each pass, on a read snapshot of its own connection, and the writer
writes what it read in one transaction (ADR-325). So the writer goes on writing rows while the
thread reads a busy hour, and stops only for the write. The watermark moves to the last row of the
snapshot. A pass that a redaction, a purge, a fold of the writer or a change of the privacy
switches overtakes is dropped, and the next pass starts at once. `fold_now` and the fold inside a
redaction of `client` still run on the writer.

The snapshot holds the write-ahead log. So the writer cancels the pass at a redaction, a purge or a
fold of its own, and the thread ends within one statement. No other pass starts until it has
ended, and none while the scrub of a redaction is owed, for a minute at most, so the scrub ends
first. The writer that stops waits 5 seconds for it.

The prune by size counts the log too, and its own deletes grow the log that the snapshot holds. So
while a pass holds its snapshot, the prune does not count the growth of the log since the start of
the pass, up to an allowance of a sixteenth of `retention_mib` (16 MiB at least): the file can be
over its size by that much, and no row gives way to the log of the pass. The writer cancels a pass
whose log grew past the allowance, or that read for 10 minutes, before each prune, and the next pass
waits its interval. A prune that still meets growth past the allowance counts only the excess that
it found at its start, never the log of its own deletes, and a cancelled pass that still ends counts
none of its log. Once a thread ends, the writer cuts the log. A fold of the writer counts as the
pass that is due. No page moves for a cut of the lists while a pass holds the log. At the default
size, the passes of a busy hour pass the allowance late in the hour above a sustained rate of about
1,800 queries a second, by an estimate from the measure on one machine that counts the log of the
inserts alone. At that rate the file fills within the hour, and the prune removes old rows at the
same rate, so the rate is lower, down to about 900. The log warns when the passes of one watermark
are cancelled three times in a row.

### The top lists are bounded per bucket

`stats_domains` keeps the top 1000 domains of each hour and one `other` row
carrying the rest. A network asking for a hundred thousand distinct names in an
hour otherwise produces a hundred thousand rows an hour, which is the query log
again with extra steps.

The `other` row is what keeps the totals correct. Without it the top list sums
to less than the total and every percentage on the dashboard is wrong.

It counts the rows with no key as well, which are the ones whose name or client was
not stored. A row that carries no name cannot be attributed to one. Leaving it
out of the remainder as well puts the totals wrong again.

A key of `stats_domains` is the name in lower case, because the rows of `queries` hold it so.
An hour that a build before the fold of `write_batch` folded keeps a key in each case a client sent. So the read of
a range sums the keys by `lower(name)`, and one name is one entry of the list. The cut of 1000
keys of such an hour still ran per case, so a name split across cases there can count short.

An answer with a limit of its own carries its own remainder. A caller asking for the
top ten otherwise gets ten rows that sum to less than the total. Both found by
review.

### Retention: buckets outlive rows

| Data                     | Kept                                              |
| ------------------------ | ------------------------------------------------- |
| Query log rows           | 30 days                                           |
| Hourly buckets           | 1826 days (five years)                            |
| The lists of each hour   | 1826 days, in a quarter of the size of the log    |

The buckets were kept for 400 days, so a year-on-year comparison had both ends. ADR-320 keeps
them for five years, `Retention::stats_max_age`, because an operator asks about years of them
("how much did this network grow"), and the counts of an hour are small, about 2.5 KiB at most.

The lists of an hour are its busiest names, its busiest clients and its most blocked names. They
can hold about 200 KiB an hour, so a year of them is larger than the log. They take a quarter of
the size limit of the log at most, and past it the lists of the
oldest hours go, from the three tables in one transaction. The rows give way by size only after a
measure has found the lists within their share, or after the measure or the cut failed, because
the size protects the machine. The bucket of an hour whose lists went, and its types and codes, stay, so an old range keeps its
counts and loses its names. `names_since` of both top lists says how far back the names reach
(`10-web-console/07-hourly-stats.md`, "How far back the names reach"). The rows keep at least half
of the size, because they are what an operator reads to find out why a name failed (ADR-320, `10-web-console/07-hourly-stats.md`).

Each write of a list counts the pages that it takes and gives back, in `stats_lists_pages`, so the
size of the lists can be known without `dbstat`. A page that keeps one row stays, so the count is of
pages, as `dbstat` counts them. Inside a transaction of the writer, `page_count` less
`freelist_count` less the pointer-map pages and the lock-byte page is the pages of every b-tree of
the file, and both pragmas read only the header. A statement that writes one list table changes
the pages of its own two trees alone. So each write of a list adds the change of that number to the
count, in its transaction, and a rollback or a crash takes the count back with the write. The
writers are the fold, the fold of an hour with no question, a purge, the prune by age and the cut.
The pointer-map pages come every `usable / 5 + 1` pages, where the usable size is the page size less
the bytes that the header reserves at the end of each page. A `VACUUM` repacks the trees, so the
prune forgets the count before one, and again when it returns. The count is not known after the
migration that adds it, and it still sums the changes then, so a measure can add what it lacks.
`epoch` moves at each forget. A count that a write takes below zero lost a change, and is
forgotten. A count that lost a change the other way stays too high, and nothing in a running
server finds it: the tests do, by comparing the count with `dbstat` after every write, and every test of the step checks it
(`telemetry/pages.rs`).

The step of the lists in each pass reads the count. Where it is not known, `dbstat` measures the
lists and sets it (ADR-323, `telemetry/recount.rs`). Where the file holds at most 128 MiB of data,
the lists are part of it and the writer measures them: about 0.1 s from the cache of the system,
and about 1.5 s from the disk (552 MiB took 6.2 s from the disk). In a larger file a thread of its
own measures them, on a read snapshot that reads the count too, and the writer goes on writing. The
writes add their pages to the count meanwhile, so the writer adds to it the difference that the
thread found at its snapshot. A measure of an older epoch is not taken: the next pass starts
another. Until the count is known, the rows give way by age and not by size, as before any
measure, and the pass comes at its minute and when the thread ends. A thread that fails is a failed
measure: the rows give way by size, and it starts again a minute later (decision 123). The
snapshot holds the write-ahead log for its time, and the log counts against the size. The writer
that stops cancels the thread, which ends before its next tree or within 1024 pages.

The cut takes the oldest hour, then the next, and counts the pages that each gives back, until the
lists are within their share or `PRUNE_ROWS` rows of the three tables went. It takes one hour at
least, and its last hour can pass that budget by its own rows.

One answer of `GET /api/stats/hourly` holds 744 hours at most, so a year is read in parts, each starting at the start of the hour after the hour of the last `to`
(`10-web-console/07-hourly-stats.md`, "`GET /api/stats/hourly`, whole").

### The percentile is the nearest rank

The 50th percentile of a bucket is the smallest value that at least half the queries
are at or below. Four queries make the second one the median. The first version took
the position one place further along, so two queries reported the slower one as the
median. Found by review.

### Latency is percentiles, not an average

The 50th, 95th and 99th, computed per bucket. An average latency hides exactly
the thing an operator is looking for: a small number of very slow answers is
what a person notices, and it barely moves a mean.

### The bands of time

The exact percentiles of two hours do not add, so they give no figure for a range of hours. So each
bucket also keeps how many of its questions were answered in each of 42 bands of time (ADR-329,
`telemetry/bands.rs`):

| Band     | Holds                                                         |
| -------- | ------------------------------------------------------------- |
| 0        | Under 100 µs, a 0 included                                    |
| 1 to 40  | From one edge to the next, eight a decade, from 100 µs to 10 s |
| 41       | 10 s and more                                                 |

The edges of each decade are 1.00, 1.33, 1.78, 2.37, 3.16, 4.22, 5.62 and 7.50 times its start, in
whole microseconds. A band holds its lower edge and not its upper one, and two finite edges next to
each other differ by at most 34 %. The questions are those of the exact percentiles: every
question of the hour, a blocked one included, and no update. An hour with a negative time, which
only a damaged or edited file holds, keeps no bands: its exact percentiles sort such a time first
and answer its size, so no band would hold the figure that they give.

The fold counts the bands in one walk of the times of the hour, in the snapshot that counts it,
and keeps them only where they sum to its `queries`. One sum below each edge in the statement that
counts the hour cost far more (`99-reference/benchmarks.md`, "The bands of time in the fold"). It
writes them in the upsert of the bucket, in the
transaction of the publication with the watermark (ADR-325). A redaction clears no time, and the
bands name no machine and no name, so no switch covers them and a redaction keeps them. The prune
and the clear of an hour of updates take them with the row. An hour of 2^31 questions or more,
596,000 a second for a whole hour, keeps none.

They are one blob of `stats_hourly.bands`, version 1: the byte 1, then one unsigned LEB128 count
for each band, band 0 first, with every 0 at the end left out. A blob holds 176 bytes at most and
about 40 in a typical hour. The decoder takes only what the encoder writes: a blob of another
version, of more than 42 counts, with a count that is cut short, longer than its shortest form or
of 2^31 or more, or with a 0 at its end, is no bands, and the hour has none. The fuzz target
`bands_decode` holds the two to each other. A bucket of a build before migration 18 has no bands
until a new row lands in its hour, and nothing fills it in from the rows that are still kept.
Columns, one a band, did not fit the budget of the counts of an hour: 42 of them took 2,542 bytes
an hour in the worst case, written once (`99-reference/benchmarks.md`, "The counts of the worst
hour").

A read of a range, `Reader::latency`, adds the bands of the hours that start in the range, in one
snapshot with the clock hours that the live read counts from their rows, from the same count as
`hourly`. For each of the 50th, 95th and 99th, it takes the nearest rank of the sum, the rule of an
hour, and answers the first band whose count up to it reaches that rank. The counts of the bands
below it are under the rank, so the exact percentile of the same answers is inside that band, and
nothing is rounded. A bucket whose blob does not read, or whose bands do not sum to its questions,
counts in `queries` and not in `answers`. `since` is the oldest hour with bands, and a later hour
can have none: a late row rebuilds an old hour, and the hour after it keeps none. A range has no
bound of hours, because its answer has one size.

### Prometheus is not this

`/metrics` reports what is happening now: counters and gauges, scraped every few
seconds, held in memory. These aggregates are what happened, on disk, queried by
range.

The two are not alternatives and neither replaces the other. The metrics have no
history and the aggregates have no immediacy.

## Design

Crate: `state` for the tables and the job, `api` for the endpoints.

```rust
impl TelemetryStore {
    /// Fold rows since the watermark into buckets. Idempotent.
    pub fn aggregate(&self, until: Timestamp) -> Result<Folded, StoreError>;

    pub fn hourly(&self, from: Timestamp, to: Timestamp)
        -> Result<Vec<HourlyBucket>, StoreError>;
    pub fn top_domains(&self, from: Timestamp, to: Timestamp, limit: usize)
        -> Result<Vec<Ranked>, StoreError>;
    /// The band of each percentile of a range, from the bands of time (ADR-329).
    pub fn latency(&self, from: Timestamp, to: Timestamp) -> Result<Latency, StoreError>;
}
```

`aggregate` runs on the writer task, because it writes. The queries run on the
read-only connection.

### The endpoints answer a range, not a page

`GET /api/stats/hourly?from=&to=` and `/stats/top?kind=domains&from=&to=`.
A dashboard asks for a window and draws it; there is no cursor, because the
answer to a window is bounded by the window.

### What a dashboard needs, and what it does not get

Totals, the three percentiles, and the top lists. Not a live stream: a dashboard
that wants live numbers scrapes `/metrics`, and adding a socket here would be a
second way to do a thing that already works.

## Tasks

- [x] `stats_hourly`, `stats_clients`, `stats_domains`, and the watermark.
- [x] The aggregation job, every five minutes, idempotent, resuming from the
      watermark. It rebuilds each hour that has a new row, rather than adding to a
      bucket. That is what makes running it twice write the same thing.
- [x] Top 1000 per bucket, with an `other` row carrying the remainder.
- [x] Latency percentiles per bucket: 50th, 95th, 99th.
- [x] Retention: 400 days for buckets, on the same timer as the row pruning. Five years since
      `10-web-console/07-hourly-stats.md` (ADR-320).
- [x] Skip the client and domain aggregates when `12-privacy-levels.md` says the
      value is not stored.
- [x] `GET /stats/hourly` and `GET /stats/top`.
- [x] Aggregate on the writer thread, through the same queue a row goes through,
      so that thread stays the only writer. Query on the read-only connection.

## Testing

- **Running the job twice produces the same buckets.** This is the idempotence
  that lets it resume after a crash.
- **A viewer reads the stats and a stranger does not**, and a server with no query
  log says so rather than answering an empty list.
- **A restart resumes from the watermark**, and does not rebuild.
- **The `other` row makes the totals add up.** Feed 2000 distinct domains into
  one hour and assert the top list plus `other` equals the bucket total.
- **Percentiles are right** against a known distribution, including the case
  where one bucket holds one query.
- **Buckets outlive rows.** Prune the rows and assert the buckets are still
  answerable.
- **With names not stored, no domain aggregate is built**, rather than one built
  from older rows. A list built before the setting changed stays until a purge, the
  same way the rows do.
- **A row written late is still folded**, which is what the watermark on insertion
  order is for.
- **Two rows give the smaller value as the median**, which is the nearest-rank
  convention.
- **A limited answer carries its own remainder**, so the totals add up whatever the
  caller asked for.
- **A purge drops the lists as well as the column**, and leaves the other column's
  list alone.
- **A rebuild drops a key that has left the rows**, rather than leaving it at its
  old count for ever.
- **A range query over a year** answers from buckets and does not touch the rows
  table.

## References

- `11-query-log.md` - the rows these are folded from.
- `12-privacy-levels.md` - what is not aggregated.
- `08-state-stores.md` - the two connections and which task writes.
- `01-wire-format-and-transports/09-observability-skeleton.md` - the metrics
  these do not replace.
