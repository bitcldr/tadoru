# The Query Log

Tracked in [#28](https://github.com/bitcldr/tadoru/issues/28).

## What

A row in `telemetry.sqlite` for every query answered: when, which client, what
was asked, what was answered, how long it took, whether the cache had it, and,
in phase 04, why it was blocked. Written in batches from a bounded queue, kept
for a configured age and size.

## Why

"Why did that not resolve" is the question an operator asks, and it has no
answer without a record. Logs of the free-text kind do not answer it either: the
question is a range query over a client and a time, and text has to be parsed to
be one.

The blocking decision is the part that makes this worth more than a debugging
aid. A person told a site is blocked wants to know which list blocked it, and a
row that records the group, the list and the rule turns that from an
investigation into a lookup.

The cost has to be bounded in three directions at once, which is what most of
this file is about: the queue in memory, the writes per second, and the bytes on
disk.

## Spec

No RFC. What is recorded is chosen so a question has one answer.

### The row

| Column        | Holds                                                |
| ------------- | ---------------------------------------------------- |
| `id`          | The identifier of the row, which no other row ever gets, from phase 10 |
| `at`          | When the query arrived, in milliseconds since epoch   |
| `client`      | The address, subject to `12-privacy-levels.md`        |
| `client_name` | The client this query is, subject to the same          |
| `name`        | The question's name in lower case, subject to the same |
| `qtype`       | The question's type                                   |
| `rcode`       | The response code sent                                |
| `answers`     | How many records were in the answer                   |
| `elapsed_us`  | How long this server took to answer, in microseconds  |
| `source`      | Cache, forwarded, local, or blocked                   |
| `upstream`    | Which upstream answered, when one did, subject to the same as `name` |
| `dnssec`      | The validation state, from phase 07                   |
| `block_group` | Which client group's policy applied                   |
| `block_origin`| Which kind of rule matched                            |
| `block_list`  | Which list matched                                    |
| `block_rule`  | Which rule in it                                      |
| `block_name`  | The name that matched, when it is not the one asked   |
| `chain`       | The alias chain the answer followed, as JSON          |
| `extended_errors` | The Extended DNS Error codes sent, from phase 07  |
| `kind`        | `query`, or `update` for a dynamic update, from phase 09 |
| `client_group` | The group of the client, by its name, subject to the same as `client`, from phase 10 |
| `path`        | The exchanges with servers that made the answer, as JSON, subject to the same as `name`, from phase 10 |
| `transport`   | The transport the query came over: `udp`, `tcp`, `tls`, `https` or `quic`, subject to the same as `client`, from phase 10, and `h3` for DNS over HTTPS on HTTP/3 from 11.05 task 21, which rows before it name `https` |
| `authoritative` | 1 where the response the client got has the AA bit, 0 where it has not, from phase 10 |

`elapsed_us` runs from the moment the transport handed the query over to the
moment the answer was written. That is what this server can see. The time on
the wire either side of that is not in it, and the same boundary is where the
latency metric is taken. Review asked for the column to say so rather than to
claim the whole of what the client waited.

`id` is `INTEGER PRIMARY KEY AUTOINCREMENT`, so it is the rowid itself, and SQLite never gives it
twice, also after a prune that removed every row. Migration 10 copied the table to add it, with
each old row under its old rowid and its `name` in lower case. `write_batch` folds the `name` of
every row it writes the same way: the ASCII letters alone (RFC 4343), as SQLite `lower` does. A row
that a build between migration 10 and that fold wrote keeps its case until migration 11 folds it
in place (`10-web-console/06-query-log.md`, "Names in lower case"). The folding of `13-stats.md`
and the cursor of `10-web-console/06-query-log.md` stand on it. Migration 11 first checks the
room that the fold needs, from the rows whose name is not in lower case, and refuses with `NoRoom`
where it is not there. A log with no such row is not measured.

`client_group` names the group whose policy the client ran under, for every query, where
`block_group` names it for a blocked query alone. Migration 11 added it, so a row from before has
none. It holds the name of the group, as `client_name` holds the name of the client, so a row
keeps a group that was renamed or removed later.

`path` holds each exchange that forwarding or recursion had with a server for the query: the
server, the zone and the name asked, the reply, the queries sent, the time and the purpose
(`10-web-console/06-query-log.md`, "The path of an answer"). Migration 13 added it, so a row from
before has none, and a query that no resolution answered has none either. It is JSON in the manner
of `chain`, cut at `MAX_PATH_TEXT`, 8192 bytes, by dropping steps from the end and counting them.
A text past that, which only a bug writes, is left out whole, because a cut text does not parse.
The bound of a row grows from about 10 to about 18 kilobytes, so a full queue of 4096 such rows
holds about 75 megabytes at worst. An ordinary row stays near 200 bytes, and one with a path of a
few steps near one kilobyte.

`transport` and `authoritative` feed the counts of an hour by transport and of the answers from a
zone of this server (`10-web-console/07-hourly-stats.md`). Migration 14 added both, so a row from
before has neither. `row_for` writes the label of `Transport` and the AA bit of the response that
the client got, a failure that replaced the answer included. A query on `doh.sock` is `https`. An
alias in a zone to a name outside it keeps the AA bit of the zone, with the source `forwarded` or
`recursed`, so the hourly counts read the source to tell it from a zone answer. An update writes
its transport and 0, because no answer to an update carries the bit. The transport follows
`store_clients`, as `via` does, because on a network with one client of DNS over HTTPS it names
that machine, and the redaction of `client` clears it. The maintainer chose this on 2026-11-02. The
AA bit follows neither switch. A word in `transport` that this build does not know makes the row
unreadable, as an unknown `source` does.

The last five are empty until phase 04 and the columns exist now. Adding a
column later is a migration; having the shape right from the start is free.

Phase 04 adds two more, `policy` and `block_origin`, one migration each.
`block_origin` says which kind of rule blocked the query
(`04-blocking-and-first-deploy/06-client-groups.md`). It holds `source`, `baseline`, `group`, or
a word a later feature adds. `block_list` alone cannot say it. A source id is any name an
operator picks, so a source called `baseline` collides with the word for an operator's own entry.
The column is empty for a query nothing blocked, and empty in every row an older build wrote.

Phase 07 adds `extended_errors`, migration 7: the Extended DNS Error codes the client received, as
numbers in wire order, separated by commas (`07-dnssec-validation/06-extended-dns-errors.md`). The
text of each code is not stored, so neither privacy switch covers the column. The column is
nullable: an older row holds nothing, because the builds just before it sent codes and did not
record them.

Phase 08 adds `via`, migration 8: the peer that relayed the query, where a PROXY header or a trusted
HTTP header named the client in `client` (`08-encrypted-transports/07-proxy-protocol.md`).
`store_clients` covers it as it covers `client`. It is empty for a query that came from its client,
and in every row an older build wrote.

Phase 09 adds `kind`, migration 9: `query` for a question, `update` for a dynamic update
(`09-authoritative-zones/05-dynamic-updates.md`). The default is `query`, because every row an older
build wrote is one. An update names the zone of its zone section in `name`, with `qtype` 6 and the
code of its answer, and an update that did not read has no name. `source` is `local`, and `policy`
is `applied`, which means nothing for an update. A kind this build does not know is refused as an
unknown `source` is, and a new kind comes with a migration of its own, so that an older build
refuses the file at open. Neither privacy switch covers the column. Updates stay out of the
statistics: an hour that holds updates alone has no bucket and no top list, and the fold still reads
that hour, so the watermark moves past it.

The row of an update is written once, even where its query goes while the update waits: a TCP
connection that closes, a DoH request that is cancelled, or a drain at shutdown. The end that ends
last writes it, with the code that the applier gave, or SERVFAIL where the applier dropped the
update. A query that the rate limit stops writes no row, and an update is no exception.

`policy` holds `applied`, `bypassed`, `disabled` or
`group-off`.
This file did not foresee that one. It says why a query was **not** blocked, and
empty block columns cannot tell a bypassed client from a query no rule matched
(`04-blocking-and-first-deploy/04-blocking-responses.md`). It arrives as an
append-only migration, which is what this store does for a schema change.

`block_name` and `chain` are what review found missing. A blocked answer is
often blocked because of a name further along a CNAME chain, which is the
cloaking that phase 04 exists to catch, and "why was this blocked" is
unanswerable without knowing which link matched. The chain is stored as JSON
rather than as its own table: it is read whole, it is never joined against, and
a normalized table would be a row per hop on the highest-volume writer in the
server.

`source` is one column and not several booleans, because a query has exactly one
of those outcomes and a boolean pair can express states that cannot happen.

### The queue is bounded, and a full queue drops

Ingestion is a channel with a fixed depth. When it is full, the query path drops
the row and increments a counter. It does not wait.

That is the important sentence in this file. A query log that applies back
pressure to the query path has turned a full disk into a DNS outage, which is
exactly backwards: the log exists to explain the server, not to stop it.

The dropped counter is what keeps that honest. A log with gaps and no way to
know is worse than one that says how many rows it lost.

### What that costs the phase's promise

The phase's exit criterion says the query log answers "everything client X asked
between two timestamps". With a lossy queue and with `12-privacy-levels.md` able
to remove the client, that promise cannot be kept as written, and review was
right to call it out.

So it is restated rather than quietly broken. The log answers **every query it
recorded**, and it says how many it did not: the dropped counter is part of the
answer, not a footnote to it. An interval with drops is reported as incomplete,
with the count.

That is the right trade for a home DNS server, and it is not the right trade for
an audit log. If one is ever needed, it is a different feature with a different
name and a durable queue, not a setting on this one, because a setting would
make the query path's behaviour depend on a value nobody reads at the time.

### Writes are batched

The writer wakes on a full batch of 256 rows or after 500 milliseconds,
whichever comes first, and writes the batch in one transaction. A transaction
per query would be one flush per query.

The 500 milliseconds bounds how long a **written** batch waits, which is why
`08-state-stores.md` gives this database `synchronous=NORMAL`: half a second of a
query log is not worth what durability costs.

It does not bound what a crash loses. A writer that is behind has rows in the
queue as well, and those are as old as the queue is deep. What bounds the loss is
the queue's depth and the writer keeping up with it, and the drop counter is what
says when it does not.

### Retention runs on both age and size

An age limit, `retention_days`, 30 days by default, and a size limit, `retention_mib`, 512
megabytes by default.
Whichever is reached first prunes, oldest rows first within each table. The size
covers the hourly statistics too, and the lists of the hours give way to their
quarter of it before the rows give way by size (`13-stats.md`). The gap
records are pruned after the queries, not beside them: they are two tables with
two clocks, and removing recent gaps while old queries stay leaves an interval
that has a hole in it looking complete.

Age alone is not a bound: a busy network fills a disk in a week. Size alone
loses the ability to answer "what happened last month" on a quiet one. Both are
needed, and the size limit is the one that protects the machine.

Pruning is a periodic job, not a trigger on insert. Deleting rows inside the
ingestion transaction would put the pruning cost on the query path.

A pass reads the limits once and keeps them for all its steps, so a change in the
middle of it reaches the next pass. No pass runs before the first generation gives
its limits. The store opens before the configuration is read, with limits that
stand in for it, and a prune with those could delete rows that a longer configured
`retention_days` keeps. A pass that finds no row left to remove while the file is
still over its size waits its minute, rather than running again at once, and the
log says so once (`10-web-console/07-hourly-stats.md`, plan pass RET-P-001 and
RET-P-002).

### The indexes are the ones the questions need

By time, by client and time, and by name and time. Those are the three shapes of
the question people ask, and each one without its index is a table scan.

Every index is also a cost on every insert, which is why there are three and not
one per column. A fourth, `queries_by_duration`, came with the sort by time taken
(`10-web-console/06-query-log.md`, "The index of the sort by time taken").

## Design

Crate: `state` for `TelemetryStore`, `pipeline` for the point the row is made.

```rust
/// What the query path sends. Owned, because it outlives the query.
pub struct QueryRow { /* the columns above */ }

/// The bounded handle the query path holds.
#[derive(Clone)]
pub struct QueryLog {
    tx: mpsc::Sender<QueryRow>,
}

impl QueryLog {
    /// Never waits. A full queue drops the row and counts it.
    pub fn record(&self, row: QueryRow);
}
```

`record` takes `&self` and does not block, so it can be called from the answer
path without changing anything about how that path is written.

### The writer is one task

It owns the write connection, batches, writes, and prunes on its own timer.
Nothing else writes this database, which is the rule `08-state-stores.md` sets
and the reason a long dashboard read cannot collide with ingestion.

### Reads use the other connection

`09-http-api.md` queries through the read-only connection on a blocking thread.
A month of history is a slow query and it must not stall the writer.

### What the row costs

About 200 bytes with a name of ordinary length. At a thousand queries a second,
sustained, that is 17 gigabytes a day, which the size limit prunes long before
it arrives. The number is here because it is the one that decides the default.

## Tasks

- [x] `telemetry.sqlite` schema: the table above, and the three indexes.
- [x] `QueryRow` and `QueryLog`, with a bounded channel.
- [x] `record` never waits; a full queue drops and counts. The counting is
      lock-free. The first version took a mutex on the hottest path in the server,
      and a lock there is one every worker can wait behind. Found by review.
- [x] The writer thread: batch of 256 or 500 milliseconds, one transaction. A
      thread rather than a task, for the reason in `08-state-stores.md`. A shutdown
      writes what is on the queue in batches until it is empty, rather than one
      batch: the first version lost the rest of a full queue at every stop. Found
      by review.
- [x] Retention by age and by size, on a timer, oldest first, bounded per pass.
- [x] Metrics: rows written, rows dropped, and the database size. Queue depth
      needs a gauge the sender can read, and `std::sync::mpsc` does not offer
      one; the drop counter is what says the queue was full.
- [x] Record which intervals had drops, so a range query can say it is
      incomplete rather than looking complete. As an interval, because the writer
      notices a drop after it happened.
- [x] Call `record` from the pipeline, after the answer is sent. A query this
      server drops produces no row: there is no client waiting to account for.
- [x] The `upstream` column. A forwarded row fills it: the server of the last
      step of the path of the answer that a server replied to, under `store_names`,
      cleared by the redaction of `name` (`10-web-console/06-query-log.md`, "The path
      of an answer"). A recursed row names the server whose reply ended the walk.
      `manual/query-log.md` and the schema say which rows have it.
- [x] The blocking columns, empty until phase 04, including the matched name
      and the alias chain that phase needs.
- [x] `GET /api/queries` with a time range, a client filter and paging. A
      thousand rows at most in one answer. A month of a busy server is millions of
      rows, and a caller must not be able to ask for all of them at once.
- [x] `retention_days` in `server.toml`, read by the writer from an atomic so a
      change applies from the next pruning pass rather than at the next start.

## Testing

- **Every answered query becomes a row**, and a packet this server drops becomes
  none. A row is written when the answer is written into the buffer, so an answer
  the transport then fails to send still has a row. That is the boundary the
  pipeline can see, and `elapsed_us` is measured at the same one. The sources a phase can produce are what it checks: `local` and `cache`
  and `forwarded` today, and `blocked` with phase 04.
- **The endpoint answers a range**, filters by client, pages, and refuses a range
  that holds nothing and a client that is not an address.
- **A log that is not running says so**, rather than answering an empty list.
- **A full queue drops rather than waits.** Fill it, and assert the query path's
  latency is unchanged and the dropped counter moved.
- **A batch is one transaction.** Assert the write count rather than the row
  count.
- **Every text column is cut to the bound before the row joins the queue.** The bound
  is what makes a full queue bound memory, so one row of over-long strings names every
  column at once. A column added without a cut is a column a caller can fill the queue
  with.
- **A shutdown writes the whole queue**, not one batch of it.
- **Rows written in one millisecond have an order**, so a caller paging through a
  range sees each of them once.
- **The row carries the arrival moment**, and not the moment the answer was
  finished. A slow query is what proves it.
- **A change to the privacy switches applies to the next query**, with no restart,
  and each switch is tested on its own.
- **Retention by size prunes oldest first**, and by age likewise.
- **The range query answers everything recorded for one client between two
  timestamps**, using the index rather than a scan, and reports the interval as
  incomplete when rows were dropped in it.
- **A long read does not stall ingestion.** Run one while writing and assert the
  write rate.
- **A broken database disables the log** and leaves the server answering, which
  `08-state-stores.md` requires.

## References

- `08-state-stores.md` - the database, its durability, and its two connections.
- `12-privacy-levels.md` - what is redacted before a row is written.
- `13-stats.md` - what is aggregated from these rows.
- `09-http-api.md` - how the range query is asked.
