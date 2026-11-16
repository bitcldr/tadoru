# Hourly Stats

Tracked in [#362](https://github.com/bitcldr/tadoru/issues/362).

## What

The statistics routes gain what the overview of the console waits for:

- `GET /api/stats/top-blocked`: the names that were blocked most, across a range, with a flag that
  says whether the list is exact.
- Each hour of `GET /api/stats/hourly` gains the count of active devices, the queries by record
  type, by response code, by transport and by source, and an exact count of failed answers.
- `GET /api/stats/hourly`, `GET /api/stats/top` and `GET /api/stats/top-blocked` count the hour
  that is going on, and an hour that the folding has not reached yet, from the rows.

Each row of the query log gains the transport that the query came over, and whether the answer was
authoritative. The counts by transport and by source need them.

This file covers the console requests D7, D8 and D9 of `docs/99-reference/admin-portal-gaps.md`,
the count by transport, the count by source, and the current hour. It closes D11 too: a stale
answer gets a count of its own.

## Why

The overview of the console keeps five panels waiting (console ADR-013): the top blocked names,
the active devices, the record types, the transports, and three parts of "How answered":
authoritative, resolved and forwarded. Each one needs a number that the hourly buckets do not hold.

- `/api/stats/top` ranks names by their queries. Each hour keeps its 1000 busiest names, so a
  blocked name outside them is in `other`, and no later list finds it (gap D7).
- `stats_clients` counts addresses, and the API has no count of the devices of an hour (gap D8).
- The API has no split by record type. Of the response codes, it counts SERVFAIL alone, as
  `failed` (gap D9). The console calls every code other than NOERROR and NXDOMAIN a failure, and no
  count holds that.
- No row holds the transport, so nothing counts queries over DNS over TLS or DNS over HTTPS.
- `cached` counts `cache`, and `blocked` counts `blocked`. Forwarded, recursed, stale and
  synthesized answers have no count of their own. A stale answer counts in `queries` alone (gap
  D11).
- `source = 'local'` is not "authoritative". `Answer::code` in `pipeline` writes `Source::Local`
  for every answer that the server writes itself, such as a REFUSED or a SERVFAIL, and the row
  keeps no sign of the AA bit.

The folding runs every five minutes (`AGGREGATE_EVERY`). So the newest hour of a bucket is up to
five minutes behind the query log (gap D1). An overview opened after a start shows "No queries in
this range" while the query log shows rows. The console notes this in its phase 02.

## Spec

No RFC. The record types and the response codes are the numbers of the
[IANA DNS parameters](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml)
registry. The names are the names that `dns-proto` writes, and `TYPE65280` or `RCODE23` for a
number with no name.

An answer is authoritative where its AA bit is set
([RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 4.1.1): the server answered from
a zone that it holds.

The transports are the five of `tadoru_core::Transport`:

| Word    | Transport                                                                  |
| ------- | -------------------------------------------------------------------------- |
| `udp`   | DNS over UDP                                                               |
| `tcp`   | DNS over TCP                                                               |
| `tls`   | DNS over TLS ([RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858))   |
| `https` | DNS over HTTPS ([RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484)) |
| `quic`  | DNS over QUIC ([RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250))  |

## Design

Crates: `state` for the columns, the tables, the folding and the reads. `pipeline` for the two new
facts of a row. `api` for the fields and the route.

The migration numbers below follow the three of `06-query-log.md`. When its task lands, each one
takes the next free number. This file changes types of the OpenAPI document. `info.version` moves
once for the phase, at the last task of the phase that changes a type.

### Two new facts of a row

Migration 14 adds two columns to `queries`:

- `transport TEXT`: `row_for` writes `ctx.transport.label()`, and `update::row` writes the transport
  of the update. A query on `doh.sock` is `https`, the transport that it came over.
- `authoritative INTEGER`: 1 where the response that the client got has the AA bit, and 0 where it
  has not. `row_for` reads it from the response it is given. An update writes 0.

The AA bit names a protocol fact, and neither a machine nor a name, so neither privacy switch covers
it. The transport follows `store_clients`, as the address does: on a network with one client of DNS
over HTTPS, `https` names that machine. So a row written with the switch off has no transport, and a
redaction of `client` clears it. The maintainer chose this on 2026-11-02. A row of an older build
has neither. `Query` of `GET /api/queries` gains `transport` and
`authoritative`, absent for such a row.

### The new counts of an hour

Migration 15 adds these columns to `stats_hourly`, each nullable:

| Column                               | Counts the questions of the hour                     |
| ------------------------------------ | ---------------------------------------------------- |
| `devices`                            | The distinct devices that asked                      |
| `authoritative`                      | `source = 'local'` and `authoritative = 1`           |
| `forwarded`                          | `source = 'forwarded'`                               |
| `recursed`                           | `source = 'recursed'`                                |
| `local`                              | `source = 'local'`: any answer that the server wrote |
| `stale`                              | `source = 'stale'`                                   |
| `synthesized`                        | `source = 'synthesized'`                             |
| `failures`                           | Not blocked, with `rcode NOT IN (0, 3)`              |
| `udp`, `tcp`, `tls`, `https`, `quic` | `transport` of each kind                             |
| `h3`                                 | `transport = 'h3'`, since migration 19 (11.05 task 21); NULL for a bucket folded before it, read as 0 |

`authoritative`, `recursed` and `forwarded` are the three parts of "How answered" that the console
names: authoritative, resolved and forwarded. `local` stays, because it is a source of the log, and
it counts every answer that the server wrote, those from a zone included. The parts are disjoint by
source: an alias in a zone of this server to a name outside it has the AA bit, and an upstream
finished it, so it counts in `forwarded` or `recursed` alone. So `authoritative` is at most `local`,
and `local - authoritative` is the rest of the answers that the server wrote. The maintainer chose
this on 2026-11-02. The row keeps the real AA bit.

`failures` is the predicate of `failure=true` in `06-query-log.md`, so the count of an hour and the
rows that the filter finds agree. `failed` keeps its meaning of today, SERVFAIL alone, so a caller
of today reads what it read before. The schema text of each says which is which.

`devices` counts the distinct devices over the questions of the hour that carry a client name or an
address: `'n:' || client_name` where the name is not `default`, and `'a:' || client` where it is or
there is none. The two prefixes keep a client named `192.0.2.7` and the unnamed address 192.0.2.7
apart. A device that `clients.toml` names counts once, whatever addresses it used in the hour. A
device that it does not name counts once for each address. One address under two names in one hour
is two devices, and a client renamed in the hour counts twice. A phone with temporary
IPv6 addresses ([RFC 8981](https://datatracker.ietf.org/doc/html/rfc8981)) can then count more than
once, and the manual says so. Where no question of the hour carries either column, `devices` is
NULL. A count of 0 there says that nobody asked, which is not true.

`devices` follows `store_clients`. `bucket_of` gives no count with the switch off, and an hour first
folded so has NULL. A fold with the switch off keeps the count that the bucket holds, as a top list
of clients does, because its rows can still name clients that the switch has turned off since. A
fold with the switch on counts the rows again, so a device of a row written while the switch was on
counts then.

A redaction of `client` keeps the counts of `devices` and of the five transports, which name no
machine. The maintainer chose this on 2026-11-02. Inside its transaction, the redaction first folds
every row that waits past the watermark. Then it copies `devices` and the transports of each hour
whose questions it clears into `stats_kept`, keyed by the hour, and then it clears the rows. A later
fold of such an hour adds the kept counts to what the rows carry then, so it never lowers them, and
the questions after the redaction add to them. A device that asked on both sides of the redaction
counts twice in that hour. The prune and the clear of an hour of updates alone drop `stats_kept`
with the buckets.

Every count is of questions alone (`kind = 'query'`), as every bucket is today.

### Three new tables

Migration 16 adds three tables in one migration, in one task:

```sql
CREATE TABLE stats_qtypes (
    hour    INTEGER NOT NULL,
    -- The type, or -1 for every type past the top of the hour.
    qtype   INTEGER NOT NULL,
    queries INTEGER NOT NULL,
    PRIMARY KEY (hour, qtype)
) STRICT;

CREATE TABLE stats_rcodes (
    hour    INTEGER NOT NULL,
    -- The code, or -1 for every code past the top of the hour.
    rcode   INTEGER NOT NULL,
    queries INTEGER NOT NULL,
    PRIMARY KEY (hour, rcode)
) STRICT;

CREATE TABLE stats_blocked (
    hour    INTEGER NOT NULL,
    name    TEXT    NOT NULL,
    blocked INTEGER NOT NULL,
    PRIMARY KEY (hour, name)
) STRICT;
```

A type is any of 65 536 numbers, and a client chooses it. So an hour keeps its 32 most frequent
types, `TOP_TYPES_PER_HOUR`, and one row with `-1` for the rest. Codes keep 16,
`TOP_CODES_PER_HOUR`. The remainder row keeps the sum equal to `queries`, for the reason
`13-stats.md` gives for `other`. `-1` is no type and no code, so it cannot collide with one.

For each hour, the folding keeps the 1000 names with the most blocked queries in `stats_blocked`
(`TOP_PER_HOUR`). One `other` row holds the rest of `blocked`. It is ranked by `blocked`, not by
`queries`, which is why `stats_domains` cannot hold it: a name blocked 50 times in an hour of busier
names is in `other` there. The rows are names, so the list follows `store_names` as `stats_domains`
does. With the switch off, the folding builds no list for the hour. A purge of `name` drops the
table with `stats_domains` (`03-config-store-and-api/12-privacy-levels.md`).

An hour with no question, only dynamic updates, has no bucket today. `fold_hours` deletes the rows
of such an hour in `stats_hourly`, `stats_domains` and `stats_clients`. It deletes the rows of the
three new tables too. `prune_buckets` prunes the three new tables at `BUCKET_DAYS`, with the others.
`Retention::stats_max_age` replaced `BUCKET_DAYS` later (ADR-320).

### Top blocked names

A list per hour cannot give an exact list across a range in every case. A name can be 1001st in each
of many hours. Its total over the range can then be the largest, while every hour put it in `other`.
So the answer says whether it is exact. It is exact where every hour of the range holds its whole
list. A folded hour holds it where the rows of the hour in `stats_blocked` sum to `blocked` of its
bucket, and none of them is `other`. A live hour holds it where the list that `blocked_of` gives has
no remainder. With `store_names` off, a live hour keeps its folded list, so it holds it where that
list sums to the blocked questions of its rows, with no `other` row. Then every blocked name of the
range is in the lists. A home network blocks tens or hundreds of distinct names in an hour, so the
lists hold all of them in the normal case. A list that keeps every name holds the rows of the query
log again, which `13-stats.md` refuses.

A live hour that the read did not count, past `LIVE_ROWS` or after a wait of `LIVE_WAIT`, does not
hold its whole list: its bucket is short of its newest rows. A clock hour that the folding has
reached keeps the folded rule, so a fold of every row does not make an exact answer inexact. The
plan pass of the live read found that case (LT-P-003), and the maintainer chose the rule on
2026-11-03.

The sum is part of the rule because some hours hold no list, or part of one, and have no `other`
row either: an hour that an older build folded, an hour first folded with `store_names` off, every
hour after a purge of `name`, an hour whose list a fold with the switch off kept while its count
moved, and an hour whose list the share of the lists pruned. The first design asked only for no
`other` row, and called each of them exact. The plan pass of migration 16 found it, and a test of
the state holds the rule against the first three.

`GET /api/stats/top-blocked`, whole:

- **Role:** `reader`, any role, as `/api/stats/top`. The socket proves nobody.
- **Request:** no body. The parameters:

| Parameter | Holds                                             |
| --------- | ------------------------------------------------- |
| `from`    | From this moment, in milliseconds. 0 by default   |
| `to`      | To this moment, in milliseconds. Now by default   |
| `limit`   | How many at most, 100 by default and 1000 at most |

- **200, `application/json`:**
  `TopBlocked { names: Vec<BlockedRank>, exact: bool, names_since, names_missing: bool }`.
  `BlockedRank` holds `key` and `blocked`, the most blocked first. `names_since` and
  `names_missing` are below. One `other` row holds what the answer left out, as `top` builds its
  own remainder. No `ETag`.
- **400, `application/problem+json`:** a range or a limit that this cannot read.
- **401, 429, `application/problem+json`:** as on every route.
- **500, `application/problem+json`:** reading the buckets failed.
- **503, `application/problem+json`:** the query log is off, or `query-log-starting`.
- **OpenAPI:** `#[utoipa::path(get, path = "/api/stats/top-blocked", tag = "statistics")]`, with
  `PATHS` and `routes::router` gaining the path.

The path is the probe of the console as it is. The existing route chooses the key with `kind`: a
name or a client. This list ranks by another count, which is a second axis, so a route of its own
keeps `kind` about one thing.

### `GET /api/stats/hourly`, whole

- **Role, request and failures:** as today: `reader`, `from` and `to`, 400, 401, 429, 500, and 503
  with `query-log-starting` added.
- **The bound of a range:** one answer holds 744 hours (31 days) at most. The bound counts the
  starts of an hour in `from..=to`, the buckets that the read can find, and not the time between
  the ends: both ends are inside, so exactly 744 hours from the start of an hour holds 745. A range
  that holds more is a 400 with the type `/problems/range-too-long`, whose `detail` names the limit
  and names the first part and where the next part starts: the start of the hour after the hour of the
  `to` of the part before, which is not one hour after a `to` that is off the hour. With no `from`, the range is the 744 hours that end with the
  hour of `to`, where it was every hour that the buckets hold. The review of migration 16 found the
  745th hour. The plan pass of migration 16 found that the lists of an hour make an unbounded answer
  large: at five years of buckets, about two million keys of `qtypes` and `rcodes`. The console
  asks for 24 hours, 7 days or 30 days, which fit. The maintainer chose the bound on 2026-11-03.
- **200, `application/json`:** `Vec<Hour>`, oldest first, no `ETag`. `Hour` gains:

| Field           | Type                                   | Absent where                  |
| --------------- | -------------------------------------- | ----------------------------- |
| `devices`       | integer                                | Old, no question names a client, or first folded with `store_clients` off |
| `authoritative` | integer                                | Old                           |
| `forwarded`     | integer                                | Old                           |
| `recursed`      | integer                                | Old                           |
| `local`         | integer                                | Old                           |
| `stale`         | integer                                | Old                           |
| `synthesized`   | integer                                | Old                           |
| `failures`      | integer                                | Old                           |
| `transports`    | `{ udp, tcp, tls, https, quic }`       | Old                           |
| `qtypes`        | An object: a name of a type to a count | Old                           |
| `rcodes`        | An object: a name of a code to a count | Old                           |
| `counting`      | `true` or `false`                      | Never                         |
| `behind`        | `true` or `false`                      | Never                         |

"Old" is an hour that an older build folded and that no new row reaches. The folding does not fold
old hours again on purpose. The oldest hour of the rows lost some of its rows to pruning. A new fold
of it from the rows that are left lowers counts that are right today.

`qtypes` and `rcodes` key the remainder as `other`. A name of a type or a code is upper case, so
`other` cannot collide with one. The console probes `devices`, `qtypes`, `transports` and
`forwarded` (`lib/overview/waiting.ts` in the console repository). This file takes the four names
as they are. `authoritative`, `recursed`, `rcodes` and `failures` have no probe.

A question with no transport counts in none of `transports`: a row of an older build, and a row
written with `store_clients` off. So the sum of `transports` can be less than `queries` in any hour.
A row of an older build has no AA bit either, so `authoritative` can be short in the hour of the
upgrade. The schema text says so.

`GET /api/stats/top` gains the live hours below and the 503 `query-log-starting`. Its answer was a
list of `Rank`, and is now `TopList { ranks: Vec<Rank>, names_since, names_missing }`, below. So a
reader of the old list has to change with it. `names_missing` came later, and adds a field.

### How far back the names reach

The share of the lists takes the lists of the oldest hours and keeps their counts (ADR-320). So
both top lists say how far back they name anything. `names_since` is the start of the oldest hour
of the range whose list holds a key other than `other`, in milliseconds. The list is the one of the
answer: the busiest names for `top?kind=domains`, the busiest clients for `kind=clients`, and the
most blocked names for `top-blocked`. It is left out, never `null`, where no hour of the range
holds one. In each state:

| State | `names_since` |
| ----- | ------------- |
| No list at all: an empty store, or hours that both switches off counted | Absent |
| For `top-blocked` alone: hours that an older build counted, before `stats_blocked` | Absent |
| An hour whose list holds `other` alone, because its rows name nothing | Not that hour |
| The share cut the lists of the oldest hours | The oldest hour that it kept |
| Hours counted with `store_names` off | Not those hours for the names. Clients follow `store_clients` |
| A purge of `name` | Absent for the names until a later hour holds names. The clients stay |
| A clock hour counted from the rows | Its list from the rows, where it replaces the folded one |
| A clock hour with `store_names` off, or one that the read did not count | Its folded list |
| A range that holds no start of an hour, or ends before every list | Absent |

The range is the one of the lists: the hours that start in `from..=to`. An hour after
`names_since` can still hold no list, where a switch was off or the hour had no question, so it is
the reach of the names and not a promise that each later hour holds them. `names_missing` of each
list says that. A later `names_since` alone does not mean lost names: a quiet night has no list
and loses nothing. Names were lost only where the range holds a bucket with questions that starts
before `names_since`, or a later bucket with questions whose list is missing, which
`names_missing` covers. Each list has its own `names_since`, and not the oldest hour of the three
tables together, as the share counts them: an hour counted with `store_names` off holds clients
and no names.

One walk of the key of the table, `(hour, key)`, from `from`, finds it. It stops at the first row
whose key is not `other`, and passes the counted clock hours. An hour holds one `other` row at
most, so the walk reads two entries of each hour that it passes, besides the rows of the clock
hours. It runs in the snapshot of the list.

### Missing names after the reach

`names_missing` of `top` and of `top-blocked` says whether names were lost after `names_since`:
it is true where an hour of the range that starts after `names_since` had questions, and its list
names no key other than `other`. That hour holds no list, because `store_names` or `store_clients`
was off when it was counted or a purge dropped it, or, for `top-blocked`, an older build counted
it before `stats_blocked`. Or it holds `other` alone, because its questions named nothing. A quiet hour has no question and loses nothing. Each list answers for
itself, as `names_since` does, and counts its own questions: `queries` of the bucket for the
busiest names and clients, and `blocked` for the blocked names. So an hour with questions and no
blocked question loses no blocked name, also where `store_names` was off. A clock hour counted
from the rows answers with its questions from the rows and with its list from the rows, or with
its folded list where the switch is off. A clock hour that the read did not count answers with
its bucket and its folded list. `names_missing` is false where `names_since` is absent: then no
hour names a key, which the absence says already. One probe of the key of the list for each bucket
after `names_since` finds it.

`exact` of `top-blocked` stays, with its broader rule. `exact` says whether the list can be wrong:
it is false where any hour of the range holds less than its whole list. That is also an hour of
more than 1000 blocked names, whose list is cut but names them, an hour before `names_since` that
had blocked questions, and a clock hour that the read did not count. `names_missing` says whether names are gone after
`names_since`, so a cut list and an older hour do not make it true. A range can answer
`exact: false` with `names_missing: false`. Where `names_missing` is true, `exact` is false.

### The current hour

The reads count the hours that the folding has not reached, from the rows, on the read connection.
The writer stays the one writer, and nothing is written for a read.

The read is the same code as the folding:

- `bucket_of(connection, hour, reading) -> Bucket` computes every count of one hour from the rows:
  the totals, the percentiles, the sources, the transports, `devices` and `failures`. `reading` is
  one `Reading` of the privacy switches. Each percentile sorts only the rows of the band of time
  that holds its rank, where the hour keeps bands, and every row of the hour where it keeps none.
  Task 2 lands `bucket_of` without `reading`, because the totals and percentiles do not follow a
  switch. It gains `reading` with migration 15, where `devices` does.
- `top_of(connection, hour, which, reading) -> Vec<Ranked>` computes one top list of one hour, with
  its remainder row, for names and clients.
- `tally_of(connection, hour, which) -> Vec<Tallied>` computes the types or the codes of one hour,
  with the row under -1 for the rest. A value that names no type or code, such as a -1 that a
  damaged file holds, is never listed and goes into that row, so the key is written once.
- `blocked_of(connection, hour, reading) -> Vec<BlockedRanked>` computes the blocked names of one
  hour, ranked by their blocked questions, with the row under `other` for the rest. It is a
  function of its own, and not a third list of `top_of`: `stats_blocked` keeps no count of every
  question of a name, so a `Ranked` would have a `queries` with nothing to hold. The plan pass of
  migration 16 chose this.
- `fold_hours` calls them and writes what they give. So the folding of today becomes a call and a
  write, and the read and the folding cannot drift.

A live read runs inside one read transaction of the reader connection, as `between` does today. In
that one snapshot, it reads the buckets of the range, the watermark, and the rows of the live hours.
A fold that lands during the read cannot then give an old bucket beside a watermark that hides its
rows. It takes one `Reading` of the switches for the whole read, so every hour of one answer follows
the same switches.

The steps:

1. Read the buckets of the range.
2. Read the watermark, and which of the `LIVE_HOURS` clock hours hold rows with `id` past it.
   `id` is the identifier of `06-query-log.md`. The probe of each hour has a bound, below.
3. For each of those hours that is in the range, compute the hour with `bucket_of` and `top_of`,
   and use that in place of its bucket.
4. Mark `counting` on each hour that was counted from the rows, and on the hour that holds now.
   Mark `counting` and `behind` on a clock hour whose rows wait and that the read did not count,
   past `LIVE_ROWS` or after a wait of `LIVE_WAIT`. It answers its bucket, which can be minutes
   behind its rows, where a counted hour is `LIVE_EVERY` behind them at most.

The reads follow the privacy switches as the folding does. `top_of` builds no list of names where
`store_names` is off, and no list of clients where `store_clients` is off. The read then uses the
list of the hour as the last fold left it, as the next fold leaves it too.

#### The work of a live read is bounded

`LIVE_HOURS` is 2: the current hour, and the hour before it in the minutes after it ended. Time is
not work, so these bounds hold:

- **Rows.** A live hour with more than `LIVE_ROWS`, 30 000 rows, is not counted from the rows. The
  read takes its bucket and marks it `counting` and `behind`. Rows of dynamic updates count too,
  because they cost the walk as much. One probe per clock hour finds both whether the hour is live
  and whether it is too large:
  1. `MAX(id)` of the log, one seek. Where it is not past the watermark, every clock hour is
     folded, and no probe runs. So a log that is folded to its newest row costs one seek, however
     busy its hours.
  2. Per clock hour, the count and the largest `id` of at most `LIVE_ROWS` + 1 entries of the time
     index. Within the bound, the hour is live where that `id` is past the watermark.
  3. Past the bound, the read asks `Live`, which the store shares with the writer. The writer
     writes down the runs of ids that it wrote in each of the latest eight hours, before each
     commit, so a snapshot that holds a row finds it there. A batch that does not commit puts
     back what was written down before it, as the next batch takes its ids again. The read looks
     for a row of each run past the watermark in its own snapshot, one seek per run, at most 64
     runs an hour. A run can be ahead of the snapshot, before its commit, or a prune can have
     taken its rows, so the note alone proves nothing. The hour is live where a run holds a row,
     and folded where none does, or where the hour has no row from this process.
  4. Where `Live` does not know, because a row past the watermark came before this process, one
     walk of at most `LIVE_ROWS` rows of the primary key past the watermark looks, with `+at` to
     keep the time index out. Where it finds a row of the hour, or the log goes on past the walk,
     the hour answers its bucket as one that waits. Otherwise it is folded.

  So the probe of a clock hour reads at most `LIVE_ROWS` + 1 entries of the time index and
  `LIVE_ROWS` rows of the primary key, however large the hours and however far behind the
  watermark. The first plan measured the span of `id` of each hour, and the walk of the first build
  of the live read took the smallest `id` of the two hours. Both read every entry of the time index
  of the two hours before any bound held. The plan pass of this task found it (LT-P-001), and a
  test counts the steps of SQLite. The first build of the probe called an hour past the bound
  waiting wherever more rows waited in other hours than one walk reads, though the folding had
  reached all of it. The review found it (R-LT-001), and the record of the writer settles it,
  with no new index. The time index cannot answer it: it orders the rows of an hour by `at`, not
  by `id`. The first record held the newest `id` of each hour alone, and took it as a row that
  waits. A note ahead of a snapshot, a batch that did not commit and a pruned row each made a
  folded hour read as waiting (R-LT2-001).
- **One count at a time.** `Live` holds the last count of the clock hours, and whether a read
  counts now. A read that finds a count running waits for it on a condition variable, with one
  deadline of `LIVE_WAIT`, 1 second, across every wakeup, and holds no snapshot while it waits.
  Then it reuses the count, or counts where nobody does, or, past the deadline, answers the
  buckets. The first design took the lock with `try_lock` and answered the buckets at once, so
  two reads at once missed the current hour each time the count was old. The maintainer chose
  the wait on 2026-11-03.
- **Reuse.** A count answers every read for `LIVE_EVERY`, 10 seconds, where its key is the read's:
  the epoch, the `Reading` and the clock hour. The hourly read and both top reads share it, so one
  poll of the overview reads the rows once, where it asks three routes. So `hourly` and the top
  lists can be up to 10 seconds behind the rows. A read takes its moment before it waits, so a
  count that another read made meanwhile can be up to `LIVE_WAIT` later than that moment, and
  still answers it. The first design keyed the count on the watermark and the largest `id` too.
  Under traffic the largest `id` moves with every batch, so no read reused a count. The
  maintainer chose the key on 2026-11-03.
- **A count is valid for its watermark alone.** A count holds the watermark of its snapshot. A read
  that would reuse it reads the watermark in its own snapshot first. Where the two differ, the read
  forgets the count and takes its turn again, under the same deadline, twice at most, and then
  answers the buckets. A fold moves the watermark in the transaction that writes the buckets, and
  nothing else writes the buckets of the clock hours, so with the same watermark the buckets equal
  those beside the count. The plan first kept a count where its largest `id` was past the
  watermark. A pass of the fold can rebuild an hour from all of its rows and still stop its
  watermark short of that `id`, at its bound of 24 hours, and the count then answered fewer rows
  than the bucket (LT-P-002). So a count lasts until the next fold, every five minutes under
  traffic.
- **No value after a redaction.** A redaction can clear a column and drop the lists of a purge
  while the watermark and the switches stay the same. So `Live` holds `epoch`, an `AtomicU64`. The
  writer thread adds one to it after a redaction ends, whether it committed or not, before it
  answers the caller, and `QueryLog::redact` adds one again after the answer, or after a writer
  that ended without one. The slot empties at that point, so the old count is not kept in memory
  either. A read takes the epoch before its snapshot, and a count is stored only where the epoch
  is still that one. So a count whose snapshot began before the redaction never reaches a read
  that starts after the route answered. Its own read began first, and answers it. A fold, a prune
  and a reload of the switches do not move the epoch. The switches are in the key, and a prune by
  size that reaches the rows of a clock hour leaves a count up to 10 seconds ahead of the rows,
  which the manual says.

A folding that is far behind, after a long stop, has more hours past the watermark. Those come from
their buckets, or are absent, until the folding reaches them. It runs one pass after the other in
that case (`13-stats.md`).

`LIVE_ROWS` is measured. One count of two clock hours of 200 000 rows each, with every list of the
top reads, took 2.6 s, so a read that waited for it would wait past `LIVE_WAIT`. Two hours of 30 000
rows take about 0.3 s (`docs/99-reference/benchmarks.md`), and the bound came down to that from the
200 000 of the first design (review A-LT-006). The live read on a database at the default size of
512 MiB takes the same 0.3 s, and the fold of the busiest hour is measured too
(`docs/99-reference/benchmarks.md`).

## Tasks

Tasks 3 to 10 are what an exit criterion of the phase needs: "Each request of features 02 to 07 is
a route or a field of the OpenAPI document". Each task that adds a route or a field writes
`manual/api.md` again, in the same commit: `TADORU_WRITE_API_REFERENCE=1 cargo test -p api
reference`. It changes `manual/query-log.md`, where the statistics are, for what it adds too.

- [x] Migration 14: `transport` and `authoritative`, written by `row_for` and `update::row`.
      `Query` gains both.
- [x] `bucket_of` and `top_of`, read-only, and `fold_hours` rebuilt on them. The tests of
      `13-stats.md` pass unchanged, which is the proof that the folding did not move.
- [x] Migration 15: `devices`, `authoritative`, the five sources, `failures` and the five transports
      in `stats_hourly`, folded. `authoritative` counts `source = 'local'` with the AA bit, so the
      parts of "How answered" are disjoint by source, with the test of the sum. A mixed hour of
      questions and updates counts the questions alone.
- [x] The fields of `Hour` for migration 15: `devices`, `authoritative`, the five sources,
      `failures` and `transports`. (#345, #347, #348)
      - What it built, beyond the line. `Hour` gains the nine fields of the table, each left out
        where the bucket holds no count, never written as null or 0. `transports` is the schema
        `HourTransports`, with five integers. `impl From<Hourly> for Hour` maps the reader of
        `state` to the answer. The schema text of `failed` and `failures` says which is which. The
        live hours come with their task, so each field is tested from a folded hour alone.
- [x] `tally_of` and `blocked_of`, read-only: the types, the codes and the blocked names of one hour
      from its rows, with their remainder rows, and the tests of the sums.
      - What it built, beyond the line. Only a value in 0 to 65535 is a type, and only one in 0 to
        4095 is a code. Every other value goes into the row under -1. A name that reads `other`
        joins the remainder before the `LIMIT`, so the list still holds 1000 names. Nothing calls
        them yet but the tests; the fold of migration 16 does.
- [x] Migration 16: `stats_qtypes`, `stats_rcodes` and `stats_blocked`, folded with their remainder
      rows, cleared for an hour of updates alone, pruned, and dropped by a purge of `name` for
      `stats_blocked`.
      - What it built, beyond the line. The prune of the buckets is one transaction now, for every
        table, so a list never outlives its bucket. A test makes the last `DELETE` fail, and every
        table stays as it was. A fold and a purge that fail at their last statement change nothing
        either. The tests make them fail with a trigger on the file, so no hook enters the code.
        A fold with `store_names` off keeps the blocked names of an hour as they are, as it keeps
        the names. The types and the codes follow no switch.
- [x] The bound of `GET /api/stats/hourly`: 31 days (744 hours) at most, the 400
      `range-too-long`, and the last 31 days where `from` is left out (the maintainer, 2026-11-03).
      `manual/api.md`, `manual/query-log.md` and `manual/troubleshooting.md`.
      - What it built, beyond the line. `hourly_window` checks the range of this route alone, after
        `window`, so `GET /api/stats/top` keeps its ranges. `MAX_HOURLY_HOURS` holds the bound, and
        `hours_in` counts the starts of an hour of a range.
        The test of the stats of the fixture names its hour of 1970 now.
- [x] `qtypes` and `rcodes` of `Hour`. (#346)
      - What it built, beyond the line. `Reader::hourly` reads the buckets and the two lists in one
        snapshot, so a fold that commits between them does not reach the answer. A test commits
        one there, through a hook that only the tests build. `Hourly` gains the two lists and is
        no longer `Copy`. The API names a key with the names of `dns-proto`, and sums the
        remainder and every key that names nothing, such as a -1 of a damaged file, under `other`.
- [x] `GET /api/stats/top-blocked`, `TopBlocked` and `exact`. (#344)
      - What it built, beyond the line. It reads the folded hours alone, so the live hours and
        the `exact` of the current hour come with the live-read lines. `Reader::top_blocked`
        reads the lists and the buckets in one snapshot. It groups by `lower(name)`, as `top`
        does, and leaves out the `other` rows of the hours, building its own remainder from the
        bucket totals. `limit` caps the named rows, and `other` comes after them.
- [x] `GET /api/stats/top` and `GET /api/stats/hourly` answer a bad `from`, `to` or `limit` with the
      400 problem document that their OpenAPI text names, not the plain text of the framework, as
      `top-blocked` does (Athena A-TB-001, A-LR-003).
      - What it built, beyond the line. A `kind` sent twice is the same problem document. The check
        comes after the credentials, so a caller with none gets the 401 first. A query taken as a
        `Result` hides from the OpenAPI document where its parameters are, and the document gave
        `from`, `to` and `limit` of `top-blocked` as required parameters of the path. Both types
        name the query now, and a test holds every parameter of a path to a placeholder of it.
- [x] The live read in one read transaction: `LIVE_HOURS`, the hours past the watermark from the
      rows, and `counting`, in `hourly`. An hour with rows and no bucket outside the two clock hours
      is absent.
      - What it built, beyond the line. `Reader` holds the switches of the store, so a live read
        takes its one `Reading` itself. For `hourly`, step 3 is `bucket_of` and `tally_of`, and
        `top_of` waits for the live read of the top lists. The read of step 2 asks for the hours of
        the two clock hours alone, so a row with a time in the future does not take a place. It is a
        range of the primary key, with `+at` to keep the time index out, and a test reads its plan.
        The walk starts at the smallest `id` of the two hours, from one read of the time index, so a
        watermark far behind does not walk the whole log (Athena A-LR-001). `counting` says that the
        answer counted the hour from the rows. An hour that reads `false` can still change, where a
        later fold or a row written late into it moves its counts (A-LR-002). A live hour is what
        the next fold writes: with `store_clients` off it keeps the `devices` of its bucket, and an
        hour of updates alone is absent, its bucket too. `hourly_at` takes the moment, so the tests
        choose the clock hours, and they run with no writer thread, so no pass of the writer folds
        an hour that a test reads from its rows.
- [x] The bound of the live read: `LIVE_ROWS`, one probe per clock hour, and the runs of ids of
      each hour that the writer writes down, in `hourly`. (#350)
      - What it built, beyond the line. The three lines of #350 were one line, which the review
        split, so that each commit holds less than about 400 lines of code (R-LT-006).
        `Reader::with_live` reads in one snapshot what it knows of the two clock hours: folded,
        counted, or not counted. `Live` is the state that the store shares for the live read, and
        the writer gets it too: `write_batch` writes down each row before the commit, and puts
        back what it wrote down where the batch fails.
        `HOURS_PAST_THE_WATERMARK` and its two tests went, with the walk that they held.
- [x] One count of the live hours for `LIVE_EVERY`, the wait of `LIVE_WAIT`, and `epoch`, in
      `hourly`. (#350) `Live` is stored only where the epoch still matches.
      - What it built, beyond the line. `Work::Redact` carries the `Live` of the store, so the
        writer voids it with no change to its loop. The tests hold a count inside its snapshot
        with a hook, and hold the second read until `Live` counts it as a waiter, with no sleep
        (R-LT-003). A hook just before the answer of a redaction reads the epoch (R-LT-002).
- [x] The live read in `top` and `top-blocked`, with the test of a purge and the live `exact`.
      (#350) The test of the merge runs the statement of `top`.
      - What it built, beyond the line. One count holds every list of the clock hours, so `hourly`,
        both top lists and `top-blocked` share it. `top` gained its snapshot. One statement merges
        the folded lists of the range with the lists of the counted hours, which it takes as JSON
        through `json_each`, and leaves out the folded rows of an hour whose counted list replaces
        them. The limit holds after the merge. The totals of the remainder take the counted buckets
        in place of theirs. `LIVE_ROWS` came down to 30 000 by a measure (A-LT-006). The tests: a
        purge through the writer thread and one through the routes, the merge, the limit, both
        switches against a count of a millisecond before, the live `exact`, and 200 random rounds
        whose live answers equal the answers after a fold.
- [x] One pass of the prune, from one reading of `Retention`, and none before the first reload, so
      the bounds that the store opens with delete nothing that the configuration keeps. A store
      with no row left to remove leaves the loop of the prune, with one warning (plan pass RET-P-001
      and RET-P-002). The four lines from here land as one stack in this order: the lists are held
      to their share before the counts are kept longer, and both before a setting can make the
      room small, so no commit lets the lists take the room of the rows.
      - What it built, beyond the line. `Limits` knows whether a generation gave its bounds, and
        `prune::pass` reads them once and hands them to every step. A hook of the tests changes
        them in the middle of a pass, and that pass keeps the ones it read. `prune` answers
        `Under`, `Over`, `Spent` or `Failed`, and only `Over` makes the next pass follow at once.
        A delete that fails is not "no row left", and the pass waits its minute (review
        A-RET-002). After a prune of the buckets that removed something, the pass folds the
        write-ahead log in, so a large prune of old buckets does not make recent rows give way to
        its log (R-RET-004). That checkpoint does not wait for a reader, and neither does the one after
        each thousand rows that give way by size, so a reader that pins the log does not hold the
        writer for its busy wait again and again (R-RET2-003, R-RET3-001).
- [x] The measure and the cut of the lists: `Retention::share`, a quarter of `max_bytes`, the
      measure of the three lists by `dbstat`, and the cut of the lists of the oldest hours out of
      the three tables together, with the test at the share and the crash test of the step.
      - What it built, beyond the line. `share::lists_bytes` measures `stats_domains`,
        `stats_clients` and `stats_blocked` and their indexes by `dbstat`, one query a tree, so it
        reads only their pages. Since ADR-323 the pass reads a count of those pages in its place,
        and `dbstat` measures them only where the count is not known. `share::hold_lists` cuts the
        lists of the oldest hours one hour at a time, and counts the pages that each gives back,
        until the lists are within their share or `PRUNE_ROWS` rows of the three tables went, one
        hour at least (plan pass LM-P-001). A cut answers `Cut` and never "within": the next pass
        reads the count before a row gives way by size (review R-RET-002). Its fold of the log
        after a cut does not wait for a reader (R-RET3-001). The pass calls it from the next line.
- [x] The share of the lists in the pass: a quarter of `retention_mib`, measured after a fold and
      after a reload of another size, and the rows by size only after a measure within the share,
      with the test at 64 MiB and the warning when no row is left. `13-stats.md`,
      `11-query-log.md` and `manual/query-log.md` say what is kept and for how long.
      - What it built, beyond the line. `prune::Known` is what the pass knows of the lists:
        unmeasured, or within the share of a pass that measured them. A fold, a redaction, a cut
        and a failure make them unmeasured, and a pass with another share measures them again, so
        a reload of a smaller size with no fold after it still cuts them (review R-RET-001). After
        a cut the rows wait to give way by size, and the next pass follows at once and measures
        (R-RET-002). A failed measure or cut waits its own minute, apart from the catch-up of the
        rows, and the rows give way by size meanwhile, because the size protects the machine
        (R-RET-003, R-RET2-001). The end of that minute makes a pass due by itself, so the catch-up of
        the rows does not put the retry off (R-RET3-002). The lists are measured whatever the room: a shortcut that skipped
        the measure while the data looked roomy let rows give way once the prune by age had grown
        the write-ahead log, and the maintainer dropped it (decision 124, R-RET2-002). A fold does
        not make a pass due, so the pass of the next minute measures. A cut of the lists does not end a spent store (A-RET-003). The test at
        64 MiB holds 40 MiB of lists and of rows: the lists come down to 16 MiB, and no row goes.
- [x] The prune of the counts and the lists by `Retention::stats_max_age`, 1826 days by default, in
      place of `BUCKET_DAYS`, in one transaction per pass. `stats_retention_days` sets it in the
      next line.
      - What it built, beyond the line. `prune_buckets` takes the bounds that the pass read. A
        test reloads ten days and the next pass takes a bucket of 30 days with its lists.
- [x] `retention_mib` and `stats_retention_days` in `config`: defaults 512 and 1826, their ranges, the
      check across settings, carried into `Retention` and reloaded at once (ADR-320).
      `manual/configuration.md` and `manual/troubleshooting.md`.
      - What it built, beyond the line. The ranges are 64 to 65536 MiB and 30 to 3650 days. The
        check asks `Retention::counts_fit` of the two values, so the quarter and the 60 KiB a day
        live in `state` alone. Its refusal names the one key that the file writes, or
        `stats_retention_days` where it writes both, and gives the two numbers that fix it. The
        binary carries all three bounds into `Retention`, and the reload of a generation reaches
        the next pass. `manual/configuration.md` says that the setting counts the data and the
        write-ahead log and not the free pages, what a `VACUUM` of an old file needs, and what to
        do before a downgrade (plan pass RET-P-003 and RET-P-007).
- [x] `top` and `top-blocked` answer an object with the list and `names_since`, the oldest hour that
      still holds names, so the console can say how far back the names reach (ADR-320).
      - What it built, beyond the line. The answer of `top` was a list, and is now `TopList`, with
        the list in `ranks`. That breaks a reader of the list, such as the console. `names_since`
        is of the range and of the list of the answer, and the table of "How far back the names
        reach" says what it is in each state. `Reader::top` answers `RankedTop`, and `BlockedTop`
        gains the field. A test reads the plan of the walk for each of the three tables.
        `CONTRACT_VERSION` goes from 2 to 3, as ADR-020 asks for a change that breaks a client.
- [x] The measure of the live read at 512 MiB, recorded in `docs/99-reference/benchmarks.md`, with the
      cost of the fold of the busiest hour, the measure of the lists by `dbstat`, and the size of an
      hour of counts. `03-config-store-and-api/13-stats.md` names the new tables and the live hours.
      The measure of the lists also at the top of `retention_mib`: at 65536 MiB the lists can take
      16 GiB, and one measure reads every page of them, in the first pass after each fold
      (reviews A-RET-004 and R-RET2-002).
      - What it built, beyond the line. Two ignored tests, `the_live_read_at_the_size_of_the_log`
        and `the_measure_of_the_lists`, in `telemetry/measure_tests.rs`. The live read at 512 MiB
        takes 0.3 s, as on an empty store, so `LIVE_ROWS` stays at 30 000. The fold of an hour of
        1,000,000 rows takes 11 to 16 s in one transaction of the writer. The measure of the lists
        was built and measured at 16 GiB: about 20 to 164 s, so at the top of `retention_mib` the first
        pass after a fold stops the writer for that long. The page of the measures says what that
        means, and does not change a bound.
- [x] The measure of the lists does not stop the writer for long at the top of `retention_mib`
      (measure of 2026-11-04: about 20 to 164 s at 16 GiB, in the first pass after each fold). It
      must still count the pages of the lists, as the share does. One way is a running byte count
      at each fold and prune, in place of `dbstat`.
      - What it built, beyond the line. Each write of a list counts the pages that it takes and
        gives back in `stats_lists_pages` (migration 17), in its own transaction, from
        `page_count`, `freelist_count` and the pointer-map pages of the usable size (ADR-323). The
        step of the pass reads the count, in under a millisecond at every size. The cut counts the
        pages that each hour gives back, and its budget counts the rows of the three tables
        (plan pass LM-P-001). A `VACUUM` forgets the count before and after it. Where the count
        is not known, after the upgrade or a `VACUUM`, a file of more than 128 MiB of data measures
        the lists on a thread of its own, on a snapshot that reads the count, and the writer adds
        the difference: 74 to 186 s at 16 GiB, while the writer folds. A file of less is measured
        on the writer, in about 0.1 s from the cache and 1.5 s from the disk. Until the count is
        known, the rows give way by age and not by size, and a failed measure lets them give way
        (decision 123). A writer that stops cancels the thread. A count that is too high is not
        found in a running server: the tests compare it with `dbstat` after every write.
- [x] A busy hour does not stop the writer at each pass (measure of 2026-11-04: 11 to 16 s for
      1,000,000 rows, and the fold rebuilds a current hour from all its rows at each pass of five
      minutes). A reader must still see one bucket whole, and the percentiles stay exact. One way
      is to fold the hour in steps.
      - What it built, beyond the line. Not steps: each step would still stop the writer, and a
        bucket must be whole. Every pass of the writer loop runs on a thread of its own, with a
        read-only connection that it opens (`telemetry/folding.rs`, ADR-325). In one read
        transaction it reads the watermark, runs `pending` and reads each hour with `read_hour`.
        The writer writes what it read in one transaction with `write_folds`, to the last row of
        the snapshot. The write drops the answer where a redaction, a purge or a fold of the
        writer came after the start, where the watermark moved, or where the switches changed,
        and the next pass starts at once. The writer cancels the pass at a redaction, a purge or a
        fold of its own, where the write-ahead log grew past a sixteenth of `retention_mib` (16 MiB
        at least), after 10 minutes, and at the stop. The thread ends within one statement,
        through a progress handler (the `hooks` feature of rusqlite), and no pass starts until it
        has ended, and then the writer cuts the log. No pass starts while the scrub of a
        redaction is owed. While a pass reads, the prune by size does not count the growth of the
        log up to the allowance, so no row gives way to it (decision 141), nor to the log of its
        own deletes past it. The log warns where the passes of one watermark are cancelled three times in a row.
        A thread that cannot start is a warning, never a fold on the writer. Measured
        under 2000 rows a second: the writer commits every 130 to 140 ms through a pass of
        1,000,000 rows and drops no row, where the same fold on the writer stops it for about 12 s.
        The write of 24 hours of full lists takes 0.44 s, and a pass of them peaks at 17 MiB.
        `fold_now` and the fold inside a redaction of `client` still run on the writer.
- [ ] A larger or adaptive allowance of the write-ahead log for a fold on its snapshot. At the
      default `retention_mib` the allowance is 32 MiB, so a sustained rate above about 900 to
      1,800 queries a second, an estimate from the measure, cancels the passes of a busy hour late
      in the hour, and its counts wait until the rate falls. The maintainer kept the allowance for
      now (decision 142).
- [x] Each list of `GET /api/stats/top` says whether a later hour of its range had questions but
      holds no list, because `store_names` or `store_clients` was off then or a purge cleared it.
      `GET /api/stats/top-blocked` says this with `exact` (until decision 138 gave it
      `names_missing`, below), the domains and clients lists do not, so the overview cannot show a
      hole after the start of the range. The maintainer placed this
      need of the console in this phase on 2026-11-04 (its row in `server-requests.md` of the
      console).
      - What it built, beyond the line. `TopList` gains `names_missing`, a boolean that is always in
        the answer: an hour of the range after `names_since` had questions and its list names no
        key, by the rule of `names_since` ("Missing names after the reach" above). It is additive,
        so `CONTRACT_VERSION` stays 3 (ADR-020 bumps it for a change that breaks a client; a field
        that a reader does not know is one it ignores). `top-blocked` keeps `exact`. The tests: an
        hour counted with each switch off, an hour before `names_since`, a purge, an hour whose
        list holds `other` alone, the hour that holds now from its rows, an hour of updates, a
        range with no hole and an empty store.
- [x] `GET /api/stats/top-blocked` says whether a later hour of its range had blocked questions
      and its list of blocked names names none, with `names_missing`, as `top` does. The
      maintainer decided it on 2026-11-04 (decision 138), for the row "names_missing on
      TopBlocked" in `server-requests.md` of the console.
      - What it built, beyond the line. `TopBlocked` gains `names_missing`, a boolean that is
        always in the answer, by the rule of `top` with the blocked questions of each hour
        ("Missing names after the reach" above). `Reader::names_missing` takes the column of the
        questions of the bucket. It is additive, so `CONTRACT_VERSION` stays 3 (ADR-020). `exact`
        stays as it was, and the section above says how the two differ. The tests: an hour
        counted with `store_names` off, a purge, an hour whose list holds `other` alone, the hour
        that holds now counted from its rows and not counted, an hour with questions and no
        blocked question, a range with no hole, an hour before `names_since`, an hour that an
        older build folded, an hour before `names_since` with no blocked question that keeps the
        list exact, and a cut list that is not exact and misses no name. Every answer of
        `top_blocked_at` in those tests and in the random rounds of the live read holds that a
        list that misses names is not exact.
- [x] The console fills its five waiting panels from the fields, and the pin of
      `01-console-listener.md` moves to a console release that has them (needs the release
      workflow).
      - Done on 2026-11-04: the pin `0.1.0-alpha.2` fills the five panels of the overview.
- [x] The p50, p95 and p99 of a whole range of hours, for the Response time card of the console
      (the maintainer, 2026-11-04, decisions 150 and 151). The card now gives the figures of the
      newest hour alone, because percentiles of hours do not add. Each hourly row keeps a count of
      the answers in each bucket of time, about 40 buckets on a log scale from 0.1 ms to 10 s, in
      a migration of the stats store. A read of a range adds the buckets and gives each figure
      within one bucket, over the whole history of the hours. The answer of
      `GET /api/stats/hourly`, or a field beside it, carries the three figures, and the plan names
      the hours before the migration, which have no buckets. A high-risk task: it changes the
      store, so a plan pass comes first. `manual/api.md` and `manual/query-log.md`.
      - What it built, beyond the line. The plan pass (RP-P-001 to RP-P-007) and decisions 159 to
        164 and 168 shaped it, with review round 1 (ADR-329). A "bucket" is an hour here, so the
        buckets of time are bands: 42 of them, under 100 µs, eight a decade to 10 s, and 10 s or
        more, each with its lower edge inside (`telemetry/bands.rs`, `13-stats.md`, "The bands of
        time"). They are one blob of `stats_hourly.bands`, migration 18, which the decoder reads
        strictly, with the fuzz target `bands_decode` in a new `crates/state/fuzz/`. One column a
        band did not fit the budget of ADR-320, and the measure found the counts of today over it
        too. On the path of the current hour, with keys that join and leave and counts that grow,
        the types and the codes in their rowid tables took the worst hour to 2,842 bytes against
        2,560. So `write_tally` rewrites them in place (decision 164), and migration 18 copies them
        into tables without a rowid, with the room check of the copy of migration 10 (decision 168):
        the worst hour takes 1,478 bytes with its bands. A test in `cargo test` writes that path at
        2000 hours and holds it to `COUNTS_PER_DAY / 24`. An hour with a negative time, from a
        damaged file, keeps no bands. `bucket_of` counts the bands in one walk of the times of the
        hour: one sum below each edge in the statement that counts the hour took the fold of an hour
        of 1,000,000 rows from 11.6 s to 15.1 s (`99-reference/benchmarks.md`). `GET
        /api/stats/latency` answers `answers`, `queries`, `since`, `counting` and the band of each
        share, over any range of hours. A clock hour counted from its rows replaces its bucket in
        every field, and one that the read did not count answers its bucket, or nothing before its
        first fold, and `counting` either way. Hours with no bands, from before the migration or
        with a blob that does not read, count in `queries` alone, also after `since`. 200 random
        rounds hold the band of each share to the exact nearest-rank percentile of the same rows.
- [x] A flag of `GET /api/stats/hourly` and `GET /api/stats/latency` that tells a clock hour
      counted from its rows from one that answers what was folded of it, past `LIVE_ROWS` or after
      `LIVE_WAIT`. Today both carry `counting: true`, and the second can be minutes behind
      (plan pass RP-P-002, Zeus, 2026-11-05).
      - What it built, beyond the line. The flag is `behind`, a boolean that is always in the
        answer, beside `counting`, which keeps its meaning. `Hour` of `hourly` reads `true` where
        its clock hour answers its bucket though rows of it wait, and `Latency` where any hour of
        the range does, also one with no bucket before its first fold. A counted hour, the hour
        that holds now once the folding reached all of it, and a closed hour read `false`. A
        clock hour that `Live` cannot settle after a restart answers its bucket as one that waits,
        so it reads `true` too. The field is additive, so `CONTRACT_VERSION` stays 3 (ADR-020).
        The tests: a counted hour, an hour past `LIVE_ROWS`, a read past `LIVE_WAIT`, the hour of
        now after a fold, and a closed hour, for both reads.
- [x] The exact percentiles of an hour from the rows of its band alone: the bands say which band
      holds the rank, so `ORDER BY elapsed_us` needs to sort only the rows of that band, where it
      sorts every row of the hour today. Tests that the figures stay equal to the sort of the whole
      hour, and a measure of the fold of the busiest hour (plan Q6, Zeus, 2026-11-05).
      - What it built, beyond the line. `bucket_of` finds the band of each rank and the place of
        the rank in it from the bands that it counted in the same snapshot, and reads the time at
        that place among the rows of the band alone. The read walks the time index of the hour,
        with `+elapsed_us`, because the index of the sort by time taken would walk the band
        across every hour of the log, a cost that grows with `retention_mib`. An hour with no
        bands, one of 2^31 questions or more or one with a negative time, sorts the whole hour as
        before, and so does a band that holds fewer rows than its count, which one snapshot never
        gives. The stored blob plays no part: the fold counts the bands from the rows. 300
        random hours, with ties on the edges of the bands, hold the figures to a sort of every
        time of the hour, and a count of the tests says that the bands answered them. The fold of
        an hour of 1,000,000 rows went from 11.8 s to 6.4 s, and `bucket_of` from 7.7 s to 2.3 s
        (`99-reference/benchmarks.md`, "The percentiles of an hour from one band").

## Testing

- **The folding did not move.** Every test of `13-stats.md` passes after task 2. A test that two
  folds give the same buckets covers the new columns too.
- **The remainder makes the sums add up.** 40 distinct types in one hour give 32 rows and `other`,
  and their sum is `queries`. The same for 20 codes and for 2000 blocked names.
- **A blocked name outside the busiest names is ranked.** 1500 busy names and one name blocked 50
  times in one hour: `top-blocked` ranks it first, and `top?kind=domains` puts it in `other`.
- **`exact` names a list that can be wrong.** A range that holds a folded hour with 1200 blocked
  names answers `exact: false`. So does the current hour with 1200 blocked names and no fold yet. A
  range of hours with 10 blocked names each answers `exact: true`. A range that holds an hour an
  older build folded, an hour first folded with `store_names` off, or an hour after a purge of
  `name`, each with blocks, answers `exact: false`.
- **A purge reaches the live read at once.** Fill the live hour, read `top` and `top-blocked` so
  that `Live` holds them, purge `name`, and read again within `LIVE_EVERY`: no name of the purge is
  in the answer. The same for a purge of `client` and `top?kind=clients`. The test shows that
  `Live` held the name before the purge, and a test of the routes asks over HTTP.
- **A live list replaces the folded one.** One row of a name folded, one more in the hour: the name
  counts 2, in `top` and in `top-blocked`. A name that a live hour lifts past the limit is ranked.
- **`exact` of a live hour.** 1200 blocked names in a live hour are not exact, and 10 are, before
  and after a fold of every row. A live hour past `LIVE_ROWS` is not exact, though its folded list
  is whole, and a folded one past it is exact.
- **Authoritative is the AA bit.** A local zone answer, a REFUSED that the server writes, and a
  forwarded answer: `authoritative` counts the first alone, and `local` counts the first two.
- **`failures` matches the filter.** For a set of rows of each kind, `failures` of the hour equals
  the count of `failure=true` over the same hour. `failed` still counts SERVFAIL alone.
- **Devices count names once.** One named client with three addresses and two unnamed addresses
  give `devices = 3`. An hour of rows with `store_clients` off has no `devices`, and an hour with no
  questions has no bucket.
- **An hour of updates clears the new tables.** An hour whose question rows were removed, with
  updates left, keeps no row in the three new tables.
- **Each source and each transport counts once.** One row of each `source` and each `transport`
  gives 1 in each field, and `cached` and `blocked` keep their meaning.
- **The current hour is in the answer.** Rows written now, with no fold: `hourly` answers the hour
  with `counting: true`, and `top` and `top-blocked` list its names. After a fold, the same read
  gives the same counts. Without the live read, the first answer is empty, which is the control.
- **One snapshot.** A fold forced between the read of the buckets and the read of the rows, by a
  hook in the test, does not change the answer: the read sees the database of its start.
- **A live read follows the switch.** With `store_names` off, `top` for the live hour answers the
  list that the last fold left for the hour. It builds no list from the rows.
- **The bounds hold.** A live hour with more rows than `LIVE_ROWS` answers its bucket, and one with
  `LIVE_ROWS` is counted. The steps of SQLite of a read stay under a bound with 5000 rows in the
  hour and 20 000 past a watermark of 0. An hour past the bound that the folding reached reads as
  folded, with more rows waiting in another hour than one walk reads. Two reads at once count the
  rows once, and a read that waits past `LIVE_WAIT` answers the buckets. Two reads within
  `LIVE_EVERY` count once, with a new row between them, and a read past it, or in a new clock
  hour, or after a fold that moved the watermark, counts again.
- **A redaction voids the count.** A count whose snapshot began before a redaction is not kept.
  The writer moves the epoch before it answers, and `QueryLog::redact` moves it where the writer
  ended with no answer.
- **A live read writes nothing.** The file and the watermark do not move across a read.
- **An old bucket keeps NULL.** A bucket from before migration 15, with no new row in its hour,
  answers no `forwarded`, and its `queries` is unchanged.
- **A viewer reads `top-blocked`**, and a caller with no credential does not.

## References

- `03-config-store-and-api/13-stats.md` - the buckets, the folding and the watermark.
- `03-config-store-and-api/12-privacy-levels.md` - what the lists skip and what a purge drops.
- `06-query-log.md` - the identifier of a row, which the live read walks, and `failure=true`.
- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) - the AA bit.
- [RFC 8981](https://datatracker.ietf.org/doc/html/rfc8981) - temporary IPv6 addresses.
- [RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858),
  [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484) and
  [RFC 9250](https://datatracker.ietf.org/doc/html/rfc9250) - the encrypted transports.
