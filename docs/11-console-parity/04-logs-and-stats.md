# Logs and Statistics

Tracked in [#565](https://github.com/bitcldr/tadoru/issues/565).

## What

This feature adds the log and statistics functions of the console of the reference server that
Tadoru lacks.

- The server keeps the recent lines of its own log in memory: 10,000 lines or 4 MiB, whichever
  comes first. `GET /api/logs` reads them by level and by time, newest first, in pages, and a poll
  reads the new lines alone.
- The server can also write its log to a file: one file a day in `STATE_ROOT/logs/`, owner-only,
  kept for `log_file_days` days and within `log_file_mib` in all. It is off by default, because the
  journal or the container runtime keeps the log today.
- `log_resolution_errors = false` drops the lines that report the failure of one resolution, such
  as a name whose alias chain is too long.
- `log_local_time = true` writes the time of each line in the time zone of the machine, with its
  offset, in place of UTC.
- The days to keep statistics are a setting already: `stats_retention_days` of `server.toml`
  (ADR-320). This feature adds no setting for them, and the console uses that one.
- `telemetry_storage = "memory"` keeps the query log and the statistics on a memory mount: the store
  moves to the runtime root, where the server verifies a memory file system with room. Where it
  finds none, DNS keeps running and telemetry is off, with the reason in the health and the log.

A line is one event of the log, as the log writes it. The ring is the set of recent lines in
memory. A sink is a place where the log writes its lines: standard output, the ring and the file.

## Why

The Server log page of the console waits for this feature. Its exit criterion in
`tadoru-console/docs/07-parity/00-phase.md` reads "The Server log page reads the recent lines of
the log by level and by time". Its rows in "Where each function goes" are:

- "The recent lines of the server log", on Monitor, Server log
- "The log file, its days, resolver errors, local time", on This node, Logging and clock tab
- "The days to keep statistics, and statistics in memory only", on DNS, Privacy tab

The row "The recent lines of the server log, by level and by time (11.04)" of
`tadoru-console/docs/99-reference/server-requests.md` names the need. Gap D15 of
`99-reference/admin-portal-gaps.md` says that no route serves the server's own log.

Without it:

- An operator who wants to know why the server refused a change, or why a list did not load, needs
  a shell and `journalctl` or `docker logs`.
- A server with no journal, such as one that a person starts by hand, keeps no log past its
  terminal.
- A busy network fills the log with lines about names that failed upstream, which hide the lines
  about the server itself.
- An operator in another time zone converts each time of the log by hand.
- A server on a memory card writes the query log and the statistics to that card for every query.

## Spec

No RFC defines a server log. Two rules apply:

- [RFC 3339](https://datatracker.ietf.org/doc/html/rfc3339) section 5.6: the form of a time with
  its offset, such as `2026-11-06T17:02:03.123+01:00`. A time in UTC ends in `Z`.
- [RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457): each refusal of the route is a
  problem with a stable rule token.

## Design

Crates: `tadoru` for the log itself, its sinks, the file, the local time and the start of the
telemetry store. `api` for the ring, which the binary writes and the route reads, and for the
route. `config` for the new settings of `node.toml` and their check across files. `state` for the
place of `telemetry.sqlite`, its bound, the backup and the restore. `pipeline` and `resolver` for
the target of the lines of a failed resolution. `packaging/` for the unit file.

The log today (`01-wire-format-and-transports/09-observability-skeleton.md`, ADR-083 to ADR-085,
ADR-326):

- `tracing` with two forms, text and JSON, in one layer, behind a filter that a revision reloads.
- That filter is built by `logging::level_filter`, with a cap beside it that keeps the HTTP and QUIC
  libraries at `info` (ADR-348). A directive that task 13 adds goes to the `EnvFilter` of
  `level_filter` alone, which the file controls. `TADORU_LOG` still wins over
  `log_resolution_errors`, and the cap holds under both.
- Every form writes into one bounded queue, `logging::Pipe`, of 16,384 lines and 8 MiB. One thread,
  `log`, writes the queue to standard output. A thread that logs never waits, and a full queue drops
  the new line and counts it in `dns_log_dropped_total{reason}`.
- The setup token of a first start on a terminal goes through the same queue, outside the log, by
  `Pipe::print` (ADR-326 point 8). The queue also carries the `Flush` of a drain.
- "There is no file appender: the journal or the container runtime keeps the log."

This feature keeps the forms, the filter and the pipe. It changes what the thread `log` does with
an item of the pipe, and that needs the ADR below.

### The items of the pipe (review LG-P-001)

The pipe carries three kinds of item today, and only one of them is a line of the log. Each kind
gets its own variant, so the thread `log` can send each to its own place:

| Item       | From                                         | Goes to                     |
| ---------- | -------------------------------------------- | --------------------------- |
| `Event`    | A form, through `make_writer_for(&Metadata)` | The ring, standard output and the file |
| `Plain`    | `Pipe::print`: the setup token alone         | Standard output alone       |
| `Barrier`  | A stop, and a test that waits for the queue  | Each sink, in order (below) |

- The setup token is a credential. It goes to standard output alone, as ADR-326 point 8 says, and
  never to the ring or the file. A `Plain` item carries no level, no time and no target, so it is no
  line of the log. A test sends a token and holds that standard output has it, and that the ring and
  the file never do.
- An `Event` carries the time of the moment the writer took it, in milliseconds since 1970, its
  level, its target and its octets. A target is cut to 128 bytes, and an event reserves it in the
  budget of the pipe with its line. The target of a record of the `log` crate is the one the record
  names, not the target `log` of the bridge. `make_writer_for` gives the writer the level and the target of
  the event, so no line is formatted twice.

### The sinks of a line

The thread `log` writes standard output today, so a reader of standard output that stops reading
stops the thread. A ring and a file fed by that thread then stop too, at the moment an operator
needs them. So the thread `log` becomes a distributor, and each sink that can wait gets a thread and
a queue of its own:

```
a thread that logs --try_send--> Pipe (16,384 items, 8 MiB) --> log (never waits)
  log --> the ring (memory, a lock that log never waits for)
  log --> queue of log-out (16,384 items, 8 MiB) ---> standard output
  log --> queue of log-file (4,096 items, 4 MiB) --> the file, when it is on
```

- The thread `log` takes each item from the pipe. It puts an `Event` into the ring and hands it to
  each sink queue with `try_send`. It hands a `Plain` to `log-out` alone. It never writes a
  descriptor and never waits for a lock (review LG-P-003).
- The thread `log-out` writes standard output, through the descriptor of its own of ADR-326 point
  1, with the whole writes and the end of a cut line of `Out` (`pipe.rs`). Where its queue is full,
  the line is dropped for standard output alone, and the ring and the file still get it.
- The thread `log-file` writes the file (below). It never writes standard output or standard error.
  Where its queue is full, the line is dropped for the file alone.
- The reasons of `dns_log_dropped_total` gain `stdout_full`, `file_full`, `file_write_failed` and
  `ring_busy`. `queue_full` and `too_large` stay the reasons of the pipe. `write_failed` stays the
  failure of standard output. A new label was rejected, because it changes the series that a
  dashboard reads. Each reason comes with its sink, so the page never shows a reason that nothing
  counts: `stdout_full` with task 5b, `ring_busy` with task 7, and `file_full`, `file_write_failed`
  and a reason of a full file queue with task 11, which turns the file on (decision 531). Until
  then the sink of tasks 9 and 10 keeps counts of its own, which no metric shows. A full file
  queue gets a reason of its own, and `queue_full` stays the pipe's.
- The count of a stalled standard output moves (review LG-A-013). Today a reader of standard output
  that stops reading fills the pipe, and its lines count as `queue_full`. After this feature they
  count as `stdout_full`, and `queue_full` counts only a pipe that the distributor cannot drain. So
  a rule of an alert on `reason="queue_full"` goes quiet for that case. ADR-339 says so.
  `manual/observability.md` gives an alert for each reason, with `file_full` apart. A file at its
  cap counts each line for the rest of its day.
- The warning with the count of what was dropped (ADR-326 point 4) stays with `log-out`.
- The threads `log` and `log-out` start at the start of the server. A start where either cannot
  start fails before it serves, as ADR-326 point 7 says. The thread `log-file` starts with the first
  revision that turns the file on. A failure to start it writes a warning and leaves the file off.

**The bytes and their reservations (reviews LG-P-004 and LG-A-001).** The pipe admits one line of up
to 8 MiB (`pipe.rs`). Each queue has a bound in items and a bound in bytes. Each bound in bytes is a
budget of its own:

1. A thread that logs reserves the bytes of its line in the budget of the pipe, as today (`Held`),
   and for an event the bytes of its target too, which the target cut to 128 bytes bounds.
2. The thread `log` moves the octets into one `Arc<Vec<u8>>`, with no copy. Before it hands the line
   to a sink queue, it reserves the capacity of the line, which equals the length after
   `reserve_exact`, in the budget of that queue. A reservation that fails drops the line for that
   sink, and counts it.
3. Once each sink has its line or its refusal, the thread `log` releases the reservation of the
   pipe. So the budget of the pipe never waits for a stalled sink.
4. A sink releases its reservation after its write, after a refusal of the write, and on an unwind
   of its thread, through `Drop`. It frees its buffer, or drops its handle of the shared one, first,
   and counts a loss before the bytes go back (reviews LO-C-001 and LO-C-002).
5. A line of up to 64 KiB goes into the ring as the same `Arc`. A longer line goes into the ring as
   a fresh allocation of its first 64 KiB, cut on a character, with the mark `[cut at 64 KiB]`. So
   the ring never pins a long line that the sinks have written. The ring counts the octets of what
   it holds, and its backlog too, in its own 4 MiB.

The octets of a line of up to 64 KiB are shared, and each holder counts the whole line. A longer
line is in the ring as its own 64 KiB. Each holder of the ring's own octets counts them too (review
LG-C-005):

| Holder                                   | Its bound of octets                         |
| ---------------------------------------- | ------------------------------------------- |
| The pipe                                 | 8 MiB                                       |
| The queue of `log-out`                   | 8 MiB                                       |
| The queue of `log-file`, and a replay    | 4 MiB                                       |
| The ring and its backlog                 | 4 MiB                                       |
| The snapshot of a read, two at most      | 1 MiB of lines and one line of 64 KiB, each |
| The JSON of a read, two at most          | 1 MiB and the escapes of one line, each     |

A read holds the handles of its snapshot while it writes its JSON. The ring can push out an entry
that a read holds. The octets then stay pinned by the read, and the read counts them in its own
bound, not the ring. So the ring can fill again while two reads hold old pages, and the total still
holds. The octets are at most 24 MiB for the queues and the ring, and about 5 MiB for the two reads,
29 MiB. Beside them, the slots of the queues and the entries of the ring hold about 100 octets each:
16,384, 16,384, 4,096 and 10,256, about 5 MiB at most. The buffers in which `tracing-subscriber`
formats an event stay outside the bound, as ADR-326 says. ADR-326 gave 9 MiB in all, so the log
grows to about 34 MiB at most.

**The stop (review LG-P-008).** A stop drains in order, under one absolute deadline: 2 seconds from
the stop, or 500 milliseconds from a second signal, whichever comes first.

1. The stop puts a `Barrier` into the pipe, in a slot that each queue keeps for control items, so a
   full queue still takes it.
2. The thread `log` passes a `Barrier` to each sink queue after the items before it.
3. Each sink answers its `Barrier` after it wrote the items before it.
4. The stop waits for each answer until the deadline, and then exits. It never joins a thread that
   is blocked in a write. A distributor or a sink that is gone, by a panic, gives no answer, and the
   stop does not wait for it.

The lines that still wait at the exit are lost, as today.

The exit status of a second signal, as built in task 6 and task 6c (`main.rs`):

- One collector holds the one stream of each signal. Its thread waits on them, and a look of the
  start reads them with no wait for a signal, so a look does not wait for the thread (review
  R-ES-001). The look can wait for the lock of the streams, which the thread holds only for reads
  that never wait. The look reads outside the budget of tokio, so a look in a task that spent its
  budget still sees a marked stream (review S6C-3).
- The thread makes the streams, and the start waits until it did. Tokio keeps the handler of a
  signal for the rest of the process. So where the thread cannot start, no stream exists, and
  SIGTERM and SIGINT keep their default action, rather than a handler that nobody reads (review
  LS-C6-001). A panic of the thread after it made the streams stays a known limit: nothing
  restarts the thread, the handlers stay, and only a look of the start still reads a signal.
  Whichever reads a signal takes it as a receipt, and counts and judges it under one lock. So a
  signal that one reader took is never read again by the other. Task 6 had two streams of each
  signal: one for the looks and one for the thread. The stream of the thread gave two signals as
  one where both came before it read. So a look began the stop on the first SIGTERM, the thread
  lost the second one, and the stop did not end (review LS-C2-002).
- The first receipt is published under the lock, so the stop that it begins comes after it. A
  later receipt, or a first one after a stop that began with no signal, ends the process. The
  judge and the start of the stop take the same lock. So the one signal that began the stop is
  never taken for a second one (review LS-C2-003).
- The receipt that ends the stop records a forced stop before the drain of the log. Where the stop
  then ends before the thread calls its exit, the server still ends with status 1 (review
  LS-C-002). Where a look takes that receipt, it wakes the thread, which ends the process (review
  LS-C6-003).
- The tests synchronize on debug marks, not on sleeps (review LS-C6-002).
  `TADORU_TEST_OBSERVE_SIGNALS` counts each signal that tokio broadcast, on streams of its own.
  `TADORU_TEST_MARK_RECEIPTS` writes a line for each receipt, and `TADORU_TEST_MARK_POLLED` marks
  each read of the thread that found nothing to act on. `TADORU_TEST_HOLD_COLLECTOR` holds the
  thread before its first read, and `TADORU_TEST_HOLD_AFTER_POLL` after it.
  `TADORU_TEST_FAIL_SIGNALS_THREAD` stops the thread from starting.
- Two signals that come before either reader reads are still one receipt, as tokio gives them. The
  stop has not begun on either of them then, so it begins, and the next signal ends it.

As built in task 6 (`pipe.rs`):

- Each queue keeps 4 slots for barriers beside its lines. Its channel holds its lines and 4 more,
  and a count of its lines, not the size of the channel, bounds the lines. So a queue full of lines
  still takes a barrier, and a line never takes a slot of a barrier.
- At most 4 barriers are alive at once. A drain takes a slot first, and gives it back when its
  barrier drops, after the answer of the sink. A barrier that a stalled sink holds past the
  deadline of its drain keeps its slot until the sink lets go of it. A drain that finds no slot
  waits for one under the same deadline. The server drains twice at most, at the stop and at a
  second signal.
- The deadline is fixed once, as the drain starts, and covers the wait for a slot, for room in the
  pipe and for each answer.
- "Whichever comes first" holds through two drains, each with its own deadline. The drain of the
  stop has 2 seconds. A second signal starts a drain of its own, with 500 milliseconds, behind the
  barrier of the first where there is one, and the process exits with status 1 at its end. The
  second drain does not shorten the first one, and does not have to. Where the stop ends first,
  the exit status is still 1, as the list above says.
- Each line in a queue holds a permit of the count of its lines, which goes back when it drops: at
  its receipt, after a failed send, or where the channel throws the line away after a panic of
  its reader. So a queue whose reader is gone holds no count, and a later line is lost as
  `writer_gone` (review LS-C-001).
- Each sink answers, then lets go of the barrier. A thread that ends in a panic lets go of it with
  no answer, and the drain ends when every holder has let go. So the drain does not wait for a
  thread that is gone. With no answer at all, it says that the writer is gone. Today `log-out` is
  the one sink that answers, and a sink with a queue of a later task gets a copy of the barrier.

### The ring (review LG-P-002)

`api::logs::Ring` holds the recent lines, a concrete type in `api` with a writer handle for the
binary and a reader handle for the route. `api` is the crate of the route, and the binary depends
on it already, so no edge is new. The formats and the threads of the sinks stay in the binary.

- It holds 10,000 lines or 4 MiB, whichever comes first. A new line pushes out the oldest.
- A line larger than 64 KiB is in the ring as a copy of its first 64 KiB, on a character, with the
  mark `[cut at 64 KiB]` (above). So one line cannot take the ring, or pin a line of 8 MiB.
- Each entry holds `seq`, `at_ms`, `level`, `target` and the `Arc` of its line.
- `seq` grows by one with each line that the ring takes, from 1 at a start. `epoch` is a random
  number of 64 bits, chosen at a start. A cursor is the two together, so a cursor of an earlier run
  is never read as one of this run (review LG-P-015).
- The thread `log` takes the lock of the ring with `try_lock`. Where a reader holds it, the thread
  keeps the line in a backlog of 256 lines, inside the 4 MiB of the ring. A line past the backlog,
  in lines or in bytes, is dropped for the ring and counted as `ring_busy`. So a reader that holds
  the lock never stops the distributor.
- While the backlog holds lines, the distributor waits for the next item of the pipe with a timeout
  of 100 ms, and tries the ring again at the timeout (review LG-A-007). So a line that a reader held
  back reaches the ring within a moment, on a quiet server too.
- A lock that a reader poisoned by a panic is taken back with `into_inner`, and the ring goes on
  (review LG-A-008).
- A reader takes the lock, and filters the entries by their level, their time and their cursor,
  which are fields of the entry and cost no text. It copies the handles of the matching entries
  until they hold 1000 lines or 1 MiB of octets, and then one more line at most. It releases the
  lock before it writes any JSON (reviews LG-P-016 and LG-C-005). So the snapshot of a read has a
  bound of its own, apart from the ring.
- The ring holds what the log writes: the lines that `log_level` and `TADORU_LOG` let through. It
  keeps no quieter level than the log. A restart empties it.

As built in task 7a (`api/src/logs.rs`, decision 459, review LR-P):

- The ring keeps 256 KiB of its 4 MiB free for the backlog. An eviction leaves the lines of the
  ring at 3.75 MiB at most, and the backlog takes what is left of the 4 MiB, in 256 lines at most.
  The room is free once the writer drains the backlog. A second reader that takes the lock before
  that finds the backlog still full.
- A line costs the octets of the allocation that the ring keeps and the length of its target. A
  shared line counts its whole capacity, because the allocation is what the ring pins. A copy is a
  boxed slice of exactly its length, so its cost is known before it is made (review LR-7A-001).
  A buffer past 64 KiB is copied even where its octets fit, so the ring never pins it.
- Every line follows one protocol: its cost is predicted with no allocation, then the writer tries
  the lock, drains the backlog, evicts, reserves the octets, and only then makes the copy of a long
  line and publishes it. So no copy exists before its room.
- A line gets its `seq` as the ring or the backlog takes it. A line that the backlog had no room for
  gets none, so the seqs of the ring have no hole, and a backlog line enters only after the newest
  seq of the ring.
- A panic in the middle of a change leaves the counts of octets above what the ring holds, never
  below. A poisoned lock, and the close of the writer, count them again from the entries. The
  count of the ring that the backlog reads without the lock takes each octet that comes into the
  ring at once, so a drain that a panic stops part way cannot let the backlog take room that the
  ring holds (review LR-7A-V2-001).
- The writer keeps the seq of the last line that it put into the ring. The close drops a line of
  the backlog at or below it with no count, because a panic left it in both, whether or not a
  reader holds the ring then (review LR-7A-002). It then drains the backlog where no reader holds
  the ring, and counts the rest as lost. Where the thread ends in a panic, the ring says that it
  stopped.
- The hooks of a test never make the writer wait: a step is recorded only after a test armed the
  probe, the record is taken with `try_lock`, it keeps 4096 steps at most, and the close records
  nothing (review LR-7A-003).

As built in task 7b (`api/src/logs/read.rs`, review LR-P-003):

- `Reader::read` takes a `Query`: the quietest level, `since_ms` and `until_ms` (the end not
  included), an `Anchor` (`Newest`, `Before` or `After` a `Cursor`) and a `Limit` of 1 to 1000.
  Task 8 turns the seconds of the route into milliseconds.
- A cursor is compared with the oldest and the newest seq of the ring before any arithmetic on it.
  So a cursor of seq 0 or `u64::MAX`, or one past the newest line, reads as any other.
- A cursor of another epoch reads as `Newest`, with `reset`.
- The `Snapshot` holds the handles of the lines in the order of the read, `more` (one more match
  past the last line, in the direction of the read), the newest and the oldest seq of the ring, the
  time of the oldest line, `gap`, `lost`, `stopped` and the epoch. Task 8 builds `LogPage` and its
  cursors on it.
- `Snapshot::newer` is the seq for `after` at the next poll: after a cursor, the newest line of the
  page where more lines match, else the newest line of the ring and never below the cursor; for
  the newest lines, the newest line of the ring; before a cursor, the newest line of the page
  (review LR-7B-002).
- A read takes `stopped` before the lock. The writer sets it after its last change under the lock,
  so a read that says `stopped` holds each line that the ring will ever hold (review LR-7B-001). A
  read takes a lock that a panic poisoned, and reads the ring as it is.

As built in task 7c (`tadoru/src/logging/pipe.rs`, reviews LR-P-002, LR-P-004 and LR-P-011):

- The thread `log` hands each event to the ring before standard output, as the same `Arc` for a
  line of 64 KiB or less. Plain text never reaches the ring. The pipe gives its reservation back
  after both.
- While the backlog of the ring holds lines, the thread tries the ring before each item that it
  takes, plain text and barriers included, and waits for the next item until one interval of
  100 ms after its last try at most. So a held line reaches the ring on a quiet log too.
- An event that never reached the ring counts once in the `lost` of the ring: a refused target,
  `too_large`, `queue_full`, `ring_busy`, and `writer_gone` of a line left in the pipe. Plain text
  and the losses of standard output do not count there. `ring_busy` is in the metric and not in the
  warning on standard output (decision 459).
- When the thread `log` ends, it closes the writer of the ring. Each line of the backlog that a
  reader kept out of the ring counts as `writer_gone` in the metric too.
- The epoch is a random number of the system. Where the system gives none, it is the nanoseconds of
  the clock at the start mixed with the process id, and a clock before 1970 counts as 0. Two runs
  with the same process id at the same nanosecond, such as a restored snapshot of a machine, then
  share the epoch, and a cursor of the old run reads as one of this run. The console can then skip
  lines or show a wrong gap, and it never sees a line that a read does not give (decision 459).

### `GET /api/logs`

The route reads the ring alone (decision 3).

| Parameter | Holds                                                                    | Default |
| --------- | ------------------------------------------------------------------------ | ------- |
| `level`   | The quietest level to give: `error` gives errors, `warn` gives errors and warnings, and on | `info` |
| `since`   | The oldest time to give, in seconds since 1970                           | None    |
| `until`   | The newest time to give, in seconds since 1970, and not that second      | None    |
| `before`  | A cursor: older lines than it, newest first. A page of the past          | None    |
| `after`   | A cursor: newer lines than it, oldest first. A poll                      | None    |
| `limit`   | The most lines in the answer, 1 to 1000                                  | 200     |

`before` and `after` together are a `400`. Without either, the answer is the newest lines, newest
first.

**The answer.** `200` with `LogPage` (review LG-P-015):

- `lines`: each with `seq`, `at_ms`, `level`, `target` and `line`. `line` is the line as the log
  wrote it, in the form of `log_format`, with no line end.
- `older`: the cursor of the oldest line of the page, where older lines match, for the next page of
  the past. Absent where none does.
- `newer`: the cursor to send in `after` at the next poll. `more_newer` is true where more new lines
  match than the page holds, and `newer` then names the newest line of the page. With `more_newer`
  false, `newer` names the newest line that the read looked at, matched or not (review LG-A-002). So
  a poll filtered by a level moves past the lines that it did not take, and never reports a false
  `gap`.
- `reset`: true where the cursor belongs to another epoch, after a restart of the server. The page
  is then the newest lines, and the console starts again from `newer`.
- `gap`: where `after` names a line that the ring no longer holds, the count of lines that left the
  ring between that cursor and the oldest line still there. The console shows that lines are
  missing.
- `oldest_at_ms`: the time of the oldest line that the ring still holds, so the console can say that
  a range reaches past the ring.
- `lost`: the count of lines that never reached the ring since the start: `queue_full`, `too_large`,
  `ring_busy`, and `writer_gone` of the distributor.
- `stopped`: true where the thread `log` ended in a panic. The ring then takes no new line, and
  the console says that the log stopped (review LG-A-008).

The times are filters and the cursors are the order. Lines of one millisecond keep the order of
`seq`.

**The bounds of a read (review LG-P-016).**

- At most two reads of the ring run at once, for the whole server. A third is `429 logs-busy`, with
  `Retry-After: 1`.
- A page stops at 1000 lines or 1 MiB of JSON, whichever comes first, measured after the escapes of
  JSON. So a page of short lines and a page of long lines each stop, and `more_newer` or `older`
  says that more match. The ring holds 4 MiB, so the bound of 1 MiB is reachable (review LG-P-020).
- The permit of a read lives with the bytes of its page until the body of the answer is sent, so a
  slow reader holds its permit and no other copy. A client that goes away frees the permit.
- A page waits 30 seconds at most from the moment it is built (decisions 473, 474 and 521). The
  bytes of the page are held by the watch of its connection (`api::logs::Watch`), which the
  socket and the doors put in each request. A page still not sent at its deadline loses its bytes
  and its permit at once, and its connection closes gracefully: a GOAWAY on HTTP/2, so the other
  streams in flight get up to the shutdown bound of 10 seconds to finish, and a close after the
  answer on HTTP/1.1. At the bound the connection drops, and a stream that has not finished loses
  its answer. A client that holds back the credit of its whole connection can keep a stream from
  finishing, and the server cannot override that (review LB1-G-001). The deadline bounds how long the server keeps
  the bytes of a page, from its build, however fast they go. The buffers of the transport can
  still hold its last chunks after the deadline, so a client can finish a page a moment later. A
  client that reads less than about 47 KiB a second can lose a page of 1.38 MiB, and asks for
  fewer lines with `limit` (review LB1-F-004).

**The rest.**

- `400` for a parameter that does not read, a cursor that does not read, a `limit` out of range,
  `since` past `until`, or `before` with `after`.
- `401`, `403`, `429` and `503 accounts-busy`, as on every route.
- The role is `operator` or `admin` (decision 1, Zeus decision 281). A viewer gets `403`. The log
  holds the names of accounts, the addresses of clients and the paths of files. A line of an
  alias chain names the query only where `store_names` is on, as the code holds today
  (`pipeline/src/lib.rs`). `manual/accounts.md` names the power, and
  `03-config-store-and-api/12-privacy-levels.md` names the route.
- No command uses the route, so the kernel's word on the socket proves nobody for it (ADR-093
  point 2). An operator on the machine reads `journalctl` or the file.
- No entity tag, because the ring moves with each line and no revision.

The console filters on the server and never in the browser (console ADR-015), and polls with
`after` while its tab is visible (console ADR-009).

As built in task 8a (`api/src/logs/page.rs`, reviews LR-8P-005 to LR-8P-008, decision 473):

- A cursor is written `<epoch>-<seq>`: the epoch as 16 lower-case hex digits, and the seq in decimal
  with no leading zero. So each cursor has one text, and any other text is a `400`.
- `decode` reads the whole query. A key given twice is a refusal of the extractor. Each refusal
  names its parameter. `since` and `until` are seconds in decimal digits alone, and turn into
  milliseconds with no overflow. Property tests cover the whole decode in place of a fuzz target.
- The page is built from the anchor that the read used, so a page after a cursor of another epoch
  takes the rules of the newest page.
- The bound of 1 MiB counts the whole JSON of the page, its envelope and cursors included. The page
  stops at the first line that takes it to 1 MiB or past it, and that line is the last one
  written. The JSON is counted first, then written once into a buffer of exactly its size, from
  views that borrow the lines of the snapshot.
- `older` and `newer` are absent where they have no value, never `null`. A read with no cursor gives
  the newest page. `reset: true` means drop the loaded lines and start again from `newer`. A poll
  gives no `older`, and one that the bound cut before its first line keeps its cursor in `newer`.
  After a cursor, `newer` never falls below the cursor, so an empty ring keeps it. Before a
  cursor, `newer` is the newest line of the page, and absent where the page is empty.

**The characters of a line (reviews LG-P-020 and LG-A-023).** The text form is set with
`with_ansi(false)`. So the formatter writes no colour codes of a terminal. Standard output shows
colours today, because the feature `ansi` of `tracing-subscriber` is on by default. It shows none
after this feature, and `manual/observability.md` says so. A field of an event can still hold a
control character, such as a line end in an error from outside. The text form writes it as it is, as
it does on standard output today. The JSON of the route escapes it. The file holds it as standard
output does.

### The log file (decision 2, Zeus decision 282)

`node.toml` gains two settings:

| Setting         | Default | Range            | What it does                                                    |
| --------------- | ------- | ---------------- | --------------------------------------------------------------- |
| `log_file_days` | `0`     | 0 to 365 days    | How many days of log files to keep. `0` writes no file          |
| `log_file_mib`  | `256`   | 16 to 65536 MiB  | The most room that the log files take in all                    |

A revision applies both, with no restart. A revision that lowers either applies the prune at once
(review LG-P-005).

**The lines of the start (review LG-A-015, decision 11).** The file starts at the first revision
that turns it on. The lines of the start come before it. So when the file turns on, its thread first
writes the lines that the ring holds since the start, oldest first. Then it goes on with new lines.
A line that left the ring before is not written, and the file says how many in one line.

The boundary of the replay (review LG-C-006). The distributor alone draws the line between the two,
because it handles every line in order. "As built in task 11" below spells out the way through
the `Wanted` cell and `Writer::next_seq`. A start
that fails before its first revision writes no file. A panic message and the last error line of a
start that fails go to standard error alone (ADR-327). So they are never in the file, and
`manual/observability.md` says so.

**The files (review LG-P-006).** The files are `STATE_ROOT/logs/tadoru-YYYY-MM-DD.log`, one for each
day. The day is the day in UTC, or in the time zone of the machine where `log_local_time` is on.

- The directory is made with mode 0700, and opened without following a link. It is held open, and
  each file is opened relative to it (ADR-030).
- Each file is opened with `O_NOFOLLOW`, `O_NONBLOCK`, `O_APPEND` and `O_CREAT`, with mode 0600, so
  a link or a pipe at its name is never followed or waited on.
- After the open, the descriptor must be a regular file, owned by the user of the server, with one
  link. A file with group or other bits is set to 0600. A file that fails any other of these checks
  is closed and left as it is. The file stays off until the next day or the next revision, with a
  warning. A hard link to a file elsewhere has two links, so it is refused.
- The files are owner-only, because a line can hold the names of accounts and of queries, and the
  storage layout keeps those from the group of the service.
- A restore never brings a file of `logs/` (below, "Backup, restore and rewrite").

**The writes (review LG-P-007).**

- A line goes in the form of `log_format`, with a line end, through `Out` of `pipe.rs`: each write
  is whole, with the writes repeated after a short write and after `EINTR`.
- A write that stops after a part of a line leaves a cut line. The next line starts with a line end,
  so the cut line is one broken line and the next one is whole. The bytes that went in count against
  the cap.
- At each open, a file whose last octet is not a line end gets one first. The thread reads that
  octet through a second descriptor opened for reading. So the tail of a crash of the process is one
  broken line.
- The thread syncs nothing. A log line is best effort (ADR-326 point 3). A crash of the process
  keeps each line that was written. A loss of power can lose the lines of the last seconds. It can
  also leave a tail of zeros that the file system wrote, and the file says nothing about it.
- A write that fails, such as on a full disk, drops the line and counts it as `file_write_failed`.
  The thread tries again with the next line.

**The cap (review LG-P-005).** The thread keeps the total of the managed files: their sizes at the
last prune, plus each byte it appended since.

- Before each write, it checks that the total and the line, with its line end, fit `log_file_mib`.
- Where they do not, it deletes the oldest file other than that of the day, and checks again.
- Where only the file of the day is left, or a deletion fails, it takes no line for the rest of the
  day, counted as `file_full`, with one warning.
- A file of the day that is already past a lowered cap takes no line for the rest of the day.
- Where the file of the day alone, with the line, is past the cap, no older file is deleted,
  because no deletion can make room. The history stays, and the day stops (decision 540).
- The free room of the file system of the state root has a floor (review LG-A-019): 5% of the file
  system or 256 MiB, whichever is smaller. Before each write, the room that `fstatvfs` of the held
  directory gives must hold the floor plus the write (review LG-C-004). The write has up to four
  parts: the line, its line end, the line end that ends a pending cut line, and the line end of a
  tail repair at an open. Where the room is under the floor, the thread takes no line, counted as
  `file_full`, with one warning. It looks again at each new day and each minute. So the log never
  fills the disk that `control.sqlite` and the generations need.
- A line larger than the room above the floor, on a disk above the floor, is dropped and counted
  apart from the stops, with a warning of its own at most once an hour. It does not stop the file,
  so the next line can go in, and large and small lines in turn give no warnings that alternate
  (decision 540).
- The prune by days deletes the files older than `log_file_days`, at each new day, at a revision,
  and at a start. It never deletes the file of the day, and never touches a name that does not match
  `tadoru-YYYY-MM-DD.log`.
- The days count back from the newest managed file or from today, whichever is earlier, not from
  the clock alone (review LG-A-022, decision 542). So a file named in the future, after a clock that
  ran ahead, does not prune the real history. A file that this run wrote is pruned by days only
  once its day is before the kept days and `log_file_days` times 24 hours of monotonic time passed
  since its last write (decision 542). A board with no clock of its own can start at an old date
  and write `tadoru-1970-01-01.log`. It keeps that file after the time client steps the clock, for
  `log_file_days` days of the run.
- The cap deletes the oldest files by name, a file named in the future last.

**Its warnings (review LG-P-003).** The thread `log-file` writes its warnings as events of the log,
through the pipe, at most one a minute. So they reach standard output through `log-out`, and the
thread never waits on standard output.

`log_file_days = 0` after a time with files stops the file. The files stay as they are, until the
prune of a later revision with a number of days.

As built in task 9 (`tadoru/src/logging/file.rs`, plan pass LF9-P, decision 531), with no setting
yet:

- One worker, the thread `log-file`, opens the directory and each file on its own thread, so no call
  of the file system runs on the distributor or on a thread that serves. Nobody joins it, so a
  shutdown never waits on a write that stalls, and the lines in its queue at the exit are lost with
  no count. Task 11 starts it once and sends its later changes to the same worker, so no two
  writers ever append to one file.
- The worker takes a queue of its own, not that of `log-out`: the bytes of a line and the barrier
  of a drain. The budget of that queue, and its claim that settles once on each outcome, are task
  11's.
- The trust boundary: the start checks the state root, the worker opens it by its path, and root
  and each process of the service's uid are trusted. A directory or a file whose mode is open to
  others is narrowed through its held descriptor (0700 and 0600), with no promise to revoke a
  descriptor opened before. A directory of another owner, or a failed narrowing, is refused. A
  refused directory is opened again at each new day, with a warning that names `logs`, so a short
  failure does not turn the file off for the life of the process.
- The day of a line is the day at which the worker takes it from its queue, so a line of an event
  just before midnight can land in the file of the next day. Task 11's manual says so. The days run
  from 1970-01-01 to 9999-12-31, and a later day refuses its file. The name comes from
  `tadoru_core::retry::civil_from_days`, which is public now.
- The last octet of a file is read through a second descriptor of the same inode, once, retried
  after an interrupt. An end of file there, an error, or a name that moved to another inode refuses
  the file for the day, with nothing appended. A repair of the tail is the line end that the next
  write starts with, so it is written once, also after a failure.
- A refused or failed line fails the next barrier, also where the day changes in between.

As built in task 10 (`tadoru/src/logging/file/room.rs`, plan pass LC10-P), with no setting yet:

- The limits are a byte cap and a count of days of at least one. They come with the start of the
  worker, and a control item of its queue changes them. New limits apply at once, before any line:
  an inventory, the prune by days, and the cap.
- A managed file has a name that reads back as a day, and is a regular file of the server's uid
  with one link. An entry with the name of a day that is not such a file is left as it is, out of
  the total, with one warning (Q1).
- Each inventory reads the directory from its first entry, through a new descriptor of `.`. It
  counts only after a whole scan. A scan or an `fstat` that fails, or a sum that does not fit, makes
  the sizes unknown. Then each line counts as `file_full`, until an inventory a minute later reads
  them.
- A deletion checks the entry again just before `unlinkat`: its type, its owner, one link, the
  same inode and the same size. An entry that changed stays, and the inventory runs again. No check
  stands against a writer of the directory between the check and the deletion. Root and the
  server's uid are trusted, as in task 9.
- The write has at most two parts in the code: the line with its line end, and one pending line
  end. A cut line and a tail repair set the same flag, so they cannot both wait. After a write that
  fails, the size of the file comes from `fstat`, so a cut write counts the octets that went in.
- Where the file of the day alone is past the cap, the day stops, and the older files stay,
  because no deletion brings the total under the cap (decision 540).
- The floor: a query of the free room that fails, or figures that do not fit or are zero, stop the
  file for a minute, as a disk under the floor does (Q2). A line larger than the room above the
  floor, on a disk above it, counts as `too_large`, apart from `full`. Its warning comes at most
  once an hour, and it leaves the state of the stops as it is, so the next line can go in
  (decision 540). The floor comes before the cap, so no file is deleted for a line that the floor
  then drops (review LC10-A-008).
- The minute of a pause and of the warnings follows a monotonic clock, so a step of the wall clock
  does not move it. The names of the files follow the wall clock.
- The prune by days counts back from the newest managed file or from the day of the clock,
  whichever is earlier (decision 542). At a start it runs before the file of the day opens, so the
  files of an earlier run keep their days. At each new day, it runs after the new file opens, also
  where the file of the day before was refused. It never deletes the file of the day or the held
  file. A file to which this run appended an octet stays until `days` times 24 hours of the
  monotonic clock passed since its last write. A failed write whose size cannot be read counts as
  one that appended. The cap can delete the earlier days of this run, but never the held file or
  the file of the clock's day.
- The log file sits beside the applier as `logging::FileSwitch`, which the applier calls at each
  commit. The pipe keeps the latest wanted state in a cell, as the pipe `Pipe::want_file` writes
  it, and the distributor reads it from one `Wake` item. The distributor draws the boundary at
  `S = Writer::next_seq()` at the On, so each line after that has `seq >= S` and goes live. The
  replay covers `[from, S)`, where `from` is the first seq that the file never got (`None` at the
  first On, and the first live seq of the time off at a later On).
- Where an Off cuts an On short before the ring's lock is free, the distributor keeps the unfinished
  replay range for a later On. The live lines of the pending time that the Off then sent to the
  worker go into a set of their exact ring seqs, and a later replay leaves each of those seqs out
  (decision 550, reviews LF11-001 and LF11-C-001). A barrier takes no seq, and neither does a line
  that the ring never took or lost as `ring_busy`, so such a line is not in the set and a later
  replay can still write it. The seqs stay across a second and a third interrupted On, so an
  earlier one is never replayed again (review LF11-C-002). The set holds at most the lines of the
  ring, 10 000 seqs. Past that bound the lowest seqs go first, which the ring has almost surely
  pushed out too. Where the ring still holds such a line, that one line goes into the file twice.
  A later On replays both: the unfinished range of the earlier On, and the lines of the time off.
- A `Closed` that coalesces with an unread `Open` keeps the `Open` limits, so the lines queued
  before the close see them. The worker applies these limits before it closes, and a later `Open`
  opens the file again with them (decision 550). So a line that the distributor admitted under
  new limits sees them at the worker, and never fails as `file_full` for the limits of a revision
  before it.
- Every warning of the cap, the prune and the floor goes out through one place, which counts it.
  Each kind has its own limit: the stops, the failed prunes and the entries left out at one a
  minute, and a line too large at one an hour. Within its limit, a later warning of a kind takes
  the place of the one that waits, so the latest change of state goes out once the minute passes.
  Entries left out since the last warning add up into one, with their number. A scan that fails is
  the stop for unknown sizes, so a scan that fails again does not warn again. The warning of a
  deletion that failed names the file and the error. Task 11 sends them through the pipe (reviews
  LC10-003, LC10-A-004, LC10-A-005 and LC10-A-007).
- The worker counts, for task 11, each line that a stop kept out as `full`, each line too large
  for the room above the floor as `too_large`, each deleted file, and each warning. Task 11 gives
  both kinds of line the public reason `file_full`.

As built in task 11 (plan pass LF11-P, decisions 546 and 547):

- `logging::FileSwitch` sits beside `logging::Log` in the applier. Each commit writes the wanted
  state, with a revision that only grows, into a cell of the pipe, and wakes the distributor with
  one `Wake`. The pipe keeps one slot of its own for it, so a revision never waits, a burst folds
  into the latest one, and an older revision never replaces a newer one. The worker starts once, at
  the first revision with days above 0. A start that fails warns, and the next revision tries
  again.
- The distributor sends each command to the worker in the order of the lines, through a cell of the
  worker and one command item, which reads the latest. A `Closed` that the worker reads ahead of a
  line sent before it still writes the line, and the worker lets go of its file and its directory
  once its queue is empty. A close keeps a failed write for the next barrier, and keeps the days of
  this run. Each `Open` clears a refused day, so a repaired file opens at the next revision, also
  with the same limits.
- The queue of `log-file` has 4 096 lines and 4 MiB, with slots for the barriers and one for a
  command. Each line holds a claim in that budget, which the worker settles once: `file_full` for a
  stop of the cap, the floor or unknown sizes, and for a line too large; `file_write_failed` for a
  failed write and for a refused day (decision 546); `file_queue_full` for a full queue; and
  `writer_gone` for a worker that is gone. These losses count in the metric alone, not in the
  warning of standard output.
- A barrier passes a copy to the file, so a drain waits for the file too, within its deadline.
- The switch On draws its boundary at the next seq of the ring, which takes no lock. While the
  replay waits for the lock of the ring, each live event and barrier waits in a queue of the
  distributor, inside the budget of the file, and goes to the worker after the replay. So the file
  gets the lines of the libraries and the lines that the ring lost as `ring_busy`. The replay holds
  the newest lines that fit the room left in the budget, with no hole, and counts the rest as
  `file_queue_full`. A later On replays only from the seq at the last Off (decision 546). An Off
  while the replay waits sends the waiting lines, and the replay of that time is lost for the file.
- The summary event of the replay has four counts: `written`, `unavailable`, `excluded` and
  `failed`, at `info` where none is missing and at `warn` otherwise (decision 546).

### Local time (decision 4, Zeus decision 284)

`log_local_time` in `node.toml`, `false` by default, writes the time of each line in the time zone
of the machine, with its offset: `2026-11-06T17:02:03.123456+01:00`. A revision applies it.

- The forms take a timer of their own in place of the default timer of `tracing-subscriber`. It
  formats the time with the offset that a cell holds, so a line does no lookup of a time zone.
- A task of the binary finds the offset each 10 seconds, and at each revision that turns the setting
  on. It uses the `time` crate that `Cargo.lock` holds already (0.3.55, through `x509-parser`), with
  its feature `local-offset`: `UtcOffset::local_offset_at` reads the zone through `localtime_r` of
  the C library, which reads `TZ` and `/etc/localtime`. That function holds no refusal for a process
  with several threads in this version (review LG-P-017). The `LocalTime` of `tracing-subscriber`
  warns of an older rule, and it looks the offset up for each line, so it is not used.
- No zone (review LG-A-014). `localtime_r` gives the offset 0 with no error where the machine has no
  zone, which looks the same as a real UTC zone. So the task finds "no zone" itself: `TZ` is unset
  and `/etc/localtime` is missing, or `TZ` names a file that is not there. Then the lines carry UTC,
  with one warning at the start and at the revision that turns the setting on.
- A change of the zone of the machine shows after a restart. The C library reads the zone once, so
  `localtime_r` sees a change of the clock for summer, and not a new zone. The manual says so.
- The tests of the finder run in a child process with `TZ` set, because the edition of the crate
  makes `std::env::set_var` unsafe, and `unsafe_code` is denied. The tests of the timer give it the
  cell of the offset directly.
- Across a change of the clock for summer, a line can carry the old offset for up to 10 seconds. Its
  time and its offset still name the right moment, because the timer writes the time in the offset
  that it writes.
- The ring keeps `at_ms` in UTC whatever the setting. Only `line` shows the local time. So the
  filters of the route never depend on a time zone.

As built in task 12 (`tadoru/src/logging/zone.rs`, `config` `node.rs`):

- `log_local_time` is a bool of `node.toml`, with no limit and no restart. The `time` crate comes
  into the workspace as a direct dependency with `default-features = false` and the feature
  `local-offset`. The lock held `time` already, but the feature also adds the crate `num_threads`,
  which `time` uses to decide whether `tzset` is safe. `UtcOffset::local_offset_at` itself refuses
  nothing for a process with several threads, which the test of eight threads holds.
- One `Zone` is a cell of the offset in seconds, or "UTC with a `Z`" for off. `Log` makes it, and
  `Log::zone()` hands it to `FileSwitch::in_zone` (two lines of `main.rs`), and so to the thread
  `log-file`. The timer `Stamp` of both forms reads it for each line, and `Day::in_zone` reads it
  for each line of the file. The ring takes `at_ms` from the clock as before, and the test
  `the_ring_keeps_at_ms_in_utc_under_a_local_zone` holds it.
- The offset is in the cell as soon as a revision turns the setting on, and the thread `log-zone`
  finds it again every 10 seconds, only where the cell is still on (`try_update`, so a find that a
  revision overtook cannot turn the setting on again). The thread starts once, and ends when the
  last copy of the cell is gone.
- The finder asks first whether the machine has a zone, by the rules of the library for `TZ`: unset
  gives the file `/etc/localtime`, empty is UTC on purpose, otherwise a file by an absolute path or by
  a name under `TZDIR` or the usual directories, and where no file exists a value with no colon that
  starts as a rule of POSIX (`CET-1CEST,M3.5.0,M10.5.0/3`, `UTC0`) still counts. A value that is none
  of these gives UTC in the library, and no zone here, with one warning. The warning never names the
  value of `TZ` (task 8s).
- A line writes `+hh:mm`, and `+hh:mm:ss` for an offset with seconds, so the time still names the
  right moment. No zone writes `+00:00`, and off writes `Z`.
- The day of the file follows the cell, so the file of a day ends at local midnight. A revision that
  changes the setting can move the day of the file by one. While the setting is on, the prune by
  days and the cap keep the file of the day in UTC as well as the file of the local day (review
  LT-A-003), so the change never deletes the file of a day that still runs in UTC. They also keep
  the held file and the files of this run, as before.
- The offset in the cell is always what the library gives. The finder asks whether the machine has
  a zone only for the warning, at the revision that turns the setting on. So a zone file that goes
  away later changes nothing until a restart (review LT-A-002). The rules of `TZ` are those of the
  C library: a leading `:` is dropped and the rest is a file or a rule, and a `TZDIR` that is set
  is the only place of the zone files (review LT-A-001).
- `jiff` was the first plan. ADR-339 records that the `time` crate does the work with a dependency
  that exists, and that `jiff` comes in only where a test shows that `time` cannot do it.

### The errors of a resolution

`log_resolution_errors` in `node.toml`, `true` by default. With `false`, the log drops four lines
that report a fault of one answer: three about an alias chain, and one about a reply that changed
the case of the question. A revision applies it (review LG-A-020).

The lines (review LG-P-021). Each takes the target `resolution`, in place of the path of its module:

| Event                                                                  | Where                   | Name in the line |
| ---------------------------------------------------------------------- | ----------------------- | ---------------- |
| An answer whose alias chain is longer than the server tests            | `pipeline/src/lib.rs`, `Cut::TooLong` | Only with `store_names` on |
| An answer with two aliases of one name                                 | `pipeline/src/lib.rs`, `Cut::Ambiguous` | Only with `store_names` on |
| An answer whose alias owns other data                                  | `pipeline/src/lib.rs`, `Cut::Crowded` | Only with `store_names` on |
| A reply that changed the case of the question                          | `resolver/src/client.rs`, `noticed` | Only with `store_names` on, and only for the client's own question and the steps of its walk (task 3). The questions the server asks for itself never name it |

The lines about the server itself keep their targets. Examples are a route that strips the
signatures of the root, and a source address that a query cannot take. A forwarder that stays down,
and a root or anchors that cannot be fetched, are others.

Some lines of one resolution keep their targets too, each for its reason (review LG-A-020):

| Event                                              | Where                          | Why it stays |
| -------------------------------------------------- | ------------------------------ | ------------ |
| An answer that failed DNSSEC validation            | `pipeline/src/lib.rs`, at `debug` | A security event, at a level that is off by default, with its guard of `store_names` |
| The two refusals of rebinding                      | `pipeline/src/lib.rs`, at `warn` | Security events, which say that an answer pointed inside the network, with their guards of `store_names` |
| A name server that answered for a zone it does not hold | `resolver/src/iterate.rs`, at `info` | A fact about a server, written once for each interval of `lame_interval_minutes` |

- The filter adds the directive `resolution=off` while the setting is false. So the lines are not
  formatted at all.
- A filter by module, such as `TADORU_LOG=pipeline=debug`, no longer reaches these four lines, which
  then follow `resolution=...`. `manual/observability.md` says so.
- `TADORU_LOG` wins over the file, as for `log_level` (ADR-084). Where it is set, the setting
  changes nothing, and the log says so once, as it does for `log_level`.
- The line of a reply in another case named the question whatever `store_names` said, because
  `resolver` did not read the switch (review LG-A-005, Zeus decision 291). This feature writes the
  log into a file and serves it, so it fixes that line. `resolver::Request` gains `store_names`,
  which the pipeline sets from the policy of the query. `noticed` writes the name only where it is
  true.
- At `trace`, the event `routing` (`pipeline/src/lib.rs`) names every query, whatever `store_names`
  says, as it does today. `manual/observability.md` and `manual/query-log.md` say that a log at
  `trace`, its ring and its file name every query.

As built in task 13 (`resolver::RESOLUTION_TARGET`, `tadoru/src/logging.rs`, `config` `node.rs`):

- `resolver` holds the constant `RESOLUTION_TARGET`, `"resolution"`, and the four events use it as
  `target:`. `pipeline` has three of them (`Cut::TooLong`, `Cut::Ambiguous`, `Cut::Crowded`), and
  `resolver/src/client.rs` has `noticed`. The guard of `store_names` stays as it was at each of them.
  The `resolver::Request` switch of the case line landed before (review LG-A-005).
- `log_resolution_errors` is a bool of `node.toml`, `true` by default, with no limit and no restart.
  It is on `GET` and `PATCH /api/node`.
- `level_filter(level, ResolutionLines)` gives `info` or `info,resolution=off`. A directive of the
  filter drops the line at the callsite, before any form and before the ring. `Log::apply` reloads
  the filter where the setting changes, with the level in force, and keeps the setting in a cell that
  it writes where the filter took it, so a failed reload is tried again at the next revision, and
  also where the environment fixes the filter, after the warning, so the warning comes once per change.
- Where `TADORU_LOG` is set, `apply` leaves the filter alone and writes one warning for each change
  of the setting. A revision that repeats the value says nothing more.
- The ring takes the target `resolution` as the server's (`of_the_server`), because its crates write
  it. `SERVER_CRATES` stays the list of the crates.
- The start builds the filter with the setting on, and the first revision applies the setting. So a
  line of the four events that the start itself writes before that revision is kept. The start reads
  no more of `node.toml` for this (`on_disk` still gives the level and the format).

### Statistics in memory (decisions 5 to 7, Zeus decisions 285 to 287)

`telemetry_storage` in `node.toml` is `disk`, the default, or `memory`. With `memory`,
`telemetry.sqlite` and its side files live in the runtime root, on a memory file system that the
server verifies. The store is the same SQLite store, with the same code, the same snapshot of the
fold (ADR-325) and the same rules of redaction (ADR-324). Only its place changes.

**The directory of the store (review LG-A-018).** Two state roots can share one runtime root. The
code calls that a known misconfiguration (`api/src/lib.rs`, `bind`). So in memory mode the store is
in a directory of its own state root: `RUNTIME_ROOT/telemetry-<id>/`. `<id>` is a random number of
128 bits that the state root holds in `telemetry.place`. Each server opens and deletes only in its
own directory, and never touches a directory of another id.

**The requested and the effective place (reviews LG-P-013 and LG-A-010).** The requested place is
what `node.toml` of the running generation names. The effective place is where the store that runs
is. A change of `telemetry_storage` waits for a restart, so the two can differ while it waits. The
health names both.

`STATE_ROOT/telemetry.place` records the effective place in three parts: the word `state` or
`runtime`, the id, and the identity of the directory of the store. The identity is its device and
inode at the time of the write. During a change of place it also records a pending cleanup: the old
place, its id and the identity of its directory (review LG-C-001). The cleanup is cleared once the
old copy is gone.

- The start writes it as `aging.clock` is written: a `.new` file, a sync, a rename and a sync of the
  directory. So a loss of power leaves the old file or the new one, never a torn one. As for
  `aging.clock`, a start deletes a `telemetry.place.new` that a crash left.
- A missing file means the state root. That is every install of today at its upgrade, and the start
  then writes the file with a new id.
- A file that does not read means that the place is not known. The start deletes nothing and
  never writes over the file, and the health gives `old_copy` with the reason. On the disk the store
  runs in the state root. In memory mode telemetry is off (`place_unread`), because the store has no
  id without the file (Zeus decision 662). The warning of the start names each directory
  `telemetry-<id>` of the runtime root that the user of the server owns. A person resets it with the
  server stopped: they delete the file, and the directory of this server among those, whose id the
  damaged file can still show. The old
  directory keeps its room on the mount until a reboot. On a mount sized just past
  `telemetry_memory_mib`, telemetry then stays off at the next start (review A339-004).
- The identity and the boot serve one question: whether the directory of the store is still the
  one that the file names. The file records the boot of Linux (`/proc/sys/kernel/random/boot_id`)
  beside the identity, for the effective place and for a pending cleanup (Zeus decision 672). After
  a reboot `/run/tadoru` is new, and a new tmpfs can give a new directory the device and the inode
  of the old one, so an equal identity alone proves nothing. A start knows a reboot by the directory
  that it made where the file named the runtime root, and by a boot that differs. The store of the
  run before went with the reboot, and there is nothing to delete. The start makes a new store. The
  server never deletes an old copy (ADR-363). The look of task 17 takes a directory in memory as the
  old copy only in the boot and the identity that its record keeps (review SR-A-015).
- `tadoru backup` and `tadoru rewrite` take the query log only where `telemetry.place` names the
  state root or is missing, and leave it out or refuse it in memory mode (decision 720, ADR-365,
  task 18b).

Each reader of the store in the server reads the effective place: the writer, `GET /api/queries`
and the stats routes.

**The memory mount.** A start in memory mode runs three checks before the store opens (decision 7).
Reviews LG-P-011, LG-P-014, LG-A-003 and LG-A-009 shaped them. Each runs on the held directory of
the runtime root:

1. Its file system must be `tmpfs`, by `fstatfs`. `ramfs` is refused: `fstatvfs` gives it no free
   room, and it has no size, so nothing bounds the store there.
2. Its free room by `fstatvfs`, plus the octets of the files of this store that the mount holds
   already, must hold `telemetry_memory_mib`. So a store that a restart kept counts as room that the
   store has, and a start after a restart does not turn telemetry off.
3. The runtime root and the state root must be two directories: two identities.

**What the checks trust (Zeus decision 624, reviews SS-C-001, SS-C-002 and SS-A-003).** The
runtime root is trusted to the account of the server and to root, as the state root is. The
checks hold the directory of the store, and check it before and after each open. But SQLite opens
a file by its path, so either account can still swap the directory or the file between a check
and the open:

- the writer can then open a hard link to another file of the mount;
- a reader can open a foreign store, which a swap back hides from its second check;
- SQLite opens `-wal` and `-shm` by path at the first statement, after the checks, so they can be
  put elsewhere.

The checks catch a mistake, such as a remount or a directory moved by hand. They are no wall
against those two accounts, which can write the store anyway. No open of SQLite of its own is
built for it.

Where any check fails, DNS keeps running and telemetry is off: no query log, no statistics, and no
file on the disk in its place. The health gives `telemetry: off` with the reason, and the log writes
it at the start. There is no fallback to the disk. A memory mode that writes to the disk breaks the
reason for the setting.

The words "memory" and "never on the disk" say what they can (review LG-P-014). The store is on a
memory file system. The kernel can still write its pages to a swap device, which the server cannot
stop, and the manual says so. In memory mode the store sets `temp_store = MEMORY`, so SQLite writes
no temporary file elsewhere.

The mount (Zeus decision 289). The shared `/run` of a machine holds the files of every service, and
is often a small share of the memory. `manual/install.md` recommends a `tmpfs` of its own for the
store, sized past `telemetry_memory_mib`, and says how to mount one. It is mounted at the runtime
root itself, `/run/tadoru`, not below it: the directory of the store must be on the device of the
runtime root (task 15a1), so a mount below it is refused (decision 785, Q7).

**The room (reviews LG-P-010, LG-P-011 and LG-A-004).** `telemetry_memory_mib` in `node.toml` is 16
to 4096 MiB, and 64 by default, and a change of it waits for a restart. It is the room of the mount that the store can take: its file, its
`-wal`, its `-shm` and its free pages. The data that the prune keeps takes three quarters of it: the
bound of the data is the smaller of `retention_mib` and three quarters of `telemetry_memory_mib`.

- The writer holds the allowance itself (review LG-C-003, Zeus decision 295). A mount larger than
  the allowance, or the shared `/run`, gives `SQLITE_FULL` only at its own end, which is room that
  other services need. So before each batch, the writer measures the files of the store: the main
  file, `-wal` and `-shm`. It adds the bound of the batch. Where the sum passes
  `telemetry_memory_mib`, the writer writes no row of telemetry. Zeus decision 664 replaced the 4
  MiB of decision 295 for memory mode: a batch is cut where its bound fits a reserve of the smaller
  of 4 MiB and a sixteenth of the room, and "As built (tasks 16d1 to 16d4)" gives the bound. It
  counts each row that it drops, and the health gives `full` with the reason. It runs a checkpoint,
  and writes again once the files are back under the allowance. DNS is never held by it.
- `journal_size_limit` truncates the WAL to an eighth of `telemetry_memory_mib` only after a
  checkpoint. A reader with an open snapshot pins the WAL, so a checkpoint cannot truncate it while
  the reader runs. The readers keep the time bounds that they have today, which bound how long a WAL
  stays pinned. The fold holds its snapshot 10 minutes at most (`TIME_CAP`,
  `state/src/telemetry/folding.rs`). A read of a route runs inside the 35 seconds of a request. A
  statement that a request gave up on ends with its statement. While a reader pins the WAL, the
  writer stops at the allowance, as above, so the files never pass it by more than one batch.
- A copy migration of the store, such as migrations 10 and 18, needs about twice the table and 8 MiB
  more (`state/src/telemetry/room.rs`). In memory mode, that room can pass
  `telemetry_memory_mib` less what the store takes now. The start then drops the store, and starts
  it empty at the new version. A log line and the health give the reason (decision 8). The store in
  memory is volatile anyway, and a migration that never fits is a store that stays off for good.
- `tadoru rewrite` in memory mode does not follow that rule (decision 345, review A339-001). A
  person runs it, so a second copy that does not fit inside the room refuses. The refusal names the
  room that the rewrite needs, and every row stays, as ADR-330 promises. Only a copy migration at a
  start, where no person can be asked, drops the store.
- A redaction that lacks room is refused, as ADR-333 says today. The manual says so: in memory mode,
  a redaction of a large store can need more room than the mount has. The way out is a store that a
  smaller `retention_days` holds.
- `SQLITE_FULL` in memory mode, on a mount that is smaller than the allowance after all, drops the
  rows of that write, counted, and turns the health of telemetry to `full` until a prune frees room.
  DNS is never held by it, as for any failure of the telemetry store today.

**The rule of ADR-320, judged on the node.** Point 3 of ADR-320 holds on the bound of the data in
memory (decision 9). Reviews LG-A-012 and LG-A-017 shaped this part. The counts of
`stats_retention_days`, at 60 KiB a day, must fit a quarter of it (`Retention::counts_fit`). The
default of 1826 days needs 428 MiB of data, so it does not fit 64 MiB. At 64 MiB, 204 days fit, and
205 do not.

- `server.toml` is the same on every node, and `node.toml` is not (`05-storage-layout.md`). So the
  check never refuses the shared file for one node. It refuses only a change of `node.toml` whose
  memory mode does not fit the `stats_retention_days` of the revision. The refusal names the days
  that fit, and the room that the days need.
- A change of `stats_retention_days` in `server.toml` that does not fit the memory of a node is
  taken. That node then runs with telemetry off, from its next start (task 15) or from the next
  prune where it runs already (task 19). The health gives the reason with the days that fit.
- The check of `node.toml` runs on the requested place, so a revision that waits for a restart is
  judged as the next start will run it. The start checks again (task 15).

As built (tasks 14a and 14b, reviews SP-P and SP-A, Zeus decisions 602 and 605):

- `state::telemetry` holds the values. `Storage` is `disk` or `memory`. `Room` is 16 to 4096 MiB,
  and its data takes three quarters of it. `Place` is a `Root` (`state` or `runtime`) and a
  `StoreId`, 32 lowercase hexadecimal digits, which names `telemetry-<id>`. `Retention::at` gives
  the bound at a place. On the disk the bound is the same. In memory it is the smaller of
  `retention_mib` and three quarters of the room, or the reason `Unfit` with the days that fit and
  the room that the days need. A part of a day counts as a day, to the nanosecond, in the counts
  too (`Retention::stats_days`). Before, the nanoseconds were dropped.
- `Node` carries `telemetry_storage` and `telemetry_memory_mib`. No key reads them yet, so every
  `node.toml` asks for the disk and 64 MiB until task 19 (`node::requested_place`).
- The check is `cross_file::telemetry_counts_fit`, called from `ConfigManager::judge`, so a save and
  a dry run meet it. `validate` does not call it, so a start, the recovery and a restore never
  refuse on it. `Adopt` and a rollback pass. A command whose `node.toml` holds the bytes of the base
  that it was built on passes, as does a change that keeps the place. A running `node.toml` whose
  place does not read is not a change, and passes too. The refusal is in `node.toml`. It names
  `telemetry_memory_mib` where the change moved the room, and `telemetry_storage` where it moved the
  storage alone. It names each way out: the room needed, the days that fit, and the disk.
- A refused save records its attempt and its refusal, with its revision spent. A dry run records
  neither. Neither changes the running generation or the config root.
- No code turns telemetry off yet. The start does it in task 15, and the prune in task 19. Until
  then `Unfit` is a value that the tests read.

As built (task 15a1, plan pass SS-P, reviews SS-C and SS-A, Zeus decisions 617, 623 and 624):

- `state::telemetry::mount` settles the place. On the disk it is the state root, with no check,
  as before. The checks of memory are in `mount/memory.rs`, built on Linux alone. Elsewhere
  memory mode is `NotLinux`, before any call, so the crate builds off Linux. They run in this
  order:
  1. the id (`NoStoreId`), and the counts (`Unfit`);
  2. both roots held, and the kind of the mount (`NotMemory`, `Ramfs`);
  3. its size limit (`Unbounded` where `f_blocks` is 0);
  4. one directory (`OneDirectory`), and the trusted path to the runtime root (`OpenPath`, task
     15a2);
  5. the directory of the store and its files (`Directory`, `StoreFile` from task 15a2), and the
     room (`NoRoom`);
  6. the directory made last, 0700.
- A refusal before the make makes nothing. After the make, a refusal or a failure leaves the
  directory as it is. Nothing proves that what has the name then is the directory that was made,
  so no start removes a directory by its name, as for the secrets (decision 610, review SS-C-003).
  The empty directory costs no room, and the next start with that id takes it.
- The store directory must not be the state root, must be on the device of the runtime root, and
  must be a tmpfs itself. So a bind of the state root, or of a disk directory, is refused. A bind
  from the same tmpfs is taken: it is memory, on the same room.

As built (task 15a2):

- The path to the runtime root is trusted where root or the user of the server owns each
  directory of it, and no group or other user can write one that is not sticky. So only those two
  can swap the directory of the store.
- A file of the store counts as room only where it is a regular file of the user of the server,
  with one name, on the device of its directory. Anything else refuses, rather than read as
  missing. So a restart on a mount sized just past the room keeps telemetry on.

As built (task 15a3):

- SQLite cannot open under a descriptor: it reads each link of a path itself (`unixFullPathname`).
  So the descriptor of the directory is held for as long as the store lives, and each open is
  checked against it.
  - The writer makes the empty file through the descriptor. SQLite opens it with no create, and
    before any statement the writer checks that this process holds that file open
    (`open_committing_within`, `process_holds`).
  - Each read-only open checks the directory before and after: a reader, a fold and a recount.
- On the disk no directory is held, and each open is as it was.
- These checks catch a mistake, and no swap by the account of the server or by root: see "What
  the checks trust" (Zeus decision 624).

As built (task 15a4):

- `TelemetryStore::start_unplaced` and `Writer::place`. The writer waits for its place and
  settles it on its own thread, after the gate point `settle`. A stop before the place ends the
  wait at once. `TelemetryStore::start` is the two with the disk.
- The directory is checked again before `Ready`, after the gate point `before-ready`. Only then
  does the log write `the query log is open`, which names the directory.
- In memory `Limits` bounds `max_bytes` to three quarters of the room, from the place on and
  through every reload. A reload before the place keeps its retention and its switches.
- `TelemetryStore::off` gives the reason for every log that is off, but not for a stop:
  - a refused place, or a directory that moved, which log `telemetry is off at this start` with
    the reason;
  - an open that failed, or a writer that did not start, which log the line of before, `the
    query log could not be opened, so nothing is recorded`;
  - a writer that panicked before the open (`Panicked`).

  The store error `Off` keeps its shape, so the routes do not change.
- Telemetry does not turn off at a prune yet. Task 19 does that.

As built (task 15b, Zeus decision 617):

- The start asks for the place after the reconcile, from the revision that it then serves
  (`tadoru/src/telemetry_place.rs`). That is before the load of the blocklists and the replay and
  the publish of that revision. It is not before every listener (review SS-C-004): an adoption or
  a reconcile at the start can apply a revision first, with its listeners bound and answering. The
  row of a query that comes then waits in the queue. Before this task, the log opened before the
  recovery. A long recovery now delays the open of the log, and never DNS.
- No key of `node.toml` asks for memory until task 19, and the request carries no id until
  `telemetry.place` keeps one (task 16). So the server that ships runs the store on the disk. No
  debug hook reaches memory mode either, and no manual page changes before task 19.

As built (task 16a, Zeus decision 662):

- `state::telemetry::place_file` reads and writes `telemetry.place`. The text is a subset of TOML in
  one form: `version`, `root`, `id`, `device`, `inode` and `boot`, the five keys of a cleanup where
  one waits, and `complete = true` last. A text reads only where it is byte for byte the text that
  the writer writes for its values, the two lines of its header included, so a torn or edited file
  reads as damage, each prefix of a text among them. That proves the form, not the author (review
  SR-P-008). The header is part of version 1, and a test holds its words (review SR-A-013).
- `boot` is the boot of Linux, from `/proc/sys/kernel/random/boot_id`, or `unknown`, for the place
  and for a cleanup (Zeus decision 672). The look of task 17 (`old_copy::judge`) takes an equal
  identity as the old directory only in the boot that the cleanup recorded, so it never reports a
  directory that a new tmpfs gave the same device and inode. Task 17b removed
  `Cleanup::may_delete_in`, since no deletion is left (ADR-363).
- A link at the name, or anything that is not a regular file, is damage. A refusal of the system is
  a read that failed. Only a missing name is a missing file.
- The write is that of `aging.clock`, and its error says on which side of the rename it stopped.
  `remove_leftover` removes a `.new` that a crash left. Nothing calls them yet.

As built (task 16b, Zeus decision 662):

- The writer reads `telemetry.place` on its own thread, after the gate point `settle`, where the
  request says `IdFrom::PlaceFile`, as the server's does. `TelemetryStore::start` and the tests of a
  store in memory give their id or none, and keep no file.
- A missing file is the state root. A new id is written at once, before any directory is made.
  Where that write fails, the disk runs, and memory is off with `place_unwritten`.
- The write after the open comes after the last check of the directory and before `Ready`, and
  only where the record changes. A change records the cleanup of its old place, and deletes
  nothing. A cleanup that names the place that runs is dropped.
- A directory of this id that the start made, where the file named the runtime root, went with a
  reboot, where the boot differs, or was removed within the boot. The line says which, and the file
  takes its new identity and boot. A directory of this id with another identity or another boot is
  taken, with its rows. A cleanup keeps the boot in which its old place was recorded.
- A start that reads the file syncs the state root once, so a write before it whose rename took
  and whose sync failed is made durable, though the record is equal and nothing is written
  (review SR-A-014).
- `TelemetryStore::old_copy()` gives `Unknown` or `Pending`. `Off` gains `PlaceUnread` and
  `PlaceUnwritten`. `full`, `unmeasured` and a store started empty come with 16d and 16e.

As built (task 16c, review SR-P-007, Zeus decision 665):

- In memory every connection of the store has `temp_store = MEMORY`: the writer's from right after
  the check that SQLite opened the held file, before its migrations, and each reader's, fold's and
  recount's after its second check. So no sort writes a temporary file on a disk. The measure of a
  redaction counts no temporary file then (`TempDisk::InMemory`).
- The writer's connection has `journal_size_limit` and `wal_autocheckpoint` at an eighth of the
  room, so the write-ahead log is folded in at that size, not at 4 MiB.
- With `temp_store = MEMORY`, SQLite's sorter keeps a sort whole in the heap. SQLite has no bound
  of memory for one connection, and its bound of the heap is one for the process, which would fail
  the writes of `control.sqlite` too. So the store has two bounds of its own
  (`state/src/telemetry/guard.rs`):
  - a guard per connection, a progress handler that reads the resident size of the process
    (`VmRSS` of `/proc/self/status`) and interrupts a statement whose growth of it passes a quarter
    of the room. A reader counts from its open, and the writer from each of its passes. The measure
    is of the whole process, so a growth elsewhere, such as a busy cache, can interrupt a read of
    telemetry. That fails safe, and only telemetry pays (Zeus decision 665). The guard stops writes
    too (decision 724): the insert of a piece of rows, a step of the prune and a fold of the
    writer. The rows of a stopped piece are dropped and counted as `write_failed`, so a store in
    memory can lose rows under memory pressure, also from a burst of long rows in its own queue.
    A stopped step of the prune waits for the next pass. A step of a migration that the guard
    stops fails, and telemetry is off for that start with every row kept;
  - at most four readers at once, the routes, the fold and the recount together. A fifth waits 2
    seconds, then gets an error of the store, and a reader that ends wakes one that waits.
  - A baseline that does not read is taken at the first check, and a size that does not read
    stops the statement with a warning (review SR-A-008).
- The disk keeps every setting of before, and has neither bound.

As built (tasks 16d1 to 16d4, reviews LG-C-003, SR-P-001 to SR-P-003 and SR-P-006, Zeus decision
664):

- `state/src/telemetry/admit.rs`. Before a write, the writer of a store in memory measures what
  the store takes: the allocated octets of its file, `-wal` and `-shm`, and the growth that the next
  checkpoint owes the main file (`page_count` times `page_size`, less the size of the main file). A
  reader that pins the log leaves that growth pending, so the checkpoint after it always fits
  (review SR-P-002).
- The bound of a write is a construction (decision 664). It takes the worst case of each insert
  into a B-tree of SQLite: the leaf, two siblings, a new page and the parent, 5 pages, for each of
  the five trees of a row, its pages of overflow, and its key's page of overflow in
  `queries_by_name`. A row at the limits of its fields, about 19,000 octets, is bound at about
  173 KB, and a common row at about 123 KB. A batch adds 30 pages: page 1, the pointer map, the
  freelist, the levels above the parents, and its record of drops, and one step of the `-shm`, 32
  KiB (review SR-A-012).
- The mount must hold the growth that a checkpoint owes too, apart from what the files take
  (review SR-A-004). The steps of `Budget` fit the reserve with the fixed part of their
  transaction.
- A batch is cut into pieces whose bound fits the reserve, the smaller of 4 MiB and a sixteenth of
  the room: about 7 common rows a piece at 16 MiB, and about 32 from 64 MiB. Each piece is admitted
  on its own. The disk writes 256 rows at a time, as before. A property test holds the bound: on a
  store of random rows, the log that a piece or a delete of the prune writes, and the growth that
  it leaves, never pass it.
- A write that adds data keeps one reserve free: a piece of rows, the record of drops, the
  publication of a fold and a fold of the writer. A write that gives room back may take it: the
  prune, the cut of the lists, the give-back of free pages and the scrub. Those run in memory only
  where no reader holds the log, in steps that fit the reserve (`Budget`), each admitted with a
  measure before it and folded in after it (`admit::steps`, reviews SR-X-003 and SR-A-003): the
  deletes by age and by size, up to `PRUNE_ROWS` a pass, so the prune keeps up with the rows
  (review SR-A-001); the prune of the hourly buckets, one hour a step, by the bound of its rows;
  and the cut of the lists, whose bound is that of the rows of each hour that it deletes. In memory
  the prune is due at each pass where the data passes its bound, not once a minute.
- An oldest hour whose lists the room left cannot take in one step goes in chunks of its rows,
  each a transaction of its own whose bound fits, halved down to one row where it does not (review
  SR-K-002). Where not one row fits, the cut answers `Refused`, and the rows give way by size
  meanwhile, so the store gets back the room that the cut needs, rather than waiting for a cut that
  cannot come. A move of free pages in memory, after a step or in the give-back or the scrub, runs
  only after a checkpoint that cut the log, and with a fresh measure that leaves its chunk the
  reserve (review SR-K-003): the room that a failed checkpoint leaves in the log is not room.
- A publication of the fold that the room refuses, where not one hour fits, holds the data lower
  by what the room lacked until a publication commits (review SR-L-001): the prune frees it, the
  oldest rows a little sooner, and the next publication fits (Zeus decision 690). So the
  statistics keep up at every room. A refused publication waits one pass of the writer at most
  in a test that drives each pass on one thread, in the writer's order: the rows, the prune, then
  the publication. At 16 MiB, with the data near its bound of 12 MiB and a busy hour of 1,500
  names, the last 40 of 130 turns hold at least 15 publications and no two refusals in a row, and
  no row is lost for want of room. That is the result of that load, not a bound of the design. A
  fold of the writer that comes in the same pass as rows, before its prune, can be refused more
  often; only the tests ask for one.
- The bound of a publication of the fold counts the rows of its hours that it deletes as well as
  the new ones, and the balance of each of its ten trees once a pass (reviews SR-X-005 and
  SR-A-002). It counts their cells as SQLite lays them out (review SR-K-001): the cells of a table
  and of an index apart, each at half a page, since an index holds at most 1,002 octets of a key
  in place; each page of overflow whole; the parents of the leaves; and the pages of the pointer
  map. A list of 1,001 names of 1,004 octets of escaped text in each of two lists of a new hour
  grows the files by about 23 MB, and its bound is about 31 MB. A fold of the writer admits that
  bound before it writes (review SR-X-004). A publication that does not fit cuts the hours of the
  next pass to those that the room left takes, down to one, and the next pass waits its interval
  rather than reading again at once (review SR-X-006). A publication that fits doubles the hours
  back toward 24. The allowance of the log that a pass may hold is at most an eighth of the room.
- Where a write that grows does not fit, the writer writes no row, counts each as `store_full`
  (`dns_querylog_dropped_total`), keeps the interval of each, runs a checkpoint with no wait each
  pass, cancels the pass of the fold that reads, and starts none. `TelemetryStore::full()` gives
  `Allowance`, `Mount`, `Sqlite` or `Checkpoint`. A checkpoint that fails leaves its log, which the
  measure counts: the stall gives `Checkpoint` with the octets of the log until one works (review
  SR-K-003). A measure that fails is `unmeasured()`, with its call, and its rows count as
  `store_unmeasured` (review SR-P-006). A stall ends at the end of a pass whose writes all went,
  once a measure finds the room, and each of its two lines comes once a minute at most (review
  SR-A-005). The drain of a stop sends its rows, and those before a fold or a redaction, through the
  same checks (review SR-X-002), and does not wait for room.
- `SQLITE_FULL` in memory rolls the piece back, counts its rows as `store_full`, and gives
  `Full::Sqlite` until the next measure finds the room. The disk counts `write_failed`, as before.

As built (task 16e1, reviews SR-P-006 and SR-A-009):

- In memory, the measure of a step of a migration and of a redaction is the smaller of the free
  room of the mount and the room less what the store takes now, its pending growth included. A
  measure that fails refuses: the step does not run, telemetry is off with `Off::Unmeasured`, and
  every row stays. A redaction is refused. The disk keeps its rule, where a failed measure lets
  the step run.
- The guard of the writer's memory counts each step of a migration from the start of that step,
  not from the open, while the rest of the server comes up, and a step that it stops gives a reason
  that says so (review SR-A-009).

As built (task 16e2, reviews LG-A-004, SR-P-004, SR-P-005 and SR-P-009, decision 8):

- A step that answers `NoRoom` in memory, with no stop that gave up, drops the store
  (`state/src/telemetry/reset.rs`):
  1. the marker `telemetry-<id>/telemetry.reset`, with the migration and its figures, is written
     through the held descriptor: a `.new`, a sync, a rename and a sync of the directory, under the
     lock of the stage, so no marker comes after a stop gave up (reviews SR-X-007 and SR-A-007);
  2. the files of the store go, the main file first, each only where it is a regular file of the
     user of the server with one name, and each under the lock of the stage, so nothing goes after
     a stop gave up (review SR-P-004). The connection that the step refused is closed first, and a
     file of the store that this process still holds refuses the reset;
  3. the empty store is made, under the same lock, and migrated, the warning `the query log in
     memory starts empty at the new version` names the reason, and the marker goes, before `Ready`.
     A marker that does not go, by a failed unlink or a failed sync of the directory, keeps
     telemetry off for that start (`Off::StoreFile`), so the store never reaches `Ready` with it
     (reviews SR-X-001 and SR-A-006). The next start finishes the reset.
- A start that finds a marker finishes the reset first, and gives its reason: so a crash at any
  point of it leaves the intent and the reason (review SR-P-005). Task 19c narrows this to a reset
  whose removals began: a marker beside the whole store goes, and the store opens. A marker that does not read is an
  intent too, with `Emptied::MarkerUnread`. A store that reached `Ready` never has a marker, so no
  row that a running store took is removed by a reset.
- A crash between two removals can leave side files with no main file. SQLite deletes a
  write-ahead log that it finds beside an empty database, so the new store holds no frame of the
  old one, and a test holds this.
- `TelemetryStore::emptied()` gives the reason, which the health of task 19 shows beside `ready`.
  Any other refusal of a migration keeps telemetry off and every row, as on the disk.
- Task 16 leaves to task 19 every value that an operator reads in the health, the reasons of
  `dns_querylog_dropped_total` in `manual/observability.md`, and the binary tests of memory mode,
  since no key asks for memory before it.

**What a restart keeps (reviews LG-P-009 and LG-A-011).** Before task 19f, the packaged unit made
`/run/tadoru` at every start, and removed it at every stop: `packaging/tadoru.service` said
`RuntimeDirectory=tadoru` alone. So this feature adds `RuntimeDirectoryPreserve=yes` to the unit. The
directory then stays from a stop to the next start, and goes with a reboot. A stale socket in it is
taken over at the start, as `api::bind` does today.

- A restart or a stop and a start of the service keeps the store. A reboot of the machine empties
  it, and the query log and the statistics start empty.
- In a container, the runtime root is on the layer of the image (ADR-036). Memory mode needs a
  `tmpfs` mount at `/run/tadoru` with a size, which `manual/install.md` gives. The mount must be
  private to the container: `--tmpfs`, or a `tmpfs:` entry of compose, and never a named volume. A
  named volume can be mounted by a second container, which then reaches the socket of the API. It
  must be writable by uid 65532 (ADR-340 point 9, review A339-002). The mount of a container goes
  with the container, so a new container starts empty. A restart of the same container keeps it only
  where the runtime keeps the mount.
- Five places say today that a stop takes the runtime root: the step "A stop takes the runtime
  directory with it" of `.github/workflows/packaging.yml`, `tadoru/tests/packaging.rs`,
  `packaging/install.sh`, the comment of `packaging/tadoru.service`, and
  `03-config-store-and-api/05-file-watcher.md`. With `05-storage-layout.md`, task 19 changes each.
  The step of the workflow becomes "A stop keeps `/run/tadoru`, and a start takes the stale socket".

**A change of the place (review LG-P-012, decision 6, ADR-363).** A change of `telemetry_storage`
moves no data, and the server never deletes the copy at the old place (decision 702 of the
maintainer, which replaced the deletion of the first design). The steps, in order:

1. Take the lock of the state root, as every start does.
2. Read the requested place from the active generation. A hand edit that the reconcile refused
   changes nothing.
3. Read `telemetry.place`. Where it does not read, nothing is written, and the health gives
   `old_copy` as not known.
4. Check the new place, as "The memory mount" says, and open the store there. Where that fails,
   telemetry is off, and the record stays as it was.
5. Write `telemetry.place` for the new place, atomically, with the pending record of the old
   place: its word, its id, the identity of its directory and its boot.
6. Look at the old place, and only read it: `lstat`, `openat` with no link followed, and `fstat`.
7. Where the old copy is gone, write `telemetry.place` again, atomically, with no pending record.
8. Where it is there, the warning of the start names the absolute directory, the files and their
   room, and gives no command (decision 707): a person checks the directory and deletes the files
   by hand, with no backup running. The health gives the same as `old_copy`. The server looks
   again once a minute while it runs, the log on or off, so the report and the record end soon
   after a person deletes the copy.

A start that finds a pending record looks again, after the new store opens. A crash at any step
loses no row and no file, since the server writes only `telemetry.place`, as task 16 writes it.

As built (task 17a, plan passes PC-P and PC-Q, reviews PC-X and PC-A, decisions 701 to 703 and
707, ADR-363):

- `state/src/telemetry/old_copy.rs`. A pure function, `judge`, decides from the facts that the look
  read:
  - an old copy in the state root is there while a name of the store is: `telemetry.sqlite`,
    `-wal`, `-shm`, `-journal`, and the copy of a rewrite with its side files and asides. The
    recorded identity and boot are not asked (decision 701).
  - an old copy in the runtime root is gone where both boots are known and differ, and where
    `telemetry-<id>` is missing, empty, no directory, or of another identity than the record keeps.
    It is there in the same boot. A boot that is not known on either side is said with it.
  - a runtime root that is missing, or that is another mount than at the change in the same boot,
    keeps the record: the copy can still be at its old path (review PC-A-008).
  - an old place that is, holds, or sits inside the state root or the directory of the store that
    runs is never reported, by the identities of each directory on their canonical paths
    (reviews PC-X-001 and PC-A-005). The record ends.
  - only a name that is not found is absent. Any other refusal is an old place that does not read,
    and the record stays (reviews PC-X-004 and PC-A-007).
- The report, `Left`: the directory as an absolute path, from `std::path::absolute`, which follows
  no link (reviews PC-X-002 and PC-A-006), each name with its room, the room in all, and whether a
  boot is not known. It gives no command (decision 707).
- Task 17a adds the look with no caller. Task 17b calls it from the start.

As built (task 17b):

- The report is `OldCopy::Left`, beside `OldCopy::Unknown` of task 16, in place of `Pending`. An
  old place that does not read is `OldCopy::Unread`, with words of its own (review PC-A-009).
- The start looks before the open, so a start whose store does not open still reports the copy, and
  looks again after step 5. Only a look after the open ends the record.
- The warning comes at a start, and again only where the report changes. Its values are display
  values of the log, so no path is escaped (reviews PC-X-003 and PC-A-001). The line `the old copy
  of the query log is gone` comes once, when a look finds it gone.
- A step 5 that fails leaves the old record. The report still shows the copy, and the next start
  takes the same change.
- The start sweeps the leftovers of a rewrite of the query log only where `telemetry.place` names
  the state root or is missing, so it never changes an old copy (review PC-X-008).
- The case that stayed: a state root copied while its store ran in memory named the directory of
  its original (task 16), so its report could name the store of the original. Task 19a binds the
  id to its state root: see "As built (task 19a)".

As built (task 17c):

- The writer looks again at its first pass after `OLD_COPY_EVERY`, 60 seconds, while a copy is there
  or the end of its record is owed, and while the log is off too (review PC-X-006).
- A step 7 that fails before or after its rename stays owed, and the next look writes or syncs it
  again, with no restart (reviews PC-X-005 and PC-A-004).
- The gate point `after-record` holds the writer right after step 5 of a start whose record holds
  a cleanup, for the test of a crash through the binary (review PC-A-012).
- The limit that stays (review PC-Y-002, decision 714): `telemetry.place` keeps no identity of the
  runtime root, so a runtime root renamed, or swapped for a new directory on the same mount, in one
  boot, is taken for the old one. Its directory of the id is absent, the record ends, and the old
  copy stays, unreported, until a reboot. No row is lost. Task 17d records that identity.

As built (task 17d, plan pass PI-P, decisions 714 and 815):

- `telemetry.place` has a version 2. It adds `runtime_root_device` and `runtime_root_inode` after
  `boot`, for a place in the runtime root, and `cleanup_runtime_root_device` and
  `cleanup_runtime_root_inode` after `cleanup_boot`, for a cleanup there. A text has the lowest
  version that holds its values, so a file with no runtime root keeps the bytes of version 1, and a
  server on the disk writes nothing new. The parse takes versions 1 and 2, and still reads a text
  only where it is byte for byte the text of its values: a version that does not match its keys,
  the keys under the state root, half a pair and a key twice read as damage. That check is one of
  the form: it finds no damage of a value that leaves another number in the same form (review
  PI-P-005). A build that reads only version 1 names version 2 as a later version, which the way
  back of `manual/backup.md`, a fresh state root, already covers.
- A start in memory records the runtime root as the checks held it: the device and the inode of the
  descriptor of `hold_root` (`mount::Held::runtime_root`). A change carries the root that held the
  store into the cleanup (`placing::pending_record`, for the start and the restore), never the root
  of the start of the change, so a root swapped while the server is stopped, before that start, is
  found too (option (a) of the plan).
- `judge` takes the root in the same boot, after a reboot, a missing root and another mount, which
  come first as before. The directory that the record keeps is judged where it is found, whatever
  root holds it, since a person can move it there. Anything else at the name, an overlap too, comes
  after the root: a root that is another directory than the one that held the copy keeps the record
  as `Unread`, with `the runtime root is another directory than the one that held the copy, so the
  copy can still be at its old path` (review PI-P-001). Where a boot is not known on either side,
  the root is not compared, as the device is not, since no reboot could then end the record.
- A report of a runtime root that is missing, another mount or another directory names no
  directory: `Looked::Unread` and `OldCopy::Unread` hold an `Option`, and the health leaves
  `old_copy.directory` out, which its schema already allows. The path under the runtime root of now
  is not where the copy was, and could sit inside the state root, so no report offers it to a
  person to delete (review PI-A-102). A refusal of a read still names its directory. Task 17e
  narrows that: in the runtime root, only a directory that the look proved the one of the copy.
- The pair is evidence that a directory was replaced, not a token of its life (review PI-P-003). A
  directory renamed in one boot keeps it, and two names of one directory, by a link or a bind mount,
  share it, so they judge as the same root. Another directory at the path, or another path, has
  another pair. A pair that the system gives again to a later directory makes the two look the
  same. A fresh container is not promised another device.
- A write that adds only the runtime root to a file of version 1 and fails is a warning, and the
  store runs, since the file still names it: `names_the_store` does not count the root. A file of
  version 1 that names another directory or boot keeps the log off as before (review PI-P-002).
- The limit that stays (decision 815, review PI-A-103): a record of version 1 holds no root, and
  keeps the rule of before, until a start in memory of this build records the root. Until then a
  store moved to the disk is judged by the device alone, so a swap of its root ends the record.
  That covers a start whose write of the upgrade failed, and a restore over a record of version 1
  in memory, which carries none into its cleanup. A root removed with its copy and made again in
  one boot keeps the record until a reboot, which fails safe. Task 19a narrows the limit: a record
  of version 1 in memory is bound to no state root, so a start or a restore gives it a new id and
  takes or reports nothing of it. The limit stays for the pending record of a copy in memory that
  an older build moved to the disk.

As built (task 19a, plan pass SB-P, decisions 703, 820 and 821, ADR-371):

- `telemetry.place` has a version 3. It adds `state_root_device` and `state_root_inode` after
  `runtime_root_inode`, for a place in the runtime root: the device and the inode of the state
  root that wrote it, links followed. A place in the state root holds them already, as the identity
  of its directory, so its text keeps version 1 or 2. Every place in memory that this build writes
  is of version 3, and the parse takes versions 1 to 3 in the one form.
- `Recorded::is_bound_to` tells whether a record was written for the state root of now. A start
  that reads a record that is not bound reads it as a missing file (`placing::anew`): a new id,
  written at once in a record of the state root before any directory is made, and nothing kept of
  the runtime root that the record names, neither its id, its store, nor its pending record. A
  record in memory of version 1 or 2 holds no state root, so it is bound to none (review SB-P-001).
  Where the write fails, memory is off as for a missing file, and so is the disk where the file
  named the runtime root: off with `place_unwritten` before the rename, where the visible file still
  names the runtime place, and `place_unrecorded` after a rename whose sync failed, where the
  visible file names the state root and the durable one can still name the runtime place. The store
  of the state root is then not the log that the durable file names (ADR-365 point 2, reviews
  SB-A-101 and SB-Y-003). A missing file and a record of the state root still run on the
  disk, with no record found and no watch, so no later look can report the store of another. A
  state root whose device and inode do not read writes nothing: memory is off with
  `place_unrecorded`, and the disk runs in the state root with the old copy not known, each with a
  reason that names the read and asks for no deletion of the file (review SB-A-102). The warning names the directory
  that it leaves, where it is a directory of the runtime root of this start in a boot that can be
  that of the record, and says that its owner is not known (Q3). Otherwise an info line.
- A restore applies the binding to a record of the runtime root alone, and leaves a record of the
  state root as it is, for the next start. Its refusals of the files of the query log in the state
  root, and of the asides of a rewrite, come first and stay for any record of the runtime root
  (review SB-P-002). A record of the runtime root that is not bound then takes a new id, with no
  pending record and no old copy, and the check of where that store sits is skipped. ADR-371 states
  this change to points 1 and 2 of ADR-368 (review SB-A-103).
- `query_log_root` is unchanged: a copy that has not started reads its query log as in memory, so a
  backup leaves it out and a rewrite refuses it, under a record of another state root and under one
  of version 1 or 2, and every file stays (Q7, review SB-A-104).
- A start in memory records the state root from the record that it found bound, or from the record
  of the state root that it wrote, so a restart writes nothing.
- The cost that the maintainer is asked to accept (review SB-P-003): a copy whose state root gets
  the identity of its original, by a removed directory whose numbers the system gives again, or by
  two file systems at one device number in one boot, takes the store of the original, mixes its rows
  into it, and prunes them. A test gives a copy that identity and holds the behavior. The limits of
  the identity (review SB-P-004): a move to another file system, a mount again, or OverlayFS in one
  boot starts the store in memory anew, and the old directory keeps its room until a reboot or a
  deletion by hand.
- Tests: `state_root_binding_tests.rs`, the version 3 cases of `place_file_tests.rs`, the restore
  cases of `backup/query_log_tests.rs`, and `tadoru/tests/state_root_copy.rs`, which is `#[ignore]`
  on `TADORU_TEST_TMPFS`. It ran on 2026-11-19, on 0e2b3e94c with this change, as
  `TADORU_TEST_TMPFS=/dev/shm/f174 cargo test -p tadoru --test state_root_copy -- --ignored`: 1
  passed. With the binding left out it fails, since the copy reports the store of its original as
  `left`. The tests of version 1 in `root_identity_tests.rs` follow the new rule: a record of
  version 1 in memory is bound to no state root, which replaces the limit of decision 815.

As built (tasks 17e and 17f, plan pass RE-P, decisions 815 and 825):

- `placing::pending_record` takes the store that runs, `Runs`: its root, in memory the device and
  the inode of its directory and of its runtime root as the checks held them, and the boot. It gives
  `Pending`: the pending record, an old copy that the record cannot keep (`unkept`), and whether the
  runtime root was replaced. A start in memory whose record names a store in memory that another
  runtime root held in this boot, in another directory than the one that runs, keeps that store as
  its pending record, with the same id and the old root, and the record takes the new root (task
  17e). Both boots must be known, since the look compares a root only then. A pending record in the
  root that runs stays, unless it names the store that runs: its directory, or its path, by the id
  and the runtime root that holds it. A runtime root brought back at its path with the server
  stopped opens the old directory, or makes it anew where a person deleted the old copy, and the
  store of between becomes the old copy (review RE-A-101).
- No new version of the form: a place in memory with a pending record there of the same id is a
  text of version 3. A build of task 17d or 19a reads it and drops that pending record, and an older
  build does not read version 3, so a way back loses this record.
- The record keeps one old copy (decision 825). Where the file keeps one already, it stays, and the
  store under the old root is unkept. A change of place keeps the store that ran last, and an older
  copy in memory beside it is unkept. The warning `the record of the query log keeps one old copy
  only, ...` names `directory_name` and `root`, where a look still finds that copy or cannot read
  it. A restore carries it in `QueryLogPlan::StateRoot::unkept` and says it in its preview and after
  its mark (review RE-P-002).
- The lines of a start come once the file holds the new record, where its rename took, since before
  that the next start takes the same steps (review RE-P-005). The warning of a replaced root comes
  only where the record keeps that store (review RE-P-006), with `directory_name` and
  `starts_empty`, in place of the line of a directory gone in this boot.
- A report of an old copy in memory names its directory only where the look read the directory at
  the name with the identity of the record, and found it apart from the store that runs and the
  state root. A refusal before that, at the runtime root, at the name or at the check of an
  overlap, names none, and another directory at the name is judged with no listing. The store that
  runs has the id of the old one, so no report offers it to a person to delete (review RE-P-001).
  A copy in memory of another boot is gone before any read, so neither a failure nor an identity
  that the system gives again names a directory of this boot (review RE-X-101). The reason of
  another mount reads `than the one that held the copy`.
- The restore takes its old copy from the look of the start, on the record that it plans
  (`placing::old_copy_of`), after its refusals and before the check of `telemetry.place.new` (task
  17f). `QueryLogPlan::StateRoot::old_copy` is an `OldCopy`, and `tadoru restore` says the copy, an
  old place that does not read, with its directory or with none, and a place that is not known. The
  look reads before the mark, so the start after it reports the same where nothing changed between.
- The cost that decision 825 accepts (Q1, option (a)): a runtime root deleted with its store, as a
  unit without `RuntimeDirectoryPreserve=yes` does at a stop, or a new tmpfs that a container mounts
  at each start, is kept as an old copy that does not read until a reboot. The server cannot tell it
  from a root renamed aside, so the report says only that the copy can still be at its old path.
  From the second such start on, the record keeps the first store, so the warning `the record of
  the query log keeps one old copy only, ...` comes at each start too (review RE-A-103).
- The limits that stay (Q6, decision 825): a start in memory whose store does not open records
  nothing, so the first start after a swap that finds too little room, which the old store on the
  same mount can cause, does not report it. A pending record in the root asked is not looked at
  before the open, since after a swap back its path is the directory that the start opens. While the
  server runs, a runtime root of the copy brought back at its path ends the record, since the path
  of the store that runs then leads to the copy. The next start records the store that ran as the
  old copy again.
- Tests: `replaced_root_tests.rs`, the restore cases of `backup/query_log_tests.rs`, and
  `cli/tests/restore_query_log_place.rs`. The reboot test of `place_file_start_tests.rs` now
  changes the boot, since a runtime root made again in one boot is a replaced one.

**Backup, restore and rewrite (reviews LG-P-013 and LG-A-006, decisions 720 and 722, ADR-365 and ADR-368).**
The three plan passes of task 18 found the memory case of these commands too wide to hold, so the
maintainer narrowed them to the state root (decision 720). The bullets below are the design of
before. "As built (task 18b)" and "As built (task 18c)" give what holds.

- `backup::What` gains the directory of the store, the effective place. `tadoru backup` with
  telemetry copies the store from there.
- `telemetry.place` and `logs` join `NODE_NAMES` of `state/src/backup.rs`: no archive holds them, a
  restore leaves them as they are, and an archive that names either one is refused. So an archive
  can never plant the place of the store, or a file that the prune of the logs counts.
- A restore installs the telemetry of an archive at the effective place of the restored
  configuration. In memory mode it installs it only where the mount passes the checks and has room.
  Otherwise it leaves telemetry out, and says so. Where it installs a store, it writes
  `telemetry.place` for that place, atomically, as the start does. So the next start never deletes a
  store that the restore just installed, and never judges a change of place from a stale file.
- `tadoru rewrite` takes the store at the effective place, with the checks of ADR-330 on the
  descriptor and the identity of that directory. A start cleans the leftovers of a rewrite at the
  effective place alone, and never at an old copy (ADR-363).

As built (task 18a, plan passes PB-P, PB-Q and PB-R, reviews PB-X and PB-A, decision 726):

- Outside `generations/`, where a database of an archive can open or be put in place, an archive
  whose manifest names a side file of a database, a part of a path that ends with `.sqlite-wal`,
  `.sqlite-shm` or `.sqlite-journal` in any case, is refused, and so is a part outside ASCII, which
  a volume that folds Unicode can take as such a name (review PB-X-001). Under `generations/` a file
  of the config root keeps any name, since no database opens there (reviews PB-X-003 and PB-A-002),
  and `is_database` is never true there.
- After the unpack and before `stage` returns, so before any staged database opens, the top of the
  staging directory may hold `manifest.json`, a regular file, and `state`, a directory that is no
  link, and nothing else: the restore makes the scratch stores of the witness beside `state`, and
  makes each with `create_dir`, so one that is there already refuses (review PB-A-001). The state
  root is then walked through directory handles that follow no link, with the same rules for the
  entries that the manifest does not list, and any link refuses, since one under another spelling
  can stand for a listed directory on a volume that ignores case (review PB-Y-001). Each refusal
  names the path inside the archive (reviews PB-X-002 and PB-A-003). The staging directory is made
  0700, so no other user enters the staged tree between the checks and the opens, whatever modes the
  archive gives its directories (review PB-Y-002).
- `put_file` removes the `-journal` of a database that it restores, beside its `-wal` and its
  `-shm`, so no hot journal of the store that was there rolls its pages back over the new file. A
  side file that is no file refuses the restore before its mark (`database_side_blockers`), and an
  error names the side file (review PB-A-004). One list, `backup::SIDE_FILES`, serves the restore
  and the copies of the dry run of the witness, which now take a `-journal` too (review PB-A-006).
- `reserved` holds the reserved first parts of a node, with the words of each refusal. The check of
  the manifest and the walk both call it, so an unlisted entry under a reserved name is refused as a
  listed one is (review PB-P-009).

As built (task 18b, decisions 720, 721 and 725, ADR-365):

- The record of the place fails closed (`placing.rs`). A start runs its store only where
  `telemetry.place` durably names it: on the disk its root, and in memory its id and the identity
  and the boot of its directory (review PB-X-101). Where the write of a change fails before its rename, or after it at the sync of the
  state root, the log is off with `Off::PlaceUnrecorded`, before `Ready`, so no row goes to a place
  that the file does not name (review PB-R-001). The sync of the state root after a read of the file
  is a gate too. A missing file in memory whose rename took and whose sync failed keeps the log off,
  and on the disk it runs, since a missing file names the state root. A write that changes the
  pending record alone stays a warning. So each store that took rows is at the place that the file
  names or at its pending record: after a rename whose sync failed, the file names the new place,
  where that start took no row, and the store before it is the pending record, which that start
  still reports (review PB-X-102). Where the file does not read, the place is not known: on the
  disk the log still runs in the state root, and no backup carries it and no rewrite takes it until
  a person resets the file.
- `place_file::query_log_root` reads the file alone. `backup::write` carries the query log only for
  `QueryLogRoot::State`, and `Backed::telemetry_left_out` says why it carries none, which `tadoru
  backup` prints. Beside a running server the same read holds, by the record above, and the tests
  of task 18d run such a backup. `tadoru rewrite` refuses the
  query log before any sweep, look or write where the file names the runtime root or does not read,
  so the files of an old copy in the state root stay as they are (ADR-363 point 1).
- `telemetry.place`, its `.new`, `logs`, `telemetry.reset` and the names `telemetry-*` join
  `reserved`, so no archive plants the place of the store, a log file, a marker of a reset or a
  directory of a store in memory, listed or unlisted.
- A start that takes the state root again as its place, where `telemetry.place` names the runtime
  root or does not read, looks for the asides of a rewrite of the query log there, which the sweep of
  that start left alone (`rewrite::asides`). One stops the start before the query log opens, with the
  names, as ADR-330 point 6 asks (review PB-Q-007). `telemetry_place::asked` is fallible for it. The
  check comes after other stores opened, where the start asks for the place (task 15b).

As built (task 18c, decisions 717, 720 and 722, ADR-368):

- `backup::plan_query_log` reads the state root before the mark and writes nothing. The archive's
  log goes into the state root where the restored configuration keeps it on the disk and
  `telemetry.place` reads. Where the configuration keeps it in memory (decision 722), or the file
  does not read, the log of the archive stays in the archive (`Staged::hold_back_query_log`), and
  the query log here stays as it is: a store in memory keeps its rows and runs after the restore.
- The restore refuses before its mark, each with its way out: an aside of a rewrite of the query log
  in the state root (review PB-Q-003); a move from memory over a state root that holds any file of
  the query log, named with its octets (decision 717, review PB-Q-006); and a move whose store in
  memory is, holds or sits inside the state root, since its old copy could never be reported
  (review PB-R-006).
- Under the mark, `telemetry.place` is written for the state root before `put_in_place`, where it is
  missing (a new id) or names the runtime root (the store in memory then is its pending record, by
  the rule of `placing::pending_record`, which the start uses too). A run of the same archive after
  a crash then reads the state root as the place that ran (review PB-Q-002). The write goes through
  the descriptor of the pinned state root, each step relative to it, and syncs that descriptor
  (`place_file::write_through`, review PB-X-203). The steps `before the place`, `after the place`
  and each file of `put_in_place` end the process under `TADORU_TEST_RESTORE_ABORT` in a build with
  debug assertions and the feature `test-support` (review PB-Q-009).
- Fixes of the review of 18c (decision 764): the plan runs before `usable`, and holds a log that it
  leaves out back itself, so `usable` neither probes nor names it (reviews PB-A-205 and PB-A-210);
  the overlap of the store in memory and the state root is judged by the identities of the
  directories on both canonical paths, as the look of an old copy judges it, so a bind mount is
  found (review PB-X-202); a `telemetry.place.new` that is no file refuses before the mark (review
  PB-X-201); the line of an old copy comes only where the plan found a store in memory in this boot
  (reviews PB-X-204 and PB-A-203); and a run with --yes says its lines of the query log after its
  mark, so none says that a restore goes on that a later check refuses (review PB-A-202).

As built (task 18d, review PB-A-107, ADR-365):

- `tadoru/tests/backup_live.rs` runs the built server, records rows of names under `test.`, and
  runs `tadoru backup --include-telemetry` beside it. Each backup says that it was taken beside a
  running server, so none passes on the path of the lock.
- Where `telemetry.place` names the state root, the archive carries the rows that the running store
  committed, read back from the archive. A second backup, after a second row, carries both, which a
  copy of the file alone misses while the row is still in the write-ahead log.
- Where the file names the runtime root, or does not read, the archive carries no query log, and
  the backup prints why. A file that does not read stays byte for byte.
- No `node.toml` asks for memory before task 19, so no server of these tests runs its store in
  memory. The test of the runtime root writes the record of a store in memory beside a server on
  the disk, as `telemetry_place.rs` plants one. The backup reads only the file, so the test takes
  the path that a start in memory gives it. A test with a real start in memory waits for task 19.

`retention_days`, `stats_retention_days` and the switches of privacy keep their meaning in both
places.

### What a log line holds (task 8s, decisions 469 and 478, ADR-353)

The ring shows each log line to an operator of the console, so a line holds no text from outside
the code of the server that no check bounded. Outside text is a value of a file of the
configuration or of the state root, a part of a request, a URL past its scheme and host, text that
a remote server sent, the message of a parser, the payload of a panic, and an event of a library.
8s1 built the side of the configuration:

- **The boundary is the log line, not the rule.** A refusal of the configuration keeps its whole
  text in the answer to the person who asked: the answer of the API, and the output of
  `tadoru config validate` or `tadoru config apply`. Its log line holds a summary,
  `config::error::Logged`, of the form `<file>, setting <setting>, line <line>: refused by the rule
  <token>`, with each part that the refusal has. A refusal with none of the three says `<file>: the
  file could not be used`. `CommandError::logged` gives the summary for a refusal of a file, and
  the code's own words for the rest. A rule can quote what it refused, and a new rule can do so
  again, so rewriting each text would not hold.
- **A refusal that the ledger answers** logs `refused before, as the ledger says`, because the
  ledger keeps the text alone.
- **A refusal by a hook** of the binary, such as a port in use, logs the summary alone. Its text
  can hold the text of a refusal across the files or of a certificate.
- **A failed read of TOML** of a file of the state root names its line (`line N does not read`),
  through `config::error::unread_at`, and never the message of the parser. The `toml` crate gives
  no kind of error apart from its message, so the summary does not tell a syntax error from a value
  of the wrong type.
- **A URL in an error or a log line shows its scheme and its host alone** (decision 478),
  through `config::url::shown`: `https://lists.example`, or "a URL that does not read" where the
  scheme or the host does not read. The userinfo, the path, the query and the fragment never show,
  plain or percent-encoded. A source of `blocking.toml`, a primary of a stub, a target of NOTIFY,
  an encrypted forwarder and `acme_directory` refuse through it. `acme_directory` also refuses a
  user or a password in its URL, as a source does.
- **A command id** is letters, digits and `- _ . :`, up to 128 bytes, with `#` and digits at the end
  of an attempt (decision 490). Every id is built by the server, and a log line names it as it is.
- **The environment:** a `TADORU_LOG` or a `TADORU_LOG_FORMAT` that does not read is warned about
  by its name and its rule, never its value.

8s2 built the side of the remote servers:

- **A problem of the ACME authority shows its step and a category.** Where the problem came from
  is kept in a type that only the crate builds: a failure of the client, with its own words; a
  problem document of the authority, by its type; or an answer with no document, by its own
  status. No text of the authority selects the first. A type of RFC 8555 section 6.7 or RFC 9773
  shows by its name. Any other type, the type of the client sent by the authority, a status
  written as a type and a document with no type read `a problem that this server does not know`.
  The detail of the authority never shows, in the log or in the problem of the health report. The
  `Debug` of a problem shows the same parts.
- **A problem of the client names no text of the authority:** not the names of an order or of an
  authorization, and not the message of the JSON parser, which gives way to its line and column.
- **A URL and a host of the ACME client and of the blocklist fetch show through `shown`**: a
  refused URL, a redirect, the host of a failed connection and the directory in the lines of the
  task. A relative redirect shows the host it stays on. A refused encoding names no word of the
  publisher.
- **A failed TLS handshake names a category** in the crate's own words, such as `the certificate
  does not name the host`, and no part of the certificate.
- **The `Debug` of a refusal shows no more than its `Display`.** `ForwarderError` keeps what it
  refused in `tadoru_core::Withheld`, and `OtherNames` of the ACME store holds no names.

8s3 built the side of the tasks and of the libraries:

- **A task that ended without its result is named by its id** through `tadoru_core::TaskEnded`, as
  `the task 42 panicked; its message is on standard error` or `the task 42 was cancelled`, in each
  log line and each answer of `500`. It takes the number of the id alone, so no text of the panic
  can pass for it. The message of the panic goes to standard error alone, where the panic hook
  names the same task (`in the task 42`). A batch of a prune that panicked keeps no text of it.
- **The payload of a panic is read in one place alone, the panic hook.** Clippy refuses
  `JoinError::into_panic` and `try_into_panic`, with a named allow where a step of a chain passes a
  panic on to its caller, and a test of the sources refuses a `downcast` of a payload anywhere
  else.
- **The places were found by the compiler:** the check ran once against a copy of tokio whose
  `JoinError` had no `Display` and no `Debug`, so each place that printed one failed.
- **An error of a library that holds text of a peer shows a category.** A refused certificate of
  an upstream reads `the name does not match`, `expired`, `not valid yet`, `an unknown authority` or
  `another certificate failure`. A QUIC upstream gives the kind of the alert of TLS that this client
  sent, because the close carries no more. A failed handshake names the alert by its number, a
  missing protocol of ALPN, a missing `h2` of DNS over HTTPS, or the code of a QUIC close, and never
  the reason phrase of the peer. `UpstreamError` keeps its category in the error itself, so a copy
  of the pool says the same, and its source is in no form of the error.

8s4 built the side of the ring and of the requests:

- **The ring takes the events of the crates of the server alone.** The layer of the forms admits
  an event where its target, or the target of a record of the `log` bridge, starts with a crate of
  `SERVER_CRATES`, and each span of its scope and of the current span belongs to one too. So a
  warning of rustls and a record of the bridge stay out at every level. A test holds the list to
  the members of the workspace.
- **The spans of libraries exist only where the filter asks for them** (review LS4-001, ADR-356).
  The cap lets a span through where it belongs to the server, where the filter names the family of
  its library, or where the filter has a directive of a span, which needs the spans it names (review
  QL-C3-001). So under a bare `debug` or `trace` an event of the server that runs inside a span of a
  library, such as the warning of a ticket key in the handshake that quinn drives in its `debug`
  span `drive`, reaches the ring, with no field of that span. Where the filter asks for the span,
  the event stays out of the ring, and standard output keeps it.
- **A mark of the ring fails closed.** The layer of the forms sets the target and the word on the
  ring of each event, and puts back those of an event around it. A writer with no mark refuses
  the event for the ring outside a test.
- **A failed login names a name only where an account has that name**, and `an unknown name`
  otherwise (decision 475). An operator who reads the recent lines can so learn which accounts
  exist, and `manual/accounts.md` says so (decision 527).
- **The bodies of setup, of a login and of a new password** have a `Debug` of their own, which
  writes `<redacted>` for the token, the name and the passwords.

### The writer of the query log at its size (task 23, ADR-364)

A server at `retention_mib` lost rows as `queue_full` while the console was open. On the disk the
prune by size counted the pages in use and the whole `-wal` file. A read of the console holds the
write-ahead log, so a checkpoint cannot cut it, and a delete chunk of 1000 rows writes a frame for
each page that it touches: up to about 2000 pages of the indexes of the client and the name. So each
chunk raised the measure, the loop ran its 20 chunks, the pass ended `Over`, and the next pass ran
the loop again. The writer takes no row while it prunes, so the queue of 4096 rows filled, and each
pass removed 20,000 rows that never needed to go.

Task 23b changes the measure. On the disk the prune by size compares `data_bytes`, the pages in use
of the writer's view, with `retention_mib`. In memory it keeps `live_bytes`, the pages in use and
the log, because the log takes room in the mount there, and the prune there already waits while a
reader holds the log (`Sink::may_give_room_back`). The discount of the log of a fold, ADR-325 point
9, works in memory alone. On the disk the cancel of a fold past its allowance stays, because it ends
the hold of the log.

A connection that holds the log for hours grows it with every write. No row goes for it (decision
733). At the end of each prune pass on the disk, `prune::WalSaid` looks at the log, unless a fold of
the server holds it, which has its allowance and its cancel (review LS-A-006), or a recount of the
lists reads on its own thread (`Recount::holds_the_log`, review LS-Y-001). Past the larger of an
eighth of `retention_mib` and the allowance of a fold, it runs a checkpoint with no wait, and warns
with the words of what it found: `Held` is another connection, and `Failed` is a checkpoint that
failed. It warns again when the log has doubled since its last warning or the cause changed, and
says when the log is back under. The gauge `dns_querylog_wal_bytes` is set at each pass. In memory
the tests `in_memory_the_allowance_*` hold the discount of ADR-325 point 9, which stays there.

The test `stall_tests::a_reader_that_holds_the_log_at_its_size_drops_no_row` holds the cause. A store
of 30,000 rows is one page over its size, a reader holds the log, and 300 rows arrive after each
delete chunk while the writer takes none off the queue. With the old measure the first pass runs 20
chunks, and 1904 rows drop. With the new one, it runs one chunk and no row drops.

Task 23c gives the upkeep of a pass a budget, `upkeep::UPKEEP_BUDGET`, 100 ms. `Pruning::run_beside`
makes an `upkeep::Deadline` for each pass, and `prune_within` reads it between its delete chunks.
One chunk that began runs to its end, so the budget is cooperative. The first step of a pass that
has work always runs (`Deadline::may_go`), so a spent budget never stops the prune for good, and each
later step reads the budget first. The prune by age on the disk deletes in chunks of `PRUNE_CHUNK`,
1000 rows, where it was one delete of `PRUNE_ROWS`. A pass that the budget ends with old rows left
sets `Swept::age_left`, and the next pass is due at once (review LS-A-001). The delete of the gap
records by age runs first, one chunk a pass, outside the budget (`Deadline::outside`), so a backlog
of old rows never takes its turn (review LS-X-002). The upkeep runs with no busy wait
(`upkeep::NoWait`), so a lock of another writer fails a delete at once, and the pass tries again at
its minute.

The budget does not bound the data. A pass that ends over the size keeps its data in
`Pruning::catch_up`, the smaller of it and the reference that was there. While the data is over the
size, the prune by size of the next pass runs past the budget and past the cap of `PRUNE_ROWS`
until the data is back to that, or to the size, so the data never grows from one pass over its size
to the next (decision 734, review LS-X-001). A delete that fails, no row left, and in memory a
reader that holds the log (`admit::steps::may_run`) end it first. The reference stays through a pass
that ends `Failed`, `Lists` or `Counting`, and goes at `Under` or `Spent` (review LS-A-004). Where the deletes are slower than the inserts, rows then wait in the queue,
and the disk comes first. The data can pass the size by what comes in while the store is under its
size, in the minute between two passes, and by the batch of the pass that finds it over.

These steps can run past the budget: one delete chunk, a checkpoint of a large log after its reader
lets go, the prune of the buckets, the measure and the cut of the lists, and the full `VACUUM` of a
file without incremental vacuum.

Task 23d brings the give-back of free pages into the budget. `room::give_back_within` reads the
deadline before each chunk but the first, and ends `GaveBack::Paused` where it is spent.
`prune::GiveBacks` carries a give-back across passes: the pages that it gave back so far, by the
drop of the page count, so its line counts the whole give-back and no page that new rows took
(review LS-A-009), and a `retry_at` of a minute after `Held`, `Unfolded` or `Failed`, so a
pass that the rows make due does not try it again (review LS-P-005). `room::Begin::Start` runs only
where the file is mostly free, and `Begin::Continue` goes on while any page is free, so a give-back
does not stop where its own chunks took the file under the share (review LS-P-006). A paused
give-back makes the next pass due at once. The give-back of the open has the same budget and no busy wait (review LS-A-010), and a
thread-local on the writer thread hands a paused one to the first `Pruning`. A restart loses it,
and the share of free pages decides again. `TelemetryStore::open`, for the command line, keeps no
budget.

Task 23e makes a slow turn of the writer visible (review LS-P-003). `upkeep::Timing` times each part
of a turn on the clock of the upkeep: the wait inside `recv_timeout` alone, each `Fold` and `Redact`
of the queue and the flush of a part batch before it, the write, the record of drops, the prune,
the turn of the fold, the scrub and the rest. The prune is one part: the line does not name the
operation inside it. A turn that takes more than `SLOW_TURN`, 1 s, past its wait logs
`a turn of the query log writer took N ms, so rows waited in its queue`, with each part of 10 ms or
more, the rows that the prune removed by age and by size, the size of the log, and `lost`.
`upkeep::SlowTurns` says it once a minute at most. Each line counts the slow turns since the last
one and the rows that a full queue lost in them, from `Dropped::queue_full`, which only goes up, so a
turn that the minute held back keeps its losses (review LS-A-003). A batch that did not commit is no
row that waited. The line is a warning where `lost` is more than 0. Where rows were lost while the log
opened, a warning after `the query log is open` says how many.

The tests drive the clock of the upkeep (`upkeep::clock`): a store that a test controls reads a clock
that moves only by the cost that the test gives each step, so each test asserts the exact steps of
each pass. A store that no test controls has no budget in the tests, so the older tests keep their
whole passes on a loaded machine.

### The routes and settings of this feature

| Method and path               | Role                  | What changes                                         | Console page                          |
| ----------------------------- | --------------------- | ---------------------------------------------------- | ------------------------------------- |
| `GET /api/logs`               | `operator` or `admin` | New: the recent lines of the log                     | Monitor, Server log                   |
| `GET`, `PATCH /api/node`, schema | As today           | `log_file_days`, `log_file_mib`, `log_resolution_errors`, `log_local_time`, `telemetry_storage`, `telemetry_memory_mib` | This node, Logging and clock tab |
| `GET /api/health`             | As today              | `telemetry`: the requested and the effective place, and `off`, `full` or `old_copy` with the reason, in the full report alone | The status of the top bar |
| `GET`, `PATCH /api/server`    | As today              | Nothing: `stats_retention_days` exists               | DNS, Privacy tab                      |
| `GET /api/queries`            | As today              | Task 21: `name_contains`, a part of the name         | Monitor, Query log                    |

The health gives `telemetry` only in its full report, which needs a credential or the socket. Its
answer of liveness on a TCP door stays as it is (review LG-P-021).

Each setting has a row in `manual/configuration.md`, and a rule in `Node::RULES`. The rule gives
its default, its limits and whether it waits for a restart. `telemetry_storage` and
`telemetry_memory_mib` wait for a restart. The plan had the room apply at the next prune, and the
plan pass of task 19 chose a wait (decision 785, Q2): every bound of a store in memory is set at its
open from the room (the allowance, the reserve, the pragmas at an eighth, the guards at a quarter,
the fold, the check of the mount), and only a restart sets them all again.

### What an operator sees

- The console shows the recent lines of the log, by level and by time, and new lines as they come.
- With `log_file_days` above 0, an owner-only file for each day in `STATE_ROOT/logs/`, which starts
  with the lines of the start that the ring held. No panic message is in it.
- With `log_resolution_errors = false`, none of the four lines about a fault of one answer.
- With `store_names = false`, the line of a reply in another case no longer names the question. At
  `trace`, the log names every query, and the manual says so.
- With `log_local_time = true`, the time of each line in the zone of the machine, with its offset.
- With `telemetry_storage = "memory"`, the query log on a memory mount, telemetry off where the
  mount is missing or small, and an empty query log after a reboot.
- `dns_log_dropped_total` gains four reasons, and a stalled standard output counts as `stdout_full`
  in place of `queue_full`.
- The text form of the log writes no colour codes, on standard output too.
- The memory of the log grows from about 9 MiB to about 34 MiB at most.
- The packaged unit keeps `/run/tadoru` from a stop to the next start.
- The new warnings and refusals have their rows in `manual/troubleshooting.md`, the new behavior of
  the commands is in `manual/cli.md`, and `manual/observability.md` says what the ring, the file and
  the drops are.

### Failure and crash points

1. A reader of standard output that stops reading: its queue fills, its lines drop as
   `stdout_full`, and the ring and the file go on.
2. A reader of the route that holds the lock of the ring: the distributor keeps 256 lines aside,
   then drops them for the ring as `ring_busy`. The other sinks go on.
3. A full disk under the files: the lines of the file drop as `file_write_failed`, with a warning
   once a minute, and the ring and standard output go on.
4. A crash of the process: the ring is lost, the file holds each line written before it, with at
   most one broken line at its tail, and the lines still in a queue are lost.
5. A thread of a sink that panics: its lines count as `writer_gone`, and the other sinks go on. A
   panic of `log-out` loses standard output until a restart, as a panic of `log` does today.
6. A panic of the distributor `log` (review LG-A-008): the ring, standard output and the file all
   stop until a restart. The route still answers from the ring as it was, with `stopped: true`, and
   `lost` counts the lines as `writer_gone`.
7. A reader of the route that panics under the lock of the ring: the lock is taken back with
   `into_inner`, and the ring goes on.
8. A start in memory mode with no memory mount, or one too small: DNS runs, telemetry is off, and
   the health and the log say why.
9. A full memory mount: the rows of the writes drop, the health says `full`, and DNS goes on.
10. A copy migration at a start that does not fit the memory mount: the store starts empty, with a
    line and the reason in the health. A rewrite that does not fit refuses, names the room that it
    needs, and keeps every row.
11. A crash during a change of place: the steps of "A change of the place" start again at the next
    start. The old copy is never deleted, so the next start reports it again (ADR-363).
12. A reboot in memory mode: the query log and the statistics start empty, and the fold starts its
    watermark again.
13. A `telemetry.place` that does not read: nothing is deleted, and the health says why.

### The ADRs this feature needs

Two, as `00-phase.md` says. Task 2 writes both, with the next free numbers. ADR-339 and ADR-340 are
the numbers at the time of this draft, after the ADR-338 that feature 03 holds.

**ADR-339.** Its title: "The log writes to standard output, to a ring of recent lines and to a file,
and each sink that can wait has a queue of its own". It supersedes the rule of
`09-observability-skeleton.md` that the log has no file. It amends points 1, 2, 4, 5, 6 and 7 of
ADR-326 (review LG-A-016): point 2, because the ring cuts a line past 64 KiB, and point 7, because
two threads must start and a third can. Its points:

1. The pipe carries events, the plain text of the setup token, and barriers, as three kinds. The
   setup token goes to standard output alone (ADR-326 point 8).
2. The thread `log` distributes each event to the ring and to a queue for each sink that can wait,
   and never waits. Each queue has a bound in items and a budget in bytes, and a full queue drops
   the line for its sink alone. The ring takes a line under a lock that the thread only tries,
   with a short backlog. A read of the ring has a bound of its own. The log takes about 34 MiB at
   most.
3. A stop drains through barriers, under one absolute deadline.
4. The ring keeps 10,000 lines or 4 MiB, in `api`, and `GET /api/logs` reads it for an operator or
   an admin, two reads at a time, with cursors of an epoch. No command uses it, so no socket.
5. A file for each day in `STATE_ROOT/logs/`, owner-only, off by default, kept for `log_file_days`
   and within `log_file_mib`, best effort.
6. `log_resolution_errors` drops four events through the target `resolution`. `log_local_time`
   writes the zone of the machine, through the `time` crate that exists. `jiff` is not added,
   because `time` does the work. It comes in only where a test shows that `time` cannot do it.
7. The reasons of `dns_log_dropped_total` gain `stdout_full`, `file_full`, `file_write_failed` and
   `ring_busy`. A stalled standard output moves from `queue_full` to `stdout_full`.
8. As it turns on, the file writes the lines of the start that the ring holds, up to a boundary
   that the distributor draws, and then the live lines after it. A panic message is never in it
   (ADR-327).
9. The line of a reply in another case follows `store_names`.

**ADR-340.** Its title: "The telemetry store can live on a verified memory mount". It supersedes
part of the layout of ADR-012, which keeps `telemetry.sqlite` in the state root. Rule 4 of ADR-012
stands (review A339-011). It adds to ADR-036 the rule of the mount of a container (review
A339-002). It amends points 1, 2 and 8 of ADR-330, because the rewrite works at the effective place
(review A339-001). Its points:

1. `telemetry_storage = "memory"` puts `telemetry.sqlite` in the runtime root, where the start
   verifies a memory file system with room. Where it does not find one, telemetry is off, and DNS
   runs. There is no fallback to the disk.
2. The effective place is in `STATE_ROOT/telemetry.place`, and every reader of the store reads it.
3. `telemetry_memory_mib` is the room of the mount. The data takes three quarters of it, and the
   rule of ADR-320 point 3 holds on that bound. The writer measures the files of the store before
   each batch, and writes no row past the allowance. The check refuses only a change of
   `node.toml`. A change of `server.toml` that does not fit a node turns telemetry off on that
   node, with the reason.
4. In memory mode, a copy migration at a start that does not fit the room drops the store and
   starts it empty, with a log line and the reason in the health. A `tadoru rewrite` that does not
   fit refuses, names the room that it needs, and keeps every row (decision 345). A redaction that
   lacks room is refused, as ADR-333 says.
5. The store is in a directory of its own state root, `telemetry-<id>`, so two installations never
   share or delete one store. `ramfs` is refused, and the room counts the store that the mount
   holds.
6. The packaged unit keeps the runtime root from a stop to the next start, so a restart keeps the
   store, and a reboot loses it.
7. Superseded by ADR-363, which keeps every old copy and reports it. The text of the draft: the
   start after a change opens the new place first, and only then deletes the copy at the old
   place, by name, under checks of owner and identity. `telemetry.place` holds the pending
   cleanup, with the old identity, until the old copy is gone. So the next start finishes a crash
   or a failed deletion. `telemetry.place` is written atomically, and a file that does not read
   deletes nothing.
8. Amended by ADR-365 and ADR-368: a backup, a restore and a rewrite take the query log only in the state
   root. The text of the draft: a backup, a restore and a rewrite follow the effective place. No archive holds
   `telemetry.place` or `logs/`, and a restore writes the place of a store that it installs.
9. In a container, memory mode needs a `tmpfs` at `/run/tadoru` that is private to the container:
   `--tmpfs`, or a `tmpfs:` entry of compose, and never a named volume. The mount must be writable
   by uid 65532.

Task 19a adds ADR-371, which binds the store in memory to its state root by the identity of the
state root, carries out point 5, and amends the last consequence of ADR-363. It waits for the
confirmation of the maintainer.

### Decisions

The maintainer is away. Zeus decided the seven questions of the plan on 2026-11-06 with the
recommended options (Zeus decisions 281 to 287). They are logged for the review of the maintainer.

1. Who reads the log: an operator or an admin (decision 281).
2. The log file: off by default, in `logs/` of the state root, a file a day, with a number of days
   and a total cap. The files are owner-only, 0600 (decision 282).
3. The route reads the ring alone (decision 283).
4. Local time: the time zone of the machine, through the `time` crate that exists, and `jiff` only
   where `time` cannot do it, with the reason in the ADR (decision 284).
5. Statistics in memory: the whole telemetry store on a verified memory mount. The restart, the room
   and the rule of ADR-320 are fixed first (decision 285).
6. A change of the place: the start deletes the old copy, through the defined steps, with the
   checks of owner and identity and a state for each failure (decision 286). Decision 702 of the
   maintainer replaced it: the server reports the old copy and never deletes it (ADR-363).
7. A runtime root that is not memory: DNS keeps running, telemetry is off, and the health and the
   log say why. No fallback to the disk (decision 287).

Zeus decided five more points after the reviews r1 and r2, logged for the review of the maintainer:

8. A copy migration in memory mode that does not fit the room drops the store and starts it empty,
   with a line and the reason in the health. Decision 345 took the rewrite out of this rule. A
   redaction that lacks room is refused as today. The manual recommends a `tmpfs` of its own over
   the shared `/run` (decision 289).
9. The rule of ADR-320 is judged on the node. The check refuses only the change of `node.toml`. A
   valid change of `stats_retention_days` that does not fit the memory of a node turns telemetry off
   on that node, with the reason in the health. The shared file is never refused for one node
   (decision 290).
10. The line of a reply in another case follows `store_names`, in this feature, and the manual says
    that at `trace` the log names every query (decision 291).
11. When the file turns on, it first writes the lines of the ring since the start. The manual states
    that a panic message is never in the file (decision 292).
12. The writer holds the allowance in memory mode. Before each batch it measures the main file,
    `-wal` and `-shm`. Past the allowance it writes no row, counted, with the reason in the health,
    until a checkpoint brings the files under it. DNS is never held. The readers keep their time
    bounds, which bound how long a WAL stays pinned (decision 295).

Zeus decided one more point after the review of ADR-340, logged for the review of the maintainer:

13. In memory mode, a `tadoru rewrite` that does not fit refuses, names the room that it needs, and
    keeps every row, as ADR-330 promises. Only a copy migration at a start drops the store, because
    the start has no person to ask (decision 345, which narrows 289).

## Tasks

Each task that adds a route or a field writes `manual/api.md` again, in the same commit:
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`. A task that adds a setting gives it
three things: a rule in `Node::RULES`, a row in `manual/configuration.md`, and fresh seeds. The
seeds are those of the fuzz targets `setting_write` (`config`) and `settings_body` (`api`). A
setting lands with its whole behavior: the parts come before it, with no public setting (review
LG-P-018). Each task is one commit of about 400 changed lines of code and docs, with its tests on
top. The estimate of each is in brackets.

- [x] 1. Docs: this feature file. It passes the size of one commit, and decision 288 takes the size
      exception, as decisions 255 and 276 did for features 02 and 03 (review LG-P-019). In the same
      commit: the row of phase 11 in `docs/README.md`, the row D15 of
      `99-reference/admin-portal-gaps.md`, and item 4 of `00-phase.md`. [docs]
- [x] 2. Docs: ADR-339 and ADR-340 in `docs/00-project/02-decisions.md`. In the same commit:
      - `01-wire-format-and-transports/09-observability-skeleton.md`: a note that ADR-339 adds a
        file and a ring
      - `00-project/05-storage-layout.md`, table by table (reviews LG-P-021 and LG-A-021):
        - "Two roots": the runtime row holds the store of memory mode
        - "What the data is": a row for the log files, of the node, in no backup
        - the table of the state root, in its five columns: `logs/` and its files, and
          `telemetry.place`
        - a table or rows for `RUNTIME_ROOT/telemetry-<id>/`, with `telemetry.sqlite`, its side
          files and the files of a rewrite
        - "Ownership and permissions": `logs/` at 0700 and its files at 0600, `telemetry.place`, and
          the directory of the store in the runtime root
        - "Write ownership": the thread `log-file` for the files, and the start and a restore for
          `telemetry.place`
        - the line on the runtime root that goes at every stop, which task 19 changes
      - `00-project/01-architecture.md`: the ring in `api`
      - `03-config-store-and-api/12-privacy-levels.md`: the route of the log
      - the terms "Ring" and "Sink" in `99-reference/glossary.md` [about 250]
- [x] 3. `pipeline` and `resolver`: the line of a reply in another case follows `store_names`,
      before any sink serves the log (reviews LG-A-005 and LG-C-002, Zeus decision 291).
      `resolver::Request` gains `store_names`, which the pipeline sets from the policy of the query,
      and `noticed` writes the name only where it is true. `manual/query-log.md` and
      `manual/observability.md`, with the line on `trace`. Tests:
      - with `store_names` off, a reply in another case at `warn`: no question name in the log
      - with it on, the line names the question, as today [about 150]
- [x] 3b. `tadoru`: the log keeps the HTTP and QUIC libraries at `info` by default, so their frame dumps leave a log at `debug` or `trace`, and `TADORU_LOG` that names a library brings it back (the maintainer, 2026-11-07, decision 374). `manual/observability.md`. Tests: at `log_level = "debug"`, an event of target `h2` at debug is dropped and one of target `tadoru` is kept; with `TADORU_LOG=debug`, the `h2` event is dropped too, and with `TADORU_LOG=debug,h2=debug` it is kept (ADR-348); a revision that changes `log_level` keeps the quiet directives
- [x] 4. `tadoru`: the three kinds of item of the pipe, the metadata of an event through
      `make_writer_for`, and the text form with no colour codes. No new sink.
      `manual/observability.md` (review LG-A-023). Tests (review LG-P-001):
      - the setup token reaches standard output, and is not an `Event`
      - the level, the target and the time of an event, in each form
      - no line holds a colour code of the formatter
      - control: every test of the pipe passes unchanged [about 250]
- [x] 5a. `tadoru`: the budget of a queue as a type of its own, `Budget`, and the pipe named as
      such in `Shared`, with no change of behavior, so the distributor of 5b adds a second budget
      and no move of code (review LO-C-003). Tests: control: every test of the pipe passes, with
      the new names [about 100]
- [x] 5b. `tadoru`: the distributor and `log-out`, with its queue, its budget, the handoff of the
      reservations and the new reasons of `dns_log_dropped_total`. `manual/observability.md`, with
      an alert for each reason, and `manual/troubleshooting.md` (review LG-A-013). Tests:
      - a standard output that stops reading: its lines drop as `stdout_full`, the thread `log` does
        not wait, and the pipe keeps taking lines
      - the high marks of each budget with standard output stalled and a sink that panics
      - the setup token, still to standard output alone [about 350]
- [x] 6. `tadoru`: the stop through barriers, under one absolute deadline, with the control slots.
      Tests:
      - a stop with full queues: each barrier passes, and the stop ends by its deadline
      - a stop with standard output blocked: the process exits at the deadline, and no thread is
        joined in a write
      - a second signal, a dead distributor and a dead sink [about 300]
- [x] 6c. `tadoru`: one collector of the signals, which publishes its first receipt before the
      stop begins, and which counts each receipt. Today two streams read the same signals, and a
      stream merges two signals that come before it is read, so a second SIGTERM can be lost and
      the stop does not end (review LS-C2-002, O5 of task 6). Tests: a hook pauses the collector
      before its first read, the stop begins, a second signal comes, and the collector goes on:
      the process ends with status 1 [about 120]
- [x] 7a. `api`: `api::logs::Ring`, its writer, the epoch and the seq, the protocol of a line
      (predict, lock, drain, evict, reserve, allocate, publish), the cut of a long line, the backlog
      with its headroom, the close and the repair after a panic, and the hooks of a debug build
      (feature `test-support`). Task 7 is split into 7a to 7c (decision 459). A property test holds
      the ring to a model, a `VecDeque` of the same bounds, through random pushes, holds and
      retries. Tests:
      - the ring keeps 10,000 lines and drops the oldest, and a line of 70 KiB is cut with its mark
      - a reader that holds the lock: the backlog takes 256 lines or its bytes, then `Busy`
      - no copy before its room, with a full ring and a full backlog and a line of 7 MiB (review
        LR-P-001)
      - a reader that panics under the lock: the ring goes on. A writer that panics at each step
        of a change: the ring stays whole (review LR-P-005) [about 900, a size exception of decision
        460]
- [x] 7b. `api`: the read: `Reader::read`, the filters by level and by time, the cursors and their
      range, the bound of a snapshot, `reset` and `gap`. A property test holds the reads to the
      model. Tests: the cursors 0 and `u64::MAX`, an empty ring and a cursor past the newest (review
      LR-P-003), a read of 1 MiB and one line more, a cursor of another epoch, a cursor that left
      the ring, and a filtered poll that names the newest line it looked at (review LG-A-002)
      [about 190]
- [x] 7c. `tadoru`: the thread `log` writes the ring, with the retry before each item and at an
      absolute deadline, `ring_busy`, the accounts of an event, and the close that counts the lost
      backlog as `writer_gone`. `manual/observability.md`. Tests:
      - lines of 1 MiB and 7 MiB under a held lock, each sent and written apart: the copies stay
        in the bounds, and the ring pins no long line (reviews LG-A-001 and LR-P-006)
      - a reader that holds the lock: the backlog takes 256 lines, then `ring_busy`
      - a held line reaches the ring on a quiet log, and `Plain` items and barriers drain the
        backlog too (reviews LG-A-007 and LR-P-002)
      - each refusal counts once in `lost`, and a `Plain` item never (review LR-P-008)
      - a standard output that stops reading: the ring still takes each line [about 150]
- [x] 8a. `api`: the cursor text, the decode of the query and the page of JSON, with no route.
      Task 8 is split into 8a, 8s and 8b (decisions 469 and 473, review LR-8P). Tests:
      - each cursor reads its own text, the text is canonical, and a mangled one never panics
      - the whole decode, through the extractor of axum, against a model (decision 473, Q4)
      - a page counts its whole JSON at each bound, in each direction, with the longest metadata
      - a page of long lines stops by its escapes, and a page is one buffer of its size
      - a page after a cursor of another epoch takes the rules of the newest page
      - a poll with `level=warn` across 20,000 lines of `info`: no `gap` (review LG-A-002)
        [about 300]
- [x] 8s. `config`, `acme`, `blocklist-sources`, `api`, `core` and `tadoru`: an audit, so that no
      log line holds unchecked text from outside the server before the route serves the log
      (decisions 469, 475 and 478, review LR-8S). A refusal of the configuration is logged by its
      file, setting, line and rule. A failed read of a file of the state root names its line. A
      URL shows its scheme and its host alone. An ACME problem shows its step, its status and a
      known category. A panic is logged and answered with the id of its task. The ring takes the
      events of the crates of the server alone. A failed login names an account that exists, or
      "an unknown name". Four commits, 8s1 to 8s4. Each test goes through the real source, in the
      text and the JSON form [about 1600]
- [x] 8b1. `api`: the deadline of a delivery, with no route. `api::logs::Watch` holds the bytes of
      each body that a route gives it, and hands back a `Delivery`, the body that copies them out
      in chunks. The socket and the doors put the watch of each connection in its requests, and
      wait on it beside the connection: a body not taken within 30 seconds loses its bytes at once,
      and its connection closes gracefully within the shutdown bound (decisions 473, 474 and 521).
      Task 8b is split into 8b1 and 8b2 (Q1 of the plan of 8b). Tests:
      - a stalled body on the socket, and on a stream of HTTP/2 beside a stream in flight that
        still gets its answer: the bytes go at the deadline, and the connection closes
      - the control: a body read whole leaves its connection open past the deadline
      - the watch on a paused clock, a body registered in the gap before the wait (review
        LB1-001), and the chunks of a body [about 350]
- [x] 8b2. `api` and `tadoru`: `GET /api/logs`, after 8s: its row in the role guard, its two reads
      at a time with the permit in the bytes that the watch holds, the abort of queued work, and
      the wiring. `manual/api.md`, `manual/observability.md`, `manual/troubleshooting.md` and
      `manual/accounts.md`. Tests:
      - the guard refuses before the route, on each door, for `GET` and `HEAD`
      - a page by level and by time, the pages of `before`, the polls of `after`, `reset` and `gap`
      - a distributor that panicked: `stopped`, and `lost` with `writer_gone`
      - two snapshots held across the turn of the ring (review LR-8P-010), a third read `429`, and
        the permit that lives with the bytes of a page (review LR-8P-003)
      - a queued, a running and a panicking read give their permits back (review LR-8P-009)
      - a viewer `403`, the socket with no token `401`, and each `400` [about 350]
- [x] 9. `tadoru`: the file sink, with no setting: the thread `log-file`, the directory and the file
      opened with their checks, the whole writes and the end of a cut line, and the line end added
      at an open. Tests with a directory of the test:
      - a link at the name of a file, a pipe there, a file of two links, and a file of mode 0644
      - a short write and a write that fails after a part: one broken line, and the next whole
      - a file whose tail has no line end, read through its second descriptor [about 350]
- [x] 10. `tadoru`: the cap and the prune of the files, with a clock of the test: the total before
      each write, the deletion of the oldest, the day that stops, and the prune by days. Tests:
      - the total never passes `log_file_mib`, with a file of the day that grows
      - a lowered cap applied at once, and a file of the day already past it
      - a deletion that fails: the day stops, with one warning
      - a free room under the floor: the file stops, and starts again once room comes back (review
        LG-A-019)
      - a clock that steps from 1970 to today: the file of this run stays (review LG-A-022)
      - a line larger than the room above the floor: not written, and counted as `file_full` (review
        LG-C-004)
      - a change of day, and a file of another name left alone [about 350]
- [x] 11. `config` and `tadoru`: `log_file_days` and `log_file_mib`, with their rules, the wiring of
      the file sink to each revision, and its warnings through the pipe. `manual/configuration.md`,
      `manual/observability.md`, `manual/install.md` and `manual/troubleshooting.md`. Tests:
      - a revision that turns the file on: the file starts with the lines of the ring since the
        start, and says how many left before (review LG-A-015)
      - lines logged from several threads while the file turns on: each `seq` is in the file once.
        The replay holds the lines up to `S`, and the live lines come after it (review LG-C-006).
      - a revision that lowers the days, and one that turns the file off
      - a failing file with standard output blocked: the warning goes through the pipe, and the
        thread `log-file` does not wait
      - the manual says three things of task 10 (review LC10-P-011): the cap covers only the managed
        files, and an entry with the name of a day that is not one is left out with a warning; the
        cap can delete the earlier days of this run, but never the file of the day; and the check
        of free room reserves nothing against other writers of the file system [about 300]
- [x] 12. `config` and `tadoru`: `log_local_time` and the timer of the two forms. A task finds the
      offset with the `time` crate. The day of the file follows the local zone. A machine with no
      zone gives UTC with a warning. `manual/configuration.md` and `manual/observability.md` (review
      LG-A-023). Tests (review LG-A-014):
      - the offset found from several threads at once, in a child process with `TZ` set
      - a line with an offset given to the timer, in each form
      - a change of the clock for summer, in a child process: each line names the right moment
      - no `TZ` and no `/etc/localtime`, and a `TZ` that names a missing file: UTC and one warning
      - the ring keeps `at_ms` in UTC [about 350]
- [x] 13. `pipeline`, `resolver`, `config` and `tadoru`: the target `resolution` on the four events,
      `log_resolution_errors`, and the directive of the filter. `manual/configuration.md` and
      `manual/observability.md`. Tests:
      - each of the four events has the target `resolution`, and each keeps its guard of
        `store_names`
      - with the setting false, none of them reaches a sink, and a line about the server itself
        still does
      - with `TADORU_LOG` set, the setting changes nothing, and one warning says so [about 250]
- [x] 14a. `state`: the place of the store as a value: the requested place (`Storage`, `Room`), the
      effective place (`Place`, `Root`, `StoreId`), and the bound of the data in memory
      (`Retention::at`, with the reason `Unfit`). A part of a day counts as a day, to the nanosecond
      (review SP-P-005). Task 14 is split into 14a and 14b (decision 605). Tests:
      - the bound is the smaller of `retention_mib` and three quarters of the room
      - at 64 MiB, 204 days fit and 205 do not, and 1826 days need 571 MiB. At 80 MiB, 256 days
        fill the share to the octet and 257 do not (reviews LG-A-012 and SP-P-004).
      - the days that fit and the room needed are tight, for every room and every day of the setting
      - the text of a `StoreId` is 32 lowercase hexadecimal digits, and nothing else reads
        [about 300]
- [x] 14b. `config`: the check across files of ADR-320 point 3, judged on the node, in
      `ConfigManager::judge`, with no public setting yet: every `node.toml` asks for the disk and 64
      MiB until task 19. Tests:
      - 1826 days refused at 64 MiB in a change of `node.toml`, with the days that fit and the room
        that they need. 204 days taken, and 205 refused (review LG-A-012).
      - a change of `stats_retention_days` in `server.toml` that outgrows a node in memory mode:
        taken, and `Retention::at` gives that node `Unfit` with 204 days that fit (review LG-A-017).
        The start that then runs with telemetry off is task 15.
      - the check on the requested place of a revision that waits for a restart
      - a running place that does not read, `Adopt` and a rollback pass. A refused save keeps its
        row, and a dry run keeps none (reviews SP-P-001, SP-P-002 and SP-P-006) [about 300]
- [x] 15a1. `state`: the checks of the mount, 1 of 5 (task 15 is split into 15a1 to 15a4 and
      15b, Zeus decisions 617 and 623). On the held runtime root it checks for a tmpfs with a size
      limit and refuses `ramfs`, compares the identities of the two roots and of the store
      directory, measures the room, makes `telemetry-<id>`, and gives the reason of telemetry
      off. Linux alone. Tests:
      - a start on a `tmpfs`, on a disk, on `ramfs`, on a mount too small or with no limit, and
        with one directory for both roots
      - two state roots on one runtime root: two directories, and neither touches the other
        (review LG-A-018)
      - memory mode whose counts of `stats_retention_days` do not fit the room: `Unfit` (review
        SP-A-001)
      - a directory replaced right after the make: refused, and kept (review SS-C-003) [about 650]
- [x] 15a2. `state`: the trusted path and the store that the mount holds, 2 of 5. Tests: a path
      that another user can change, a file of the store with a second name, a link or no regular
      file, and a store that fills and a restart on the same mount: it settles (review LG-A-003)
      [about 150]
- [x] 15a3. `state`: the held directory, 3 of 5. The open of SQLite with no create and the check
      that this process holds the file, and each read-only open checked before and after. Tests: a
      read of a directory swapped in is refused, and a file that SQLite found in a directory
      swapped in and back is refused (review SS-P-001) [about 270]
- [x] 15a4. `state`: the writer settles its place, 4 of 5. `start_unplaced`, `Writer::place`, the
      check before `Ready`, the bound of the data in memory, and `off`. Tests: the log waits while
      its place settles, a directory swapped before the open and before `Ready` (reviews SS-P-001
      and SS-P-002), a restart that keeps its rows (review LG-A-003), two state roots with their
      own rows (review LG-A-018), `Unfit` turns the log off (review SP-A-001), the bound through
      every reload, and a stop and a panic before the place (reviews SS-P-010 and SS-A-002) [about
      500]
- [x] 15b. `tadoru`: the start asks for the place of the running revision, after the reconcile,
      with no public setting and no id yet, 5 of 5. Tests: DNS and the API answer while a gate
      holds the place before it settles (review SS-P-008), and a request of the test whose peer
      never answers ends at its deadline (review SS-K-001) [about 60]
- [x] 16. `tadoru` and `state`: the start of the store at its place, 2 of 2: `telemetry.place`,
      written atomically, missing, damaged, or of another identity after a reboot. `temp_store`, the
      checkpoint, `journal_size_limit`, `SQLITE_FULL`, and a copy migration that does not fit, which
      starts the store empty. Tests:
      - a missing place file at an upgrade, a damaged one (nothing deleted), and one after a reboot
        (review LG-A-010)
      - `SQLITE_FULL` from an injected error: the rows drop, the health says `full`, DNS answers
      - a mount larger than the allowance, with a reader that holds a snapshot. The writer stops at
        the allowance, counts its rows and gives `full`. It writes again after the checkpoint, once
        the reader ends (review LG-C-003)
      - a copy migration that does not fit: the store starts empty, with a line and the reason
        (review LG-A-004)
      - an `#[ignore]` test on a `tmpfs` of 16 MiB, which needs root, for the check of a release
        [about 350]
- [x] 16a. `state`: `telemetry.place` as a value and a file, 1 of 9 (task 16 is split into 16a to
      16e2, Zeus decisions 662, 664, 665 and 672, decision 623). Its one text, which ends with
      `complete = true` and records the boot beside each identity, its read, its atomic write, the
      `.new` that a crash left, and `StoreId::random`. No caller yet, and no new value of the
      health. Tests: the whole text, each damage and each prefix of a text read as damage (reviews
      SR-P-008 and SR-A-013), a later version is named as one, the property test of the one text, a
      write that fails or crashes on either side of its rename, and an equal identity in another
      boot that deletes nothing [about 580]
- [x] 16b. `state` and `tadoru`: the start reads and writes the place, 2 of 9: the id from the
      file, a missing file at an upgrade, a damaged one, a reboot, and a change that records its
      cleanup and deletes nothing (decision 662). The health gains `old_copy` and the reasons
      `place_unread` and `place_unwritten`. Tests: each row of the table of the start, a damaged
      file on the disk and in memory (nothing deleted), a reboot, an equal identity in another
      boot, and through the binary on the disk (review LG-A-010) [about 490]
- [x] 16c. `state`: the memory of a store in memory, 3 of 9: `temp_store = MEMORY` with the
      temporary files of a redaction counted in memory, `journal_size_limit` and
      `wal_autocheckpoint` at an eighth of the room, the guard of each statement on the resident
      size of the process, and at most four readers (review SR-P-007, decision 665). No new value
      of the health. Tests: the pragmas, a sort past its guard by its peak, a fifth reader and the
      wake of one that waits, and a guard whose measure fails [about 470]
- [x] 16d1. `state`: the measure and the bounds of the rows in memory, 4 of 9 (task 16d is
      split into 16d1 to 16d4, decision 623): the measure with the growth that a checkpoint owes,
      the bound of a row, of a batch and of a delete, the reserve of min(4 MiB, room / 16) (Zeus
      decision 664), and the admission, with no caller yet. No new value of the health. Tests: the
      reserve and the steps of each room, the reserve that a write that grows keeps, the owed
      growth on the mount, the property test of the bounds on random rows, and a deterministic
      worst case [about 540]
- [x] 16d2. `state`: the rows in memory within the room, 5 of 9: the batch cut by its bound,
      each piece and the record of drops admitted, `full`, a measure that fails, `SQLITE_FULL`, and
      the drain of a stop. The health gains `full` and `unmeasured`. Tests: a pinned snapshot that
      stops the writer at the room (review LG-C-003), `SQLITE_FULL` from SQLite inside a batch,
      each measure that fails (review SR-P-006), a mount with too little free room, the drain of a
      stop with no room (review SR-X-002), the lines of a stall that flips, and an `#[ignore]` test
      on a real `tmpfs` of 16 MiB [about 400]
- [x] 16d3. `state`: the fold in memory within the room, 6 of 9: the bound of a publication by
      the cells of its rows, new and deleted (reviews SR-X-005, SR-A-002 and SR-K-001), a fold of
      the writer admitted by it (review SR-X-004), and a pass that shrinks to the room left and
      waits its interval (review SR-X-006). Tests: the bound of a fold of the writer, of a
      publication that replaces large lists, and of the longest names into new trees, and a fold
      that shrinks and goes on [about 470]
- [x] 16d4. `state`: the writes in memory that give room back, 7 of 9: each step of the prune,
      of the buckets, of the cut of the lists, of the give-back and of the scrub admitted with its
      bound (reviews SR-X-003, SR-A-001 and SR-A-003), an oldest hour cut in chunks (review
      SR-K-002), no move of pages after a failed checkpoint, and `Full::Checkpoint` (review
      SR-K-003), and a refused publication of the fold that has the prune free its room (Zeus
      decision 690). Tests: every path under a sampler of the files (review SR-P-001), a store
      that keeps up with its rows with a pass of the prune after each turn (review SR-K-004), a
      room cut below the cut of its oldest hour, a checkpoint that fails, a step that moves no
      page, and a busy hour at the bound of the least room [about 590]
- [x] 16e1. `state`: the measure of a migration and of a redaction in memory, 8 of 9: the smaller
      of the mount and the room left, and a measure that fails refuses the step and keeps every row
      (`Off::Unmeasured`). The guard of the writer counts each step of a migration from its start.
      Tests: a measure that fails before a migration, and the room of a step [about 200]
- [x] 16e2. `state`: a migration that does not fit, 9 of 9: the marker `telemetry.reset` before
      the first removal, the marker, each removal and the new file under the lock of the stage, and
      a marker that does not go keeps telemetry off (reviews LG-A-004, SR-P-004, SR-P-005, SR-X-001
      and SR-X-007). The health gains the store started empty. Tests: a copy that does not fit, a
      stop during the reset, before the marker and after the removals, a crash at each point of the
      reset, side files with no main file, a file of the store with a second name, and a marker
      that does not go [about 500]
- [x] 16f. `state`: move the end of a pass of the writer, what `write_rows` does after its batch
      (the record of drops, the prune where it is due, the scrub and the checkpoint of a stall),
      into one function that `write_rows` and the test helper `Turns` of `admit_tests.rs` both
      call, so that helper cannot drift from its order (review PF-A-003)
      As built: `close_pass` in `telemetry.rs` holds the record of drops, the bound of the fold,
      the prune, the turn of the fold, the scrub, the checkpoint of a stall, the look at an old
      copy and the line of a slow turn (task 23e), in the order that the writer had. `Turns` calls
      it with `FoldTurnIn::LeftOut`, the one step that it leaves out, because its fold on a
      snapshot is out of scope. The test `a_busy_hour_at_the_bound_of_the_least_room_publishes` of
      `fold_room_tests.rs` keeps its own pass, because it publishes between the prune and the end
      of the stall, so the turn of the fold does not fit it. No change of behavior. Break: a step
      left out of `close_pass` fails a test
- [x] 17. `state`: a change of the place, by the eight steps, with the pending record of
      `telemetry.place`. The server never deletes the old copy, and reports its absolute
      directory, its files and their room until it is gone, with no command (decisions 702 and
      707, ADR-363). Task 17 is split into 17a to 17c (decision 623). Tests:
      - a change each way: the new store opens, the old copy stays byte for byte, and the report
        comes
      - a copy deleted by hand, in a path with a space and a `'`: the next start ends the record
      - only the names of the store, a name that does not read, a new place that fails, and a store
        that does not open
      - one directory for both places, an old directory that holds the state root, and one inside
        it, after a real open: no report (reviews PC-P-008, PC-X-001 and PC-A-005)
      - a boot that is not known, a link or another directory at the old name, another boot, and a
        missing runtime root
      - a step 5 and a step 7 that fail, before and after the rename, and no sweep of an old copy
      - a look while the server runs and while the log is off, and the binary with a real crash
        after step 5 and with relative roots
      - [x] 17a. `state`: the design, and the look at the old place, with no caller [about 590]
      - [x] 17b. `state`: ADR-363, the look at the start, the report, the end of the record, and
        the sweep at the effective place [about 420]
      - [x] 17c. `state`: the look once a minute, the end that is owed, the troubleshooting rows,
        and the binary tests [about 150]
- [x] 17d. `state`: record the identity of the runtime root beside the cleanup in `telemetry.place`, a
      new version of its form, so a runtime root renamed or swapped on the same mount in one boot
      keeps the record of its old copy (review PC-Y-002, decisions 714 and 815). Tests: version 2
      and the bytes of version 1, its damage and a later version, the judgement with the root, a
      swap after and before the change, another root, one inside the state root, a link to the old
      one, a record of version 1, a reboot, an upgrade whose write fails, and a restore over a
      swapped root
- [x] 17e. `state`: a start in memory under a runtime root that replaced the one of its store, in one
      boot, writes the new root over the record of the old one, so a store left under the old root
      is never reported (decision 815, Q6 of the plan of task 17d)
- [x] 17f. `state`: a restore whose store in memory sits under a runtime root that was swapped in one
      boot says no line of an old copy, though the next start keeps the record of it. It omits a
      warning, and is no guarantee of safety (decision 815, Q7 of the plan of task 17d)
- [x] 18. `state` and `tadoru`: backup, restore and rewrite of the query log in the state root
      alone (decisions 717, 720 and 722, ADR-365 and ADR-368). `telemetry.place` and `logs` join the names that
      no archive holds. A backup leaves a query log in memory out, a rewrite refuses it, and a
      restore whose configuration keeps the log in memory leaves the query log here as it is. A
      restore into the state root writes `telemetry.place` first, and refuses an old copy there.
      The record of the place fails closed. Task 18 is split into 18a to 18c (decision 623). Tests:
      - a backup, a restore and a start on the disk, and across a change of place
      - an archive that names `telemetry.place`, and one with a file under `logs/`: refused (review
        LG-A-006)
      - a restore whose configuration keeps the log in memory: the log left out, and the query log
        here byte for byte
      - a rewrite of a query log in memory: refused, and every file stays
      - [x] 18a. `state`: an archive with a side file of a database is refused, in its manifest and
        among the entries that it unpacks, and a restore removes the `-journal` of a database that
        it replaces. One rule of the reserved names serves both (reviews PB-P-008 and PB-P-009)
        [about 160]
      - [x] 18b. `state` and `tadoru`: the record of the place fails closed, and backup and rewrite
        take the query log only in the state root (decision 720, ADR-365), with the reserved names
        `telemetry.place`, `telemetry.reset`, `telemetry-` and `logs`, and a start that stops on an
        aside of a rewrite at the state root that it takes again [about 430]
      - [x] 18c. `state` and `tadoru`: a restore installs the query log only into the state root, and
        a restore whose configuration keeps the log in memory leaves it as it is (decisions 717 and
        722) [about 330]
- [x] 18d. Tests: a `tadoru backup --include-telemetry` beside a running server, in each place that
      `telemetry.place` names, which carries the rows of the running store or leaves the log out
      (review PB-A-107)
- [x] 19. `config`, `api`, `tadoru` and `packaging`: the public settings `telemetry_storage` and
      `telemetry_memory_mib`, with their rules and the wait for a restart, the field `telemetry` of
      the full health, and `RuntimeDirectoryPreserve=yes` in the unit. The five places that say a
      stop takes the runtime root change, the step of `packaging.yml` among them (review LG-A-011).
      `manual/configuration.md`, `manual/install.md` (with a `tmpfs` of its own, and that of a
      container), `manual/backup.md`, `manual/cli.md`, `manual/query-log.md` and
      `manual/troubleshooting.md`. The mount of a container that `manual/install.md` gives is
      private to the container: `--tmpfs` or a `tmpfs:` entry of compose, never a named volume. It
      is writable by uid 65532 (review A339-002). `node::requested_place` reads the two keys and
      answers `Result<(Storage, Room), ConfigError>`: `Node::validate` passes the error on, and
      `place_asked_by` of the write path reads it as a place not known (review SP-A-004). Tests:
      - a `PATCH` of `telemetry_storage` answers it in `waits_for_restart`
      - a `PATCH /api/server` of `stats_retention_days` that outgrows the room of a node in memory
        mode: taken, and telemetry turns off at the next prune with the reason of `Unfit` (review
        SP-A-001)
      - the health on the socket names both places, and its answer of liveness on a TCP door does
        not
      - the unit file holds the line, which `tadoru/tests/packaging.rs` reads
      - the step of the workflow: a stop keeps `/run/tadoru`, and a start takes the stale socket
      - DNS answers through the binary at each start in memory mode that turns telemetry off (no
        tmpfs, ramfs, no room, `Unfit`, `place_unread`), while the store is `full`, and while a
        read passes the guard of its memory (Zeus decision 662, Q4)
      - the health words `full`, `unmeasured`, `old_copy` and the store started empty, from
        `TelemetryStore::full`, `unmeasured`, `old_copy` and `emptied`
      - `manual/observability.md`: the reasons `store_full` and `store_unmeasured` of
        `dns_querylog_dropped_total` (Zeus decision 662, Q5)
      - a marker of a reset found beside a whole store, from a stop after the marker and before
        the first removal: the start measures the step again, and keeps the rows where it fits now
        (review SR-A-019). Task 19 is split into 19b to 19g (plan pass QP-P, decision 785), and
      19a stays the open line after them:
      - [x] 19b. `state`: the bounds of a pass read once, with the fixed room, so the check of the
        counts and the prune of that pass read one snapshot (review QP-P-002). Counts that no
        longer fit turn a store in memory off at that pass, from `ready`, until a restart, in this
        order: the reason and `Failed`, no more work of the pass, the fold cancelled, the
        connection and the guards let go, then the queue counted (review QP-P-003). The effective
        place, with its room, set with `Ready` and kept after the move (review QP-P-005), and the
        old copy not known beside `place_unread` (review QP-P-006) [about 300]
        As built: `Limits` keeps the room of a store in memory, fixed until a restart, and
        `judged_for_a_pass` reads the bounds and their judgment (`Retention::at`) under one lock.
        `close_pass` reads them right after it records the drops of the pass, so a store that turns
        off keeps that record (review QP-A-002), and the prune of the pass takes that read
        (`Pruning::run_with`). The gate point `after-bounds` holds the writer right after the read.
        `Stage::turn_off_running` is the one move out of `Ready`: it sets `Off::Unfit` and
        `Failed` under the lock of the stage, and drops the report of a stall. `close_pass` then
        answers `Pass::Off` with nothing more done, and `write_rows` stops the fold, which drops
        what it read, leaves a scrub that is owed to the next start and sets its gauge to 0
        (reviews QP-A-003 and QP-Y-001), empties the room, the held directory and the watch of the guard of its thread,
        drops its connection, and answers `Ended::Off`, so its thread counts the queue
        (`count_while_off`). A reader that passed the check of the log before the move ends on its
        snapshot. `Effective` is set by `Stage::reach_ready` in the same step as `Ready`, and
        `TelemetryStore::effective` gives it. Tests: `unfit_tests.rs`. Break: each test names one
      - [x] 19c. `state`: a marker of a reset that tells the store from its replacement, so a
        start that finds the marker beside the store measures the step again and keeps the rows
        where they fit (reviews SR-A-019 and QP-P-001) [about 200]
        As built: the marker has a version 2, with `removed = false` from `reset::begin` and
        `removed = true` from `reset::mark_removed`, which the reset writes after its last removal
        and before it makes the empty file, under the lock of the stage. `reset::found` gives the
        reason and `Removal`: `NotBegun` for a main file beside `false`, `Begun` for a main file
        gone or `true`, and `NotKnown` for a main file beside a marker of version 1 or one that
        does not read. A start removes the marker of `NotBegun`, with its line, and opens the store,
        whose migration is measured again; a marker that does not go keeps telemetry off with
        every row. It finishes the reset of the two others, with a warning for `NotKnown`. A check
        of the main file that fails with another error than a missing name keeps the marker and
        every file, and the log is off with `Off::StoreFile` and the cause (review QP-X-001). Tests:
        `reset_found_tests.rs`. Break: each test names one
      - [x] 19d. `core`, `config`, `api` and `tadoru`: the two settings, both waiting for a
        restart, with the request of the start kept across every reload (review QP-P-004), the
        template, the seeds and `manual/configuration.md` [about 450]
        As built: `raw::Node` gains the two keys, and `node::requested_place(raw, file)` answers
        `Result<(Storage, Room), ConfigError>`, each refusal by its key. `Node::validate_held`
        passes it on, and `ConfigManager::place_asked_by` reads a refusal as a place not known.
        Both rules have `SometimesAfterRestart`. `tadoru_core::Serving` gains
        `telemetry: Option<TelemetryServed>` (`Disk`, `Memory { mib }`): `None` until the start
        asks for the place, then the value of that ask, which `Reload::serve_telemetry` keeps in a
        `OnceLock` and each commit copies, never from the revision or the store.
        `Node::waits_for_restart` names `telemetry_storage` where the storage differs from the
        start, and `telemetry_memory_mib` only where both ask for memory with two rooms: a move to
        memory takes its room with the storage. The commit warns with the line `the query log keeps
        the place and the room of its start, and a new one needs a restart`. The template gains the
        section `Query log store`, and the ten node seeds of `setting_write` are written again.
        Tests: `config/src/node/telemetry_tests.rs`, `api/src/routes/place_settings_tests.rs`,
        the schema in `setting_rules.rs`, and `a_commit_keeps_the_place_of_the_query_log_that_the_start_asked_for`
        in `tadoru/src/main.rs`
      - [x] 19e. `api` and `tadoru`: the field `telemetry` of the full health, its role tests, and
        `tadoru health`, with `manual/cli.md`, `manual/observability.md` and
        `manual/troubleshooting.md` [about 450]
        As built: `api::telemetry_health` builds the field from the running `node.toml` and one
        value of the store, `TelemetryStore::reports`: the stage publishes its lifecycle and every
        report as one value again under its lock at each change, and the move off clears the stall
        in that step, before it publishes. A read takes the value with no wait for the lock of the
        stage, so `query_log` and `telemetry` come from one state of the store, a running store
        never reads as opening, and a log never reads as off and full (reviews QP-X-101, QP-A-103
        and QP-Z-001). The gate point `move-off` holds the move inside that lock for the tests. It
        gives `requested`, `effective` (with its room in memory), and `off`, `full`, `unmeasured`,
        `emptied` and `old_copy`, each a word of a closed set with the text of the store, `off` with
        the figures of `unfit`, and `old_copy` with the count of its files, not their names. A
        directory is text for a person, not for a program, so a path that is not UTF-8 still
        serializes. A client shows a word that it does not know as `other`, and `tadoru health` does
        so. The full report alone has it: the socket, and a TCP door with a credential of any role.
        Tests: `api/src/routes/telemetry_health_tests.rs`, and the words of `tadoru health`
      - [x] 19f. `packaging` and docs: `RuntimeDirectoryPreserve=yes` and the five places, with
        `manual/install.md`, `manual/backup.md` and `manual/query-log.md` [about 300]
        As built: the unit has `RuntimeDirectoryPreserve=yes`, which `tadoru/tests/packaging.rs`
        reads. The step of `packaging.yml` stops the service, finds `/run/tadoru` and the socket
        of the stopped server there, sees `tadoru health` fail, starts the service, and waits 30
        seconds at most for `tadoru health` through that socket. The comments of the unit and of
        `packaging/install.sh`, the note of `03-config-store-and-api/05-file-watcher.md` and the
        storage layout say that a stop keeps the runtime root and a reboot empties it.
        `manual/install.md` mounts a tmpfs of its own at `/run/tadoru` itself, with a line of
        `/etc/fstab` ordered before the service, and gives a container `--tmpfs` or a `tmpfs:`
        entry of compose, writable by uid 65532, never a named volume, and says that Docker empties
        it at a stop
      - [x] 19g. Tests: DNS through the binary at each start in memory mode that turns telemetry
        off, while the store is `full`, and while the largest read of the API runs. The guard of the
        memory of a read is tested in `state` (task 16c), where a test sets its limit: no read of
        the API passes a quarter of the room on demand, and the binary has no hook for it (Zeus
        decision 796). A test that needs a mount is `#[ignore]` and fails where its variable is
        missing (review QP-P-007)
        As built: `tadoru/tests/telemetry_memory.rs`. In every suite: a runtime root on the disk
        of `/var/tmp` (`not_memory`), the default counts at 64 MiB (`unfit`), and a
        `telemetry.place` that does not read (`place_unread`, the old copy not known). Ignored, each
        with its variable: ramfs (`TADORU_TEST_RAMFS`), a tmpfs with too little room and a store
        that a filler file makes `full` (`TADORU_TEST_SMALL_TMPFS`), and on `TADORU_TEST_TMPFS` a
        change of `stats_retention_days` over the socket that turns a running store off, and a
        backup with `--include-telemetry` beside a server in memory, which leaves the query log out
        and says why (Zeus decision 786), and DNS answers within 2 s each, while the largest read
        of the API (a page of 1000 rows that `name_contains` filters and `duration` sorts) runs
        again and again on a store in memory. The guard of the memory of a read has no binary test
        (Zeus decision 796): no read of the API grows the process past a quarter of the room on
        demand, and the child-process test of task 16c in `state` holds it with a limit that the
        test sets
- [x] 19a. `state`: bind the id of the store to its state root, so a copied state root cannot
      report the live store of its original as an old copy, nor share it (decision 703, Q1 of the
      plan of task 17, ADR-371). `manual/troubleshooting.md` no longer tells a person to check the
      path against a copied state root.
- [ ] 20. Tests and docs: the exit criterion of the phase, and the checks of a release. It changes
      no code that runs. Tests (three of them wait for a run with root by the maintainer):
      - a server writes lines at each level, `GET /api/logs` gives them by level and by time, and a
        poll by `after` reads the new lines alone
      - an `#[ignore]` test of the packaged service: a restart and a stop and a start in memory mode
        keep the query log, through systemd [about 250]
      - each `#[ignore]` test of task 19g runs, on the mounts that it names, and the run is
        recorded with the commit (review QP-P-007)
      As built: `tadoru/tests/log_exit.rs` runs the binary at `log_level = "trace"`, and each line
      has a real cause. An error comes where `metrics_listen` names a port that the test holds. Each
      commit tries that port again, so the test tells the lines apart by their seqs. A warning comes
      where `PATCH /api/node` asks for a longer `clock_grace_minutes` than the start had. The start
      writes lines at `info` and `debug`, and each query writes the line `routing` at `trace`. Each
      level gives no quieter line and at least one line of its own. A read with no level gives
      `info` and louder, with lines at `info`. `since` and `until` split the lines at a whole
      second. An error and a query come before it, and a warning and a query after it. A poll starts
      from the cursor of a first read. It gives each later line once, oldest first, with no hole in
      the seqs, until the line of a new query comes. A poll at `warn` does not give the line of a
      query after its cursor, and moves its cursor past it. Then it gives the warning.
      `tadoru/tests/service_memory.rs` is the test of the packaged service. It is `#[ignore]`, and
      it changes the service, so it runs only on a host that is there for tests (decision 822). It
      needs root, `TADORU_TEST_SYSTEMD` with the DNS listener of the service, and the file
      `/etc/tadoru-disposable-test-host`, which the operator makes by hand. It changes nothing where
      the query log is not on the disk, or a store in memory is in `/run/tadoru`. It also changes
      nothing where the store on the disk holds counts. Its head says how to run it, and what it
      changes and puts back. It stops the service. Then it applies memory mode as the user of the
      service, with `tadoru config apply`, so the files stay that user's. A row of the query log
      stays across `systemctl restart`. It stays across `systemctl stop` and `systemctl start` too,
      and the store stays in `/run/tadoru` while the service is stopped. At its end, the test
      removes its own account and stops the service. Once systemd says that the service is stopped,
      it puts the two files back. Once both are back, it removes the store that `telemetry.place`
      names, and starts the service. A step that fails stops the steps after it. On a pass, the
      health must ask for the storage of before the test. Each command runs in a process group of
      its own, which a time limit ends. The ignored tests of task 19g ran on 2026-11-19, on `main`
      at 0e2b3e94c with the tests of this task beside it. The three tests of `TADORU_TEST_TMPFS`
      passed on `/dev/shm`, a tmpfs, as the user of the lane, with `--test-threads=1`. The test of
      ramfs passed in a user and mount namespace (`unshare -rm`), on a ramfs that the namespace
      mounted. The two tests of `TADORU_TEST_SMALL_TMPFS` cannot run in such a namespace. There the
      directories of the real root belong to user 65534, so the trusted path refuses the store with
      `open_path` before it measures the room. Those two tests wait for a run with root, and so does
      the test of the packaged service. The maintainer chose to run all three in CI (decision 831).
      The job `unit` of `packaging.yml` ran them as root, only where the workflow ran on its own
      and not in a release call (decision 835). Those runs stopped on 2026-10-21, and
      `packaging.yml` went with ADR-372. Now the job `root-tests` of `.github/workflows/scheduled.yml`
      runs the three tests each night on the self-hosted runner, outside `ci passed`. The
      steps were kept in
      `.github/workflows/packaging.yml` at commit 5781bd295, lines 633-726. They remove the store
      on the disk first, make the marker file, and check that each run counted the tests that
      they name. The precondition of the service test had counted the bookkeeping row of
      `stats_lists_pages`, so it refused every store. It now leaves out that table and
      `stats_watermark`, and a test without root holds it (decision 837). The task stays open until a run of those tests passes and is
      recorded here with its commit.
- [x] 21. `state`, `api` and `tadoru`: `name_contains` on `GET /api/queries`, a match of part of the
      name (decision 620, plan pass NC-P, decision 627). `state::NamePart` holds 1 to 255 bytes from `!`
      to `~`, folded, and `Filter::name_contains` reads `instr(name, ?) > 0`, with no wildcard, inside
      the bound of a page. `name` and `subtree` stay, and the filters combine by AND. Four refusals of
      400: empty, past 255, outside ASCII, and a space or a control character. Two such reads run at
      once (`ApiState::scanning`), and a third waits a second for a place, then answers 429 `busy`,
      measured in review NC-P-003. The contract of the console: every page of a walk and every count or
      read of new rows by `after` sends the same `name_contains`, and a change of it starts a new walk.
      `manual/query-log.md`, `manual/troubleshooting.md`, `docs/10-web-console/06-query-log.md`. Tests:
      the rows that each part finds (`_`, `%`, `\.`, `\195`, `xn--`, a last dot, `.`, no name), with
      every other filter, full pages of a duration window, both property tests of the walks with a part,
      every byte and length against a rule of its own, each refusal in its place among the 400s and 503s
      of the route, and the third read at once refused after its wait, and the place kept after its
      caller went [about 290, tests on top]
- [x] 22. `api`: one limit of the reads of the query log that use no index, shared by every such
      filter, in place of the limit of `name_contains` alone (task 21). The maintainer chose this on
      2026-11-15, after the measures of task 21: a page of `qtype` that matches nothing uses no index
      and takes about 86 ms, and 16 such reads at once pass one second. The places, the wait and the
      429 `busy` follow task 21 (decision 633). `manual/api.md` and `manual/troubleshooting.md`.
      Tests: which filters take a place and which do not, the bound, the wait, and a read that takes
      no place. [about 150]
      As built (plan pass RL-P, decision 653): `state::telemetry::Filter::scans` names the reads by
      the table of `docs/10-web-console/06-query-log.md`, "The filters": a read with no cursor,
      sorted by time, takes no place with no filter, `name` alone or `client` alone. Every other
      read with no cursor, every page sorted by duration with no `after`, and every `before` take
      one (a `before` checks its ceiling on each entry, review RL-A-001). An `after` read in either
      sort takes none only with no filter, a `from` of 0 or less and no `to` below
      9223372036854775807. The wait is in turn and promises no place, and the 429 says that this
      read got none within a second. An older console shows its words of a search by part of a name
      for every such 429, and a console task changes `queries.busy`. `manual/query-log.md` and
      `docs/10-web-console/06-query-log.md` too. Tests: the table, the work of SQLite for each line
      of it in a log four times larger, the reads of each kind refused with both places held and the
      others served, the queue in order with places freed one at a time, and real readers held at
      the gate of the reader that keep their places
- [x] 22b. `state`: a deep page in one millisecond reads more than `MAX_EXAMINED` counts (review
      RL-P-002, decision 653). The seek of a deep page bounds `at` alone and checks
      `(at < ? OR id < ?)` on each entry (`older_upper` and `newer_lower` in `page.rs`), so a page
      whose place is inside many rows of one millisecond passes over each row of it before its
      place. 100,000 such rows took a page from about 13,000 operations of SQLite to 1,300,000,
      where rows of their own times stay at about 500. The page still answers the right rows. Test:
      the work of SQLite of a deep page, in both directions and on each index, is the same in 1,000
      and 100,000 rows of one millisecond
      As built: each end of a step of the older walk is one comparison of row values on the key
      of its index, `(at, id)` or `(elapsed_us, at, id)`, with `COLLATE BINARY` on the value of
      `id`. The rowid has no collation of its own, and SQLite 3.50 seeks the rowid part only with
      it, so the duration walk had the same gap in rows of one time taken. The rows, their order
      and the cursors stay the same. Tests: the work of each index and direction, 1,275 to 1,548
      operations in both logs, where the old seek took 4,240 to 14,545 and then 325,990 to
      1,301,545; a page that matches nothing reads its bound in rows of one millisecond with about
      1.4 times the work of rows of their own times, where the old far end of a step took 18
      times; and the plan of each step seeks the rowid
- [x] 23. `state`: the writer of the query log does not stall at its size (ADR-364, decisions 731 to
      734). The maintainer saw rows lost as `queue_full` while the console was open. Task 23 is
      split into 23a to 23e (decision 623)
- [x] 23a. Docs: ADR-364, and the note on ADR-325 points 8 and 9 [about 90]
- [x] 23b. `state`: the prune by size counts the pages in use on the disk, and the warning of a
      write-ahead log that another connection holds, with the gauge `dns_querylog_wal_bytes`. Tests:
      the reproduction of the stall (20 chunks and 1904 rows lost before, one chunk and none after),
      an outside reader, a failed checkpoint, a fold or a recount of the server, the gauge, and the
      allowance of a fold in memory [about 230]
- [x] 23c. `state`: the budget of 100 ms of the upkeep of a pass, the catch-up of the data past the
      budget and the cap, the chunks by age with their next pass, the gap records outside the budget,
      and no busy wait. Tests on the clock of the test: a spent budget, three chunks a pass, the
      chunks by age, the gap records, a catch-up past the cap and a failed pass, a reader in memory,
      and a lock of another writer [about 470]
- [x] 23d. `state`: the give-back of free pages within the budget, across passes, with its own
      retry, the two shares of free pages, the pages that left the file, and the open with the same
      budget and no busy wait. Tests: the share, the pages that new rows take, a restart, a held
      log, a failed checkpoint, and the open [about 300]
- [x] 23e. `state`: the line of a slow turn of the writer, with its parts, once a minute, with the
      losses of the turns that it held back, and the warning of the rows lost while the log opened.
      Tests: the parts and the rate, the held-back losses, a queued fold, and the open [about 450]
- [ ] A scheduled workflow runs the three tests that need root on the self-hosted runner: the service test
      and the two tmpfs tests (decision 831). It reuses the steps of `.github/workflows/packaging.yml` at
      commit 5781bd295, lines 633-726, with the guard and the recovery of `packaging/runner.sh`. The
      maintainer chose on 2026-11-20 to run it each night, outside `ci passed`. The job
      `root-tests` of `.github/workflows/scheduled.yml` holds it now. The task stays open until a run of the
      job on runner01 passes and is recorded here with its commit.

Notes for Zeus:

- 21 tasks: 2 of docs, 19 of code and tests. Of high risk: 2 (two ADRs), 3 to 19, and 21. Tasks 12 and 13
  are high, because each adds a durable setting and a rule across crates (review LG-P-019). Task 3
  lands the guard of privacy before task 8 serves the ring and task 11 writes the file (review
  LG-C-002). Of medium risk: 1 and 20. Task 20 changes no code that runs.
- The console needs task 8 for the Server log page, tasks 11, 12, 13 and 19 for the Logging and
  clock tab, and nothing of the server for `stats_retention_days`.
- The console plan puts statistics in memory on DNS, Privacy tab. The setting is in `node.toml`, a
  property of one machine, so its field goes to This node, by the rule of "Where each function
  goes".
- Fuzz and property checks: the property test of the ring (task 7), and fresh seeds and a smoke
  campaign of 60 seconds of `setting_write` and `settings_body` in each task that adds a setting.
- Gap D15 also names an export of the query log as CSV or NDJSON, and OTLP. Neither is in this
  feature, so D15 stays in part.

## Testing

- **The setup token stays on standard output.** It never reaches the ring or the file.
  The startup test waits for the server to start, then reads the generated token from its file.
  It asserts that the token secret is absent from the log. The notice that names the token file
  is allowed.
- **The ring holds the recent lines.** A server writes 12,000 lines, and the route gives the newest
  10,000, by level and by time.
- **A stalled sink stops nothing else.** With standard output blocked, the ring and the file still
  take each line, and the queries go on. With a reader that holds the ring, standard output and the
  file go on.
- **A poll survives a restart.** A cursor of the run before gives `reset`, and a cursor that the
  ring dropped gives `gap`.
- **A file for each day, within its cap.** A clock of the test crosses midnight, and the next line
  opens the next file. The total never passes `log_file_mib`.
- **A file cannot be redirected.** A link, a pipe or a hard link at the name of a file is refused.
- **Local time has its offset**, and the filters of the route read UTC.
- **The errors of a resolution go**, and the lines about the server stay.
- **Statistics in memory are in memory or off.** On a `tmpfs` with room, the store is there and not
  in the state root. With no memory mount, telemetry is off, and nothing of it is on the disk.
- **A change of place reports the old copy and never deletes it.**
- **A long line pins no memory.** Lines of 1 MiB and 7 MiB under a held ring keep each allocation in
  its bound.
- **A filtered poll gives no false gap**, across 20,000 lines that it does not take.
- **No name with `store_names` off**, in the ring or the file, at the default level.
- **A restart keeps memory mode on**, on a mount sized for the store.
- **An archive cannot plant the place of the store** or a file of `logs/`.
- **A viewer cannot read the log.**

## References

- `01-wire-format-and-transports/09-observability-skeleton.md` - the log and its forms.
- `03-config-store-and-api/11-query-log.md` and `13-stats.md` - the query log and the statistics.
- `03-config-store-and-api/12-privacy-levels.md` - what the log holds where `store_names` is off.
- `10-web-console/07-hourly-stats.md` - `stats_retention_days` and `retention_mib`.
- `00-project/05-storage-layout.md` - the state root and the runtime root.
- ADR-006, ADR-012, ADR-030, ADR-036, ADR-083, ADR-084, ADR-085, ADR-093, ADR-320, ADR-324,
  ADR-325, ADR-326, ADR-327 and ADR-330 in `00-project/02-decisions.md`.
- `packaging/tadoru.service` - the runtime directory of the unit.
- `tadoru-console/docs/07-parity/00-phase.md` - the Server log page and the tabs of the settings.
- [RFC 3339](https://datatracker.ietf.org/doc/html/rfc3339) - the form of a time.
- [RFC 9457](https://datatracker.ietf.org/doc/html/rfc9457) - problem details for HTTP APIs.
