# State Stores

Tracked in [#25](https://github.com/bitcldr/tadoru/issues/25).

## What

Four SQLite databases, one per concern: `control` for revisions and the command
log, `auth` for the accounts, `telemetry` for the query log and its aggregates, and
`serials` for the serial witness of the zones (ADR-194). Each has its own concrete type,
its own schema and migrations, and its own durability setting. A fifth, `leases` for
DHCP, arrives with the engine that writes it in phase 15.

## Why

State that has to survive a restart and be queried by range needs a database,
and a DNS server that ships one file per concern rather than one shared file is
making a specific bet: that a busy or damaged telemetry database must never be
able to stop a DHCP lease from being written.

That is not hypothetical. The query log is the highest-volume writer here by
orders of magnitude, and it is the one whose data matters least. Sharing a file
with it means sharing its write lock, its corruption, and its vacuum.

## Spec

No RFC. ADR-012 puts state in SQLite, and `00-project/05-storage-layout.md` says
which databases exist.

### The stores, and what each holds

| Database             | Holds                                                  | Loss costs                 |
| -------------------- | ------------------------------------------------------ | -------------------------- |
| `control`            | Revisions, the command log, audit metadata             | The audit history          |
| `auth`               | The accounts: names, roles, verifiers, tokens, sessions | A credential change        |
| `telemetry`          | The query log, and the aggregates `13-stats.md` adds    | Some rows of a log         |
| `serials`            | Per apex, the first and the last serial served and the digest (`12-zone-replication/01-serial-witness.md`) | The history of each apex: every zone stops until `accept` or `raise` |
| `record_times`       | The time that each record of a zone last changed on this node (ADR-307) | Only the times: each record shows none until it changes |
| `leases` (phase 15)  | DHCP offers, leases, declines, the registration outbox | A double-allocated address |

The last column is the argument for the durability settings below. These are not
copies of one decision.

### Durability, per database

All of them run in write-ahead logging mode: readers do not block the writer, which
matters most for `telemetry`, where a dashboard query must not stall ingestion.

`auth` uses `synchronous=FULL`, because losing the last write to it means a credential
change that appeared to work did not. `leases` uses it for the same kind of reason when
phase 15 brings it: losing the last write there tells two machines to use one address.

`control` uses `FULL` as well. It allocates revision numbers, and a lost
allocation means a generation directory nothing knows about.

`serials` uses `FULL` too. A lost write there is a serial that can go back.

`record_times` uses `NORMAL`. Its rows are derived, and a lost write leaves the point of the times
of a zone behind its head, which the next start mends or drops (ADR-307).

`telemetry` uses `NORMAL`. A lost query log row after a power failure is not
worth the cost of flushing on every batch, and the volume is such that the cost
is real.

### One writer per database

| Database    | Sole writer          |
| ----------- | -------------------- |
| `control`   | the command applier   |
| `auth`      | the auth manager      |
| `leases`    | the DHCP engine       |
| `telemetry` | the telemetry writer  |
| `record_times` | the command applier. A task of `09-authoritative-zones/07-zone-types.md` makes `tadoru restore` delete it with the server stopped |
| `serials`   | the config manager, through the command applier and the generation path. `tadoru zone witness` and `tadoru restore` write it with the server stopped |

SQLite allows one writer at a time regardless; naming the writer means the
serialization happens in our code where it can be reasoned about, rather than
appearing as a busy error under load.

For `control` and `auth` that is one writer at a time rather than one writer. The
command line writes both beside a running server (ADR-025, ADR-026), and a backup
opens both to read them. So a write that reads first takes the write lock at the
start of its transaction with `BEGIN IMMEDIATE`. A deferred transaction takes that
lock at its first write instead. If another connection committed since the read,
SQLite refuses that upgrade at once. The busy timeout does not cover that refusal,
which is the one case where a caller reads "database is locked" whatever it waits.
`ControlStore::record` reads the highest revision and then writes a row against it,
so it follows the rule that ADR-026 wrote down for the account writes. Found by a
test that ran a change and a backup together.

### Migrations run forward, once, in a transaction

A `schema_version` table, and a list of migrations in order. Each runs inside a
transaction, so an interrupted upgrade leaves the database at the version it
was.

Down-migrations are not written. A database at a version this binary does not
know is a refusal to start, with a message naming both versions, because running
an older binary against a newer schema silently misreads columns.

Foreign keys are off while a migration runs, and every key is checked before its
commit. SQLite cannot change a column in place, so a migration makes the table
again, and dropping the old table with the keys on deletes the rows of each table
that cascades from it. Migration 3 of `control.sqlite` is the first to make a
table again: it lets `revision` be empty, and `journal_places` keeps its rows.

While its steps run, a connection has a page cache of 128 MiB and waits up to 10 minutes for the
lock, and it gets its own cache and wait back after them. The check of every key looks up the
parent of each row, and on a large ledger with random ids the default cache of 2 MiB made that
check take about 10 s for 1,000,000 commands (`docs/99-reference/benchmarks.md`). The long wait lets
a second opener, such as the command line beside a server that migrates, wait for the step of the
first and then find the work done. So a second opener can wait up to 10 minutes while another
connection migrates. The runner logs `migrating` before each step and `migrated`
after it.

A store can prepare each step before its transaction begins. A refusal there leaves the database at
the version it was, with nothing of the step written, and the open answers that refusal. The query
log is the one store that uses it, for migration 10, which copies `queries` whole
(`10-web-console/06-query-log.md`). It refuses where an object other than the indexes of every
build depends on the table, and where the file system has less free space than twice the table and
its indexes and 8 MiB. Before the measure, it folds the write-ahead log in without waiting for a
reader, and a log that stays counts as no free space. The check does not cover the temporary files
of the sort of an index, which SQLite writes outside the state root.

### No universal storage trait

Three concrete types: `ControlStore`, `AuthStore` and `TelemetryStore`, with
`LeaseStore` to come in phase 15. ADR-006 asks for a second implementation before a
trait, and there is none: these have nothing in common but the word "store".

A shared `Store` trait would have to be the union of unrelated APIs, and its methods
would be wrong for most of them.

## Design

Crate: the `state` crate the architecture map names, depending on `rusqlite` and
on `core` for the domain types it persists.

```rust
/// Revisions, commands, and the audit trail.
pub struct ControlStore { connection: Mutex<Connection>, path: PathBuf }

impl ControlStore {
    /// Record a command and allocate its revision, in one transaction.
    /// A repeated identifier writes nothing and returns what happened before.
    pub fn record(&self, id: &CommandId, origin: &ChangeOrigin, summary: &str, now: i64)
        -> Result<Outcome, StoreError>;
    /// Record a command that makes no revision, such as an RFC 2136 update.
    /// `Outcome::Recorded(())` where it is new, and what happened before where
    /// it is not.
    pub fn record_without_revision(&self, id: &CommandId, origin: &ChangeOrigin,
                                   summary: &str, now: i64)
        -> Result<Outcome<()>, StoreError>;
    /// Mark it staged, with what was staged. One call, because a `staged`
    /// row without that is a command a restart cannot finish.
    pub fn stage(&self, id: &CommandId, generation: &[u8]) -> Result<(), StoreError>;
    /// Every other state. `staged` is refused here, so each state has one way
    /// to be written.
    pub fn set_state(&self, id: &CommandId, state: CommandState,
                     problem: Option<&str>, now: i64) -> Result<(), StoreError>;
    pub fn get(&self, id: &CommandId) -> Result<Option<Recorded>, StoreError>;
    /// Everything a restart still has something to do about.
    pub fn unfinished(&self) -> Result<Vec<Recorded>, StoreError>;
    pub fn audit(&self, since: i64, limit: usize) -> Result<Vec<Recorded>, StoreError>;
    /// Every command that made a revision, newest first.
    pub fn revisions(&self, limit: usize) -> Result<Vec<Recorded>, StoreError>;
}
```

### This store does not know what a configuration file is

The plan had `record(&self, command: &Command)`, and `Command` carries a
`Payload` that names config files and zones. Taking it here would make `state`
depend on `config`, so a change to the shape of a TOML file would become a
change to the database crate.

So a command arrives as three plain things: an identifier, an origin, and a
summary in words for whoever reads the log. `CommandId`, `ChangeOrigin` and
`CommandState` live in `core`, which both crates already depend on. What the
command *meant* stays in `config`, which is the crate that can say it.

### A staged command carries what was staged

`staged` means "the directory is written and verified", and a restart finishes
it by activating that generation. Activating one needs its manifest, its parent
and its deletions, and those exist only in memory while the applier is running.
Recomputing them from the directory afterwards would prove the directory matches
itself and nothing about what was meant to be in it.

So `stage` takes bytes and stores them beside the state, in one statement. They
are opaque here: the applier decides what it needs and this keeps it, which is
how the store records a command without knowing what a configuration file is.
Review found the gap; the first version stored the state alone, which made the
recovery rule in `04-command-write-path.md` unimplementable.

### A command that makes no revision

A change of the records of a zone writes its journal and makes no generation
(ADR-070), and it makes no revision either (ADR-075). That is an RFC 2136
update, a change of records through the API, and a challenge record of ACME. Its
row holds no number, and the revisions count changes of the configuration alone.
A DHCP server that renews a name every few seconds would otherwise move the
number by thousands between two edits of a file.

The audit leaves out the rows of RFC 2136 updates, so the renewals do not push
what an operator did out of a page of it, and it keeps a change of records
through the API and an ACME record. A journal command, such as `tadoru zone journal remake`
(ADR-079), records its row `activated` with the journal it makes, with no revision and no place,
and the audit keeps it too. No route reads the audit
yet. A later task of `09-authoritative-zones/05-dynamic-updates.md` gives each
update a row in the query log. The last failure reads the rows with a revision,
because `/health` reports a refused change of the configuration. Each of the two
queries reads a partial index, so the rows of updates cost them nothing.
`GET /api/revisions` reads `revisions`, which takes the rows with a revision
before its limit, from the index that `UNIQUE` gives the column. A
configuration command whose identifier names a row without a revision is
refused, whatever the state of that row.

### Rows with a revision are never deleted, which is what keeps revisions unique

A revision is the highest one in the table plus one. That is safe while rows
stay: a command discarded at `received` keeps its row, marked `failed`, and its
number is spent rather than freed. The rows of RFC 2136 updates hold no revision,
and a task of `09-authoritative-zones/05-dynamic-updates.md` deletes them once
the journal no longer holds their transactions.

Deleting a row with a revision would break it, and there is no reason to. The
audit trail is the point of this table, and a discarded command is exactly the
kind of thing an operator asks about. Pruning those rows later needs an
allocation counter that does not depend on what is still there.

### Text from a submitter is bounded

A summary, an actor and a reason are cut to a fixed length rather than stored
whole, and what was staged is refused past a limit. These arrive from an API
caller, so the size is theirs to choose and the bound is ours. Losing the end of
an explanation is better than refusing to record that a change happened, so the
text is cut and the blob is refused: one is a note, the other is what recovery
depends on.

### A row this build cannot read is a refusal

Reading a row turns text back into `ChangeOrigin` and `CommandState`, and a
label this binary does not know is an error rather than a default.

That has to reach the decoder to work. The query for unfinished commands asks
for everything that is **not** `activated` or `failed`, rather than for the two
states this build calls unfinished. Naming the wanted states would filter an
unknown one out in SQL and walk past work left half done. Found by review. A newer build
that adds an origin writes rows an older one must not read as something else: an
audit trail that quietly reports the wrong origin is worse than one that stops
and says why.

That is the same rule as refusing a newer `schema_version`, applied one row at a
time, because a database can also be made newer by a rolling upgrade rather than
only by a migration.

A `Mutex<Connection>` rather than a pool. There is one writer per database by
design, the operations are short, and a pool would add a way for two connections
to hold two transactions against a database that permits one writer.

`telemetry` is the exception and takes a second, read-only connection for
queries, because a dashboard read is not short and must not wait behind
ingestion.

### Blocking calls, and where they run

`rusqlite` is synchronous, and the rule that keeps that honest is already in the
architecture: a SQLite transaction never spans an `await`.

How it gets off the async runtime differs by database, and review was right that
one answer does not fit both.

`control` and `auth` are called rarely, from handlers that are already
waiting on something. Each call goes through `tokio::task::spawn_blocking`,
which costs a task hand-off on an operation that happens seldom.

`telemetry` is the opposite: thousands of rows a second. A `spawn_blocking` per
row would spend more on scheduling than on writing, so its writer owns a
**dedicated thread** and a connection that never leaves it. The query path sends
a row down a channel and nothing else; the thread batches and writes. That is
the same shape `11-query-log.md` describes, and this is where the reason lives.

### Opening happens once, at startup

Each store is opened, migrated and handed to whoever owns it. A store that fails
to open stops the server only when it is `control` or `auth`; a broken
`telemetry` disables the query log and logs an error, because losing the log is
not worth losing DNS.

### The rewrite with the server stopped

`tadoru rewrite` writes each state store again as a new file that holds its rows and nothing
else (ADR-330, `crates/state/src/rewrite.rs`). Every build leaves stale copies of deleted and
cleared values in pages still in use, and neither `secure_delete` setting clears them (ADR-324
point 6, ADR-328 point 5). The command takes `auth.sqlite`, `control.sqlite`, `serials.sqlite`,
`record_times.sqlite` and `telemetry.sqlite` in that order. `owner.sqlite` is the lock and holds no
row, and `leases.sqlite` goes in one list or the other with phase 15: a test fails until it does.

The locks are those of a restore, in its order (ADR-176): the state root opened with no link
followed, the claim of `owner.sqlite`, the mark of a restore, and `auth.gate` and `auth.lock`
exclusive where `auth.sqlite` is chosen. The command never makes a root. Run as root over a root of
another user, it refuses at the open, before any lock or sweep, as a restore does, because a lock
file that it made would be root's. The claim, the mark of a restore and the locks of the accounts
go through the descriptor of the opened root (maintainer decision 178). The lock files of the
accounts are made and held with `openat` under that descriptor, with no link followed
(`Root::take_accounts_waiting`, decision 621), and the start of the server takes them the same way
in its sweep. SQLite opens a file by a path, so for `owner.sqlite` alone the root gives
`/proc/self/fd/N`, which the kernel follows to the directory that the descriptor holds wherever it
went. The file is made through the descriptor where it is missing, opened with no create, and after
the open this process must hold the file of the opened root open, which it reads from
`/proc/self/fd`: a listing that cannot be read is an error, never "not held". A directory above the
root that moves by accident after the open therefore sends no lock, and makes no file, in another
root. Once the locks are held, the path that the operator gave, with
its links followed, and the path with no link in it must both still name the opened root.

For each store, the steps are these:

1. The copies that a rewrite left, `<store>.rewrite` and its side files, are unlinked first, a link
   as a link, whether the store is there or not, and a file that a publication held aside is
   sorted out (step 7). The start of the server does the same under its claim, before any store
   opens.
2. A look with no SQLite connection: the file is a regular file of this user, its header is read
   through a descriptor opened with no link followed, and the sizes of its `-wal` and `-shm` are
   read. These give the figures and the room. The files of a start that did not finish with
   `serials.sqlite` or `record_times.sqlite` refuse that store here. Nothing is written.
3. The hold. One connection opens the store with no create and no link followed, and sets
   `main.locking_mode = EXCLUSIVE`, `temp_store = MEMORY` and `synchronous = FULL` before its first
   read. In write-ahead logging, the first read then takes an `EXCLUSIVE` lock of the file and
   keeps the index of the log in its own memory. `journal_mode = TRUNCATE` folds the log into the
   file, flushes the file and deletes the log. `BEGIN EXCLUSIVE; COMMIT` takes the lock of a file
   that was in rollback-journal mode already, and the exclusive locking mode keeps it. From here to
   the rename no other process can read the file, write it, open a journal of it or switch it to
   write-ahead logging. A stale `-shm`, and the journal of 0 bytes of this connection, are unlinked
   while the lock is held, and the directory is flushed: SQLite deletes the log with no flush of
   its own, and a log that a power cut brought back beside the new file would be read over it.
4. The schema of this build: the newest version of its migrations, its tables and its
   `application_id`. An older version is refused until a start brings it up, because a migration
   that rewrites rows after the rewrite would leave new copies.
5. The room, with the figures of now, then the copy: `<store>.rewrite` made empty at 0600 with
   `O_EXCL` and no link followed, its descriptor kept, and `VACUUM main INTO` that file with
   `auto_vacuum = INCREMENTAL` asked for.
6. The copy is attached to the held connection, which alone can read the source. The query log
   forgets the count of the pages of its lists in the copy (ADR-323), never in the source. Then the
   check: `integrity_check` for the four small stores and `quick_check` for the query log
   (maintainer decision 152); the page size, the user version and the `application_id` of the
   source, `auto_vacuum` 2 and no free page; the same rows of `sqlite_schema`; and every table row
   by row, each with its rowid or its key, in the order of its b-tree, two statements stepped
   together. A copy whose two entries swap their values keeps every rowid and is refused. A copy
   that fails is deleted.
7. The copy is flushed through its descriptor, and the name of the store must still name the held
   file. A check of a name cannot keep another process from putting a file there before the
   rename, so the copy takes the name by an exchange (`renameat2` with `RENAME_EXCHANGE`, through
   rustix, on the descriptor of the root; maintainer decision 178). The BLAKE3 digest of the copy
   is taken after its flush. The copy first moves, with `RENAME_NOREPLACE`, to the aside name
   `<store>.rewrite-aside-<device>-<inode of the store>-<inode of the copy>-<digest>`, and a file
   that took that name refuses the store and stays (decision 191). The exchange then puts the copy
   at the name of the store and the file that had the name at the aside name. That file goes where
   it is the held store. Where it is a file of another process, it goes back by a second exchange
   only where the copy is untouched: in rollback-journal mode, with no journal or log beside it,
   and of its digest, read under an exclusive lock of SQLite that lasts until the copy is deleted.
   Otherwise both files stay, and the refusal names both. The name of the store is then checked to
   point at the checked copy, the directory is flushed, and the held connection closes, so the old
   file goes with its lock.
8. A sweep after a crash reads each aside name. The old store goes. The copy goes where it is
   untouched. A file of another process goes back where the copy at the name of the store is
   untouched, and the copy goes. Anything else stays: the store is unresolved, a rewrite refuses it
   until a person decides, and the start of the server stops before it opens any store. A copy
   that does not delete is said apart, and stops nothing. The sweep of `auth.sqlite` takes the gate
   and the lock of the accounts, at the start too, because an account command can write the copy.

The identities of the root, the store and the copy are checked at each step that opens by a path.
The command trusts its own process and the folders of the state root and above it (decision 191).
The checks find an accident and another command of this server. A hostile process that can write
those folders, the user of the service or root (ADR-172), is outside the promise of the command.

Two choices differ from the plan that the plan pass checked, after a probe of SQLite. The source
is held in `TRUNCATE` mode, not `DELETE`: in `DELETE` mode under the exclusive locking
mode, SQLite keeps the journal of the file open, and the close after the rename deletes the
journal by its name, which is then the journal of a writer that opened the new file. A probe
showed that writer's commit failing. In `TRUNCATE` mode the close truncates the journal through
its descriptor, and the journal of the source is unlinked while the lock is held. And the copy is
attached in the normal locking mode, so its journal goes at each commit: only this process, under
the claim, knows its name, and the checks of its identity guard it.

A refusal says what it left: unchanged, before the hold; the same rows, after the hold and before
the rename, with the file in rollback-journal mode, which the next open sets back; or, after the
rename, a name that points at a file the rewrite did not check, a name that could not be read
after the rename, or a flush of the directory that failed. The first refusal stops the run, which lists the stores that it rewrote, the store that
refused and the stores that it did not reach.

The order of durability is the fold and the flush of the source, the flush of the directory after
the side files of the source go, the flush of the copy, the rename and the flush of the directory. A power cut before the last leaves the old file or the new one,
each whole, with the same rows. The tests kill a process at each gate, which holds what the kernel
keeps, and make each flush and the rename fail. No test cuts the power: the order and the faults
are the argument for it.

## What is built

Three stores, their schemas and their durability. `ControlStore` came first
because `04-command-write-path.md` cannot be written without it.

`AuthStore` holds the accounts, their tokens and their sessions, and
`10-auth-tokens.md`
decides what the values mean: which algorithm writes a verifier, how a setup token
is minted and spent, what a session is worth. Its schema is one migration holding the
accounts, the tokens, the sessions and the account history. Three migrations walked to
that shape while this phase was being written, and collapsing them is safe because
nothing shipped. A database from one of those builds is refused at the door, and the
message says to delete the file. Two processes open it: the server, and `tadoru accounts` beside
it. A restore replaces the whole file with the server stopped, and holds `auth.gate` and
`auth.lock` exclusive while it does, so no account command opens the file then, for a read or for
a write. An open can migrate and makes the files of the write-ahead log, which is why a read is
kept out too (ADR-176). `TelemetryStore` is whole, because the query
log is the store whose shape decides its cost: the bounded queue, the writer
thread, the batching and the retention are here, and `11-query-log.md` is what
calls `record` and what redacts before it does. `LeaseStore` is not here at all: phase 15
brings the schema with the engine that fills it.

There is one thing about the state root worth naming here, and it arrived with
`06-config-cli.md`: `owner.sqlite`, whose only content is a lock. One process
owns the state root, because two would each allocate revision numbers without
seeing the other.

## Tasks

- [x] `state` crate, with `rusqlite` bundled so there is no system dependency.
- [x] Opening a database under the state root, at 0600 and narrowing rather
      than widening, in one place every store uses. `control` uses it; the
      other three arrive with the stores below.
- [x] Write-ahead logging, and a durability per database: `Flush` for the ones
      where a lost write is a wrong answer, `Relaxed` for the query log. Both have
      callers now.
- [x] `auto_vacuum = INCREMENTAL` at creation, because the query log prunes by
      size and a database that never returns a page cannot be pruned to a size.
- [x] `schema_version` and forward-only migrations, each in a transaction.
- [x] Refuse to start on a schema newer than this binary knows, naming both.
- [x] `ControlStore`: revisions, commands, outcomes, audit query. Built ahead of
      its place in this phase, because `04-command-write-path.md` cannot be
      written without it and comes first.
- [x] The opening and migrating machinery is private to the crate. It hands out
      a `rusqlite::Connection`, and a caller holding one is a way past every
      store, including deleting the rows a revision number comes from.
- [x] `AuthStore`: the accounts, their tokens, their sessions and the lifetimes of
      each. An account is one row, keyed by an immutable identifier. A name is
      mutable, and a mutable key binds an old credential to a new person (ADR-021).
      What the
      values mean is `10-auth-tokens.md`.
- [ ] `LeaseStore`: the schema, including the DNS outbox (phase 15, `15-dhcp/`). This
      phase wrote the schema first, with nothing to write to it. Review asked for it to
      wait, and that is right: a table no code uses is a shape somebody has to guess,
      and the guess is checked only when the engine arrives. That phase has one thing to
      handle: a development state root can hold a `leases.sqlite` at version 1 of the
      schema this phase removed, so version 1 of the new one has to recognise it rather
      than take its tables for its own. `AuthStore::open` shows the shape of that
      check.
- [x] `TelemetryStore`: the schema, the bounded queue, the batching writer, the
      retention and the range query. What calls it is `11-query-log.md`.
- [x] A second read-only connection for `telemetry`, opened read-only so a
      reader cannot write however the statement is spelled.
- [x] A dedicated thread for the telemetry writer, with a connection that never
      leaves it. `spawn_blocking` for the other three is the caller's, and the
      callers that need it are the API handlers in `09-http-api.md`: nothing in
      this phase calls them from an async context.
- [x] A broken `telemetry` disables the log rather than stopping the server. The
      binary logs the reason and runs on, the query path records nothing, and the
      endpoints that read the log answer 503 rather than an empty list.
- [x] `owner.sqlite`: one process owns the state root, and the lock is a write
      transaction the operating system releases however the process ends.

### What the query log's limits mean exactly

Three things about the size limit, `retention_mib` and 512 megabytes by default, because
the number is not self-explaining and review found each of them. The limit covers the
hourly counts and their lists as well as the rows (`10-web-console/07-hourly-stats.md`).

It is measured against the **data**, not the file. A deletion puts pages on a free
list and SQLite reuses them before growing the file again, so a file that stopped
growing is doing what the limit asks. Measuring the file instead deleted every row
and still read as over the limit. The write-ahead log counts, because a long
reader can pin one that grows past the main file.

The file is rewritten only when it is mostly free space, which is what lowering
the limit leaves behind. `VACUUM` needs room for a second copy while it runs, so
it is not something to do every minute.

Pruning is bounded per pass, at twenty thousand rows for the age limit and twenty
thousand more for the size limit. The writer takes nothing off the queue while it
deletes, so an unbounded delete over a month of rows is a stall the queue pays
for. A pass that is still over the limit prunes again on the next one rather than
waiting the minute, which is what makes it catch up.

There is a rate above which it cannot catch up, and it is about twenty thousand
rows per pass. A server writing faster than that stays over the limit, and the
size gauge is what says so. That is the honest bound: the alternative is a delete
that stalls ingestion for as long as it takes.

A reader can hold the limit open. The write-ahead log cannot be folded back into
the database while a reader holds a snapshot, so the space stays until that reader
finishes. Every read here is one statement inside one short transaction, so this is
a moment rather than a state, and the log says when it happens.

### A gap has no client

A dropped row was never stored, so nothing about it is known, including whose
query it was. A range query for one client therefore reports every gap that
overlaps the interval, not only the gaps that were that client's. Narrowing it
would mean knowing what was thrown away.

## Testing

- **A migration runs once.** Open twice and assert the version and that nothing
  ran the second time.
- **An interrupted migration leaves the old version.** Fail one halfway and
  assert the version did not move.
- **A newer schema refuses to start**, naming both versions.
- **Revision allocation is unique under contention.** Allocate from several
  threads and assert no number repeats and none is skipped.
- **A busy telemetry database does not block a write to another store.** Hold a long
  read on one and write to the other. The DHCP half of this arrives with `leases` in
  phase 15.
- **A broken telemetry file does not stop the server.** Truncate it to garbage
  and assert the server starts with the log disabled.
- **`auth` is 0600**, on Linux, skipped elsewhere with a reason.

## References

- ADR-012 (state is SQLite) and ADR-006 (no trait without a second
  implementation) in `00-project/02-decisions.md`.
- `00-project/05-storage-layout.md` - which databases exist and what each holds.
- `04-command-write-path.md` - what writes `control`.
- `11-query-log.md` - what writes `telemetry`.
- [rusqlite](https://docs.rs/rusqlite/) - the SQLite binding.
