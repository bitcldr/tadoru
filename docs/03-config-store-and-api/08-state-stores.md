# State Stores

## What

Four SQLite databases, one per concern: `control` for revisions and the command
log, `auth` for credential verifiers and tokens, `leases` for DHCP, and
`telemetry` for the query log and its aggregates. Each has its own concrete
type, its own schema and migrations, and its own durability setting.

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

### The four, and what each holds

| Database    | Holds                                                | Loss costs         |
| ----------- | ---------------------------------------------------- | ------------------ |
| `control`   | Revisions, the command log, audit metadata           | The audit history  |
| `auth`      | Credential verifiers, API tokens, sessions           | A credential change|
| `leases`    | DHCP offers, leases, declines, the registration outbox| A double-allocated address |
| `telemetry` | The query log and its aggregates                     | Some rows of a log |

The last column is the argument for the durability settings below. These are not
four copies of one decision.

### Durability, per database

All four run in write-ahead logging mode: readers do not block the writer, which
matters most for `telemetry`, where a dashboard query must not stall ingestion.

`leases` and `auth` use `synchronous=FULL`. Losing the last write to `leases`
means two machines are told to use one address, and losing the last write to
`auth` means a credential change that appeared to work did not. Both are worth a
flush.

`control` uses `FULL` as well. It allocates revision numbers, and a lost
allocation means a generation directory nothing knows about.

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

SQLite allows one writer at a time regardless; naming the writer means the
serialization happens in our code where it can be reasoned about, rather than
appearing as a busy error under load.

### Migrations run forward, once, in a transaction

A `schema_version` table, and a list of migrations in order. Each runs inside a
transaction, so an interrupted upgrade leaves the database at the version it
was.

Down-migrations are not written. A database at a version this binary does not
know is a refusal to start, with a message naming both versions, because running
an older binary against a newer schema silently misreads columns.

### No universal storage trait

Four concrete types: `ControlStore`, `AuthStore`, `LeaseStore`,
`TelemetryStore`. ADR-006 asks for a second implementation before a trait, and
there is none: these four have nothing in common but the word "store".

A shared `Store` trait would have to be the union of four unrelated APIs, and
its methods would be wrong for at least three of them.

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

### Rows are never deleted, which is what keeps revisions unique

A revision is the highest one in the table plus one. That is safe while rows
stay: a command discarded at `received` keeps its row, marked `failed`, and its
number is spent rather than freed.

Deleting rows would break it, and there is no reason to. The audit trail is the
point of this table, and a discarded command is exactly the kind of thing an
operator asks about. Pruning it later needs an allocation counter that does not
depend on what is still there.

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

`control`, `auth` and `leases` are called rarely, from handlers that are already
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

## What is built

`ControlStore` and the opening, migrating and durability machinery under it.
`04-command-write-path.md` comes before this file and cannot be written without
the control database, so that part was built early and the rest waits for the
phases that fill it.

## Tasks

- [x] `state` crate, with `rusqlite` bundled so there is no system dependency.
- [x] Opening a database under the state root, at 0600 and narrowing rather
      than widening, in one place every store uses. `control` uses it; the
      other three arrive with the stores below.
- [x] Write-ahead logging, and a durability per database: `Flush` for the ones
      where a lost write is a wrong answer, `Relaxed` for the query log. Both
      are built and tested; only `Flush` has a caller so far, because `control`
      is the only store there is.
- [x] `schema_version` and forward-only migrations, each in a transaction.
- [x] Refuse to start on a schema newer than this binary knows, naming both.
- [x] `ControlStore`: revisions, commands, outcomes, audit query. Built ahead of
      its place in this phase, because `04-command-write-path.md` cannot be
      written without it and comes first.
- [x] The opening and migrating machinery is private to the crate. It hands out
      a `rusqlite::Connection`, and a caller holding one is a way past every
      store, including deleting the rows a revision number comes from.
- [ ] `AuthStore`: the shape only; `10-auth-tokens.md` fills it.
- [ ] `LeaseStore`: the shape only; phase 13 fills it.
- [ ] `TelemetryStore`: the shape only; `11-query-log.md` fills it.
- [ ] A second read-only connection for `telemetry`.
- [ ] `spawn_blocking` for `control`, `auth` and `leases`; a dedicated thread
      for the telemetry writer. No transaction across an `await`.
- [ ] A broken `telemetry` disables the log rather than stopping the server.

## Testing

- **A migration runs once.** Open twice and assert the version and that nothing
  ran the second time.
- **An interrupted migration leaves the old version.** Fail one halfway and
  assert the version did not move.
- **A newer schema refuses to start**, naming both versions.
- **Revision allocation is unique under contention.** Allocate from several
  threads and assert no number repeats and none is skipped.
- **A busy telemetry database does not block a lease write.** Hold a long read
  on one and write to the other.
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
