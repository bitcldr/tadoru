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
pub struct ControlStore { conn: Mutex<Connection> }

impl ControlStore {
    /// Record a command and allocate its revision, in one transaction.
    pub fn record(&self, command: &Command) -> Result<u64, StoreError>;
    pub fn outcome(&self, id: CommandId, outcome: &Outcome)
        -> Result<(), StoreError>;
    pub fn audit(&self, since: Timestamp, limit: usize)
        -> Result<Vec<AuditRow>, StoreError>;
}
```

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

## Tasks

- [ ] `state` crate, with `rusqlite` bundled so there is no system dependency.
- [ ] Open each database under the state root with the modes from
      `01-storage-roots.md`, and `auth` at 0600.
- [ ] Write-ahead logging on all four; `FULL` on three and `NORMAL` on
      `telemetry`.
- [ ] `schema_version` and forward-only migrations, each in a transaction.
- [ ] Refuse to start on a schema newer than this binary knows, naming both.
- [ ] `ControlStore`: revisions, commands, outcomes, audit query.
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
