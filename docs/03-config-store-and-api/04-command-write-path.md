# The Command Write Path

Tracked in [#21](https://github.com/bitcldr/tadoru/issues/21).

## What

Every change to the configuration is a command: a record saying who asked, what
they asked for, and which revision they were looking at when they asked.
Commands are applied in order, by one writer, and each one leaves a row in the
audit log whether it succeeded or not. The API, the command-line interface, the
file watcher and, later, the cluster all reach the files through this one path.

## Why

Four things want to change the configuration and they arrive at different times
from different directions. Letting each write files directly gives four places
to get atomicity wrong, four audit stories, and a race whenever two arrive
together.

One writer removes the race by construction rather than by locking carefully in
four places. It also gives every change the same shape, which is what makes an
audit log worth reading: "who changed the forwarders and when" has one answer
because there is one way for it to have happened.

A hand edit over SSH is a command too (ADR-014). That is the decision that makes
the log complete: a change made with `vim` appears beside a change made through
the API, with an origin saying which it was.

## Spec

No RFC. ADR-005 and ADR-014 decide this.

### What a command is

```rust
pub struct Command {
    /// Chosen by whoever submits it, and used to make replay safe.
    pub id: CommandId,
    pub origin: ChangeOrigin,
    /// The revision the submitter was looking at, or `None` for "whatever is
    /// current".
    pub revision: Option<u64>,
    pub payload: Payload,
}

pub enum ChangeOrigin {
    Api { user: UserId },
    Filesystem,
    Cluster { node: NodeId },
    DynamicUpdate { zone: ZoneId },
}
```

The origin is not decoration. It answers the question an operator asks first
when something changed unexpectedly, and it is what lets the cluster work in
phase 14 tell a local edit from a replicated one.

### Applying one is not one transaction, and pretending otherwise is the bug

The first version of this file said the steps were one transaction. They cannot
be: a SQLite transaction, a directory of files and a pointer rename are three
different durability domains, and no amount of care makes them commit together.
Review caught it, and the fix is to say what each crash looks like and how the
next start resolves it.

A command therefore has a durable **state**, and the state is what a restart
reads:

| State       | Means                                                                                     | Recovery                                                                                                                                                                               |
| ----------- | ----------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `received`  | Recorded, with a revision allocated where the command makes one (ADR-075). Nothing staged | Discard; the caller retries. A change of the records of a zone whose transaction is in a journal finishes `activated`; one whose journals or marks cannot all be read stays `received` |
| `staged`    | The directory is written and verified                                                     | Finish: activate it                                                                                                                                                                    |
| `activated` | The pointer names it, its transactions are in their journals, or its journal is recorded  | Nothing to do                                                                                                                                                                          |
| `failed`    | Recorded with a reason                                                                    | Nothing to do                                                                                                                                                                          |

The order of the writes is what makes those states recoverable:

1. Record the command as `received` and allocate its revision, in one SQLite
   transaction. These two do commit together, and that is the only place the
   word belongs.
2. Stage the file set and validate it (`03-generations.md`).
3. Mark it `staged`.
4. Flip the pointer.
5. Mark it `activated`. **Not** `failed`: the pointer has moved by now, so a
   failure here is a command whose row stays at `staged` for recovery. Only
   steps 2 to 4 can be written off as failures.

A crash between 4 and 5 leaves a generation active and a command that says
`staged`. That is why recovery for `staged` is "activate it": the operation is
idempotent, because activating a generation that is already active is writing
the pointer it already holds.

A **failure** between 4 and 5 is the same state and must be treated the same
way. Writing `failed` there would say the opposite of what the server is doing,
and recovery would walk past a row it should have finished. So the failure
handler covers steps 2 to 4 only, and a failure at step 5 leaves the row at
`staged` for recovery. Review found the first version marking it failed.

A crash between 1 and 2 leaves a revision number allocated and no directory. A
crash inside 2 leaves a staging directory the next start deletes
(`03-generations.md`), and one between 2 and 3 leaves a complete generation
carrying its number that nothing points at. In every case the number is skipped,
which costs nothing: revision numbers are identifiers, not a count.

Discarding a `received` command means marking it `failed`, not deleting its row.
The number stays spent, which is what keeps the next allocation unique, and the
operator who asks "what happened to my change" gets an answer. `08-state-stores.md`
says why the allocation depends on the rows staying.

Marking a command `staged` writes down **what** was staged, in the same
statement. Activating a generation needs its manifest, its parent and its
deletions, and recomputing them from the directory afterwards would prove the
directory matches itself and nothing about what was meant to be in it. Without
that, "recovery for `staged` is: activate it" is not something this server could
do. Review found it while the store was being built.

### Replay is safe because the identifier says so

A submitter that does not hear back retries. The identifier is what makes the
retry harmless: a command already recorded with that identifier is not applied
again, and the answer is the outcome the first attempt had.

Without this the retry after a timeout applies the change twice, which for a
list-shaped setting means the entry appears twice.

The watcher has nothing to choose from, so it derives the identifier from the change and
the revision it was written against, and so does an API request with no key. The revision is
what keeps A, then B, then A again three commands rather than two. The command line with the
server stopped names each run by the revision and the moment, so each run is judged on its own. A submitter that chose a key, which is an
API client, hashes the key with the change instead. One key then cannot answer for
a change it was never sent with. A retry also stays one command after the revision
moved underneath it (`09-http-api.md`).

A refusal is not always about the change. A port in use, a certificate file not there yet, a
build without the console or a stop of the server between the record and the stage refuse a
change that is right. So two submitters ask for a refused identifier to be judged again (ADR-200):
an API request with no key, and the reconcile at a start, until the identifier was refused five
times. The ledger records the new attempt as `<identifier>#<revision>`, in one transaction with
the lookup of the newest attempt, under the lock of the applier. A row that landed answers whatever
the submitter asks, and so does a row that has not settled. A request that waited for the lock
behind an attempt sees how it settled: it gets the answer of one that landed, and with no key it
is judged again behind one that was refused. Every repeat reads the newest attempt, the dry run
included, and reads the other attempts by name and state alone. A chosen identifier cannot hold
`#`, which is kept for the names of attempts.

The adoption at a start is the one command that is never replayed (ADR-199). It is named by
the files and by the revision it takes, read under the lock with the test that nothing runs.
A refused or interrupted attempt spends its number, so the next start judges the files again.
Its refusal can come from the build, the machine or a stop of the last start, and none of
those changes the files. A name of the files alone answered "already refused" for ever. The
test that nothing runs, not the name, is what makes an adoption happen once.

### A caller can ask for "unless it is already running"

`submit_if_changed` is `submit` with one step in front of it. Under the lock, it builds the
file set the command will write and compares it with the file set that is running.
Identical means the answer is "already applied", naming the revision that holds the
content. No revision number goes on it.

Under the lock is the point. A caller that compares the text before it submits compares
what was true a moment ago. Something landing in between then makes "unchanged" a statement
about a configuration nobody looked at. Only a caller without the lock has that problem,
which is every client of the API. The command line holds the lock when it works offline, so
its own comparison there is sound.

Three callers must not have this, which is why it is asked for. A command carrying a key
the caller chose promises exact replay. A command that is never recorded cannot keep that
promise, so the API asks for this only for a request with no key. A rollback promises a
revision of its own, whatever the content matches (ADR-019). It is also the way out of a
running generation this must not read. `Adopt` does work for matching content too: its work
is to make the config root and the generation agree, which a restore onto a wiped config
root depends on.

A caller sees the same answer either way, which is the revision that holds the change. A
retry after a timeout needs exactly that. The command line compares the revision it read
before with the revision in the answer. That comparison is how it says whether anything was
spent.

### A stale revision is a conflict, not an overwrite

A command carrying revision 7 when the current one is 9 was written against a
configuration that no longer exists. Applying it discards whatever revisions 8
and 9 did, silently.

So it is refused, and the refusal says which revision is current. A submitter
that meant to overwrite sends `None`, which means "whatever is current" and is a
choice rather than an accident.

### The order is the order they were recorded in

Commands apply one at a time, in the order `control.sqlite` gave them numbers.
Concurrency here would buy nothing: a configuration change happens rarely and
takes milliseconds, and the ordering is what makes the audit log a history
rather than a set.

## Design

Crate: `config`, which depends on `state` for the control database. `state`
never depends on `config`: what they share is in `core`.

### Where the file set comes from

A generation is the whole file set, so applying a payload means reading what is
running, changing it, and staging the result. What is running is the active
generation's directory, and on a first boot there is none, so it is the config
root instead. That is the projection `03-generations.md` describes, and on a
first boot the projection is all there is.

A file's scope comes from its name, because `02-config-files.md` makes the
cluster boundary a file rather than a per-setting flag. `node.toml` and
`bootstrap.toml` are local and everything else is shared, which is a question
anybody can answer by looking.

A command cannot name a file that the walk of the config root skips: a name that
starts with `.`, or ends with `~` or `.tmp`, and `bootstrap.toml` or a path inside it
at the top. The walk, the watcher and the readers of a revision skip such a name,
so a revision that held one would lose it at the next command, and a rollback could
not put it back. `next_files` refuses it before it reads the base, through
`watcher::skipped`, the one function that the walk asks too, after the rule of a
path of a file set (`generation::stays_inside`). A refusal is a failed row, as for
any other change that does not validate. `tadoru config apply` and `edit` make the
same check first, before they look for a server on the socket, read the file or look
up the editor, so they spend no revision number on it.

A build before this refusal could write such a file, so a revision can record one.
Its generation verifies, and the walk never reads the file. A start serves it, and
says so once per path after the recovery and before it adopts or reconciles: a copy
may remain in the config root. A restore reads it before its adoption, which reads by
the walk and so leaves the file out, and says so with the revision that the adoption
records; a file at that path in the config root is left as it is. The next change
leaves it out too. A rollback to that revision is refused, with words that name the
cause and the file as `generations/<revision>/<path>`, because a rollback holds the
new revision to all that the old one recorded (ADR-019). The rollback says so before
it reads the directory of the revision, so a file there that the record does not name
does not change the answer. The list of revisions says that it is not restorable, and
its difference answers the same refusal, so the three agree. A backup carries such a
revision with its history, beside a running server too, and says that a rollback to it
is refused, with the same words, which a restore of the archive does not change.
Nothing deletes a file in the config root, which a person can own.

```rust
/// The one writer of every config file.
pub struct ConfigManager {
    generations: Generations,
    control: ControlStore,
    /// Serialises application. Held across the whole of one command, which is
    /// what makes the ordering true.
    applying: Mutex<()>,
}

impl ConfigManager {
    /// Apply one command, or say why not.
    pub fn submit(&self, command: Command) -> Result<Applied, CommandError>;
}
```

`submit` is synchronous and takes the lock for the whole of one command. That
looks heavy-handed next to everything else in this server, and it is right here:
the operation is rare, it is measured in milliseconds, and the alternative is a
carefully argued interleaving that nobody will re-derive in two years.

It takes the time as an argument rather than reading a clock. Every row this
writes is stamped by the caller, so a test can say what "now" is and the audit
trail can be checked without waiting for one.

### The payload is a change, not a file

```rust
pub enum Payload {
    /// Set one setting, by its dotted path.
    Set { file: ConfigFile, setting: String, value: Value },
    /// Replace one file, which is what a hand edit produces.
    ReplaceFile { file: ConfigFile, content: String },
    /// Several changes that become one revision, all or none.
    Batch(Vec<Payload>),
    /// Add a file the configuration did not have: a zone, mostly.
    CreateFile { file: ConfigFile, content: String },
    /// Remove one, which becomes a `deletions` entry in the generation.
    DeleteFile { file: ConfigFile },
    /// Records changed by a dynamic update, with the journal mark they
    /// produced.
    ZoneUpdate {
        zone: ZoneId,
        transactions: Vec<Transaction>,
        mark: JournalMark,
    },
    /// Restore the content of an earlier revision.
    Rollback { to: u64 },
}
```

`Set` is what the API and the command-line interface send, and it goes through
`toml_edit` so the file comes back with its comments. `ReplaceFile` is what the
watcher sends, because a person editing a file has already produced the whole
content and there is no smaller change to describe.

The last five are what review found missing. The first version had `Set`,
`ReplaceFile` and `Rollback`, which cannot create a zone, cannot delete one,
cannot change two files as one revision, and cannot record a dynamic update
although `ChangeOrigin::DynamicUpdate` existed to say where one came from. Phase
04 needs `CreateFile` on its first day, for local records.

`Batch` is what makes "add a zone" one revision rather than two: a `zone.toml`
and a `records.zone` appear together or not at all. Its members are validated
together, so a batch that would leave the set disagreeing is refused whole.

`blocking.toml` and `clients.toml` can be absent from a generation. An absent file of either name
means every default (`00-project/05-storage-layout.md`). So the applier reads such a file as the
empty file:

- A `Set` starts from empty text. The file joins the generation with the scope of its name, but
  only where the edit writes something: a `Set` of an empty list leaves the text empty, adds no file
  and spends no revision.
- A `ReplaceFile` adds the file.
- An `Unset` is no change. Every setting is at its default already, and no file joins. It gets the
  refusals of the present file: a key that `blocking.toml` or `clients.toml` does not take is
  refused.
- `CreateFile` and `DeleteFile` keep their rules.

Every other path that the generation does not hold is still refused. A zone file still needs
`CreateFile`, and a mistake in a path is still refused. The rule reads the exact name, so
`./blocking.toml` is another path. `node.toml` and `server.toml` are not in the rule, because
`validate` refuses a set without them. An absent file and an empty file stay two states of the set,
on purpose. A `ReplaceFile` of empty text adds an empty file, and that is a new revision.

The rule is in the applier and not in a caller, because the applier decides under its lock. Two
writers that both saw the file absent get one order and two answers. A caller that picks
`CreateFile` or `ReplaceFile` from its own read leaves a race between that read and the lock. The
second writer then gets a refusal about a file that it never saw
(`10-web-console/05-blocking-and-clients.md`). The watcher does not change. A file that an operator
adds by hand arrives as `CreateFile`.

`ZoneUpdate` carries the journal mark because `03-generations.md` records where
each journal stood. A dynamic update that changed the zone without moving the
mark would make a rollback replay transactions the master never saw.

Phase 09 changed this payload (ADR-070, ADR-075). `Payload::ZoneUpdate` is a command that
appends one transaction to the journal of a zone, under the same lock as every other command.
It makes no generation and no revision, so its row in `control.sqlite` holds no revision. Its
states are the ones above, but the work is not the stage and the flip. A transaction in the
journal, or a journal recorded in the ledger, is what makes it `activated`. An update that changes
nothing appends no transaction, and its command is `activated` at once. The one command of
origin `DynamicUpdate` that makes a generation is `Payload::Checkpoint`. It writes the zone at
the head of the journal into `records.zone`, and the generation records the new base and head
(ADR-070). A generation lists a zone in `unmarked` where it cannot mark its journal
(ADR-074). ADR-076 to ADR-080 set the rules for the marks, and for a journal that is lost.
`09-authoritative-zones/05-dynamic-updates.md` has the design.

The write path reads each text with the `toml` crate before `toml_edit` reads it
(`config::toml_text`). The `toml` crate reads every generation too. This covers the file and the
value of a `Set`. It covers each text that the edit builds and reads again. It covers each
commented line that an `Unset` reads as TOML, to find the documented line of a setting. The import
of `tadoru blocklist` reads its checkout the same way.

`toml_edit` 0.23.10 is the pinned version, and it panics on some text that does not read. The text
has a dotted key over a broken value, such as `==\n.=`. A valid file reached this through two
comments, `# max_retries = =` and `# max_retries.a = 1`, on an `Unset` of `max_retries`. The
`toml` crate refuses such a text, so only a text that both readers take reaches `toml_edit`. A
broken file or value is still refused. The words of the refusal come from the reader that refused
it. A commented line that does not read is not a documented line. So the `Unset` takes the setting
out and keeps the comments. This guards against the defect of the pinned versions. It does not
show that `toml_edit` has no other panic.

### Errors say what to do next

```rust
pub enum CommandError {
    /// The file did not parse or did not validate.
    Invalid(ConfigError),
    /// Submitted against a revision that is no longer current.
    Stale { submitted: u64, current: u64 },
    /// Recorded, applied, and already answered.
    AlreadyApplied(Applied),
    /// The write failed. The previous generation is still running.
    Storage(io::Error),
}
```

`AlreadyApplied` is not an error in the usual sense, and it is in this enum
because the caller has to tell it from a fresh application. It carries the
original outcome, so a retry gets the same answer as the attempt it is retrying.

## Tasks

- [x] `Command`, `CommandId`, `ChangeOrigin`, `Payload`. `Command` and
      `Payload` are in `config`; `CommandId`, `ChangeOrigin` and `CommandState`
      are in `core`, because `state` needs those and must not depend on
      `config`.
- [x] `ControlStore` tables: commands, outcomes, revisions
      (`08-state-stores.md` owns the schema).
- [x] Record and allocate in one SQLite transaction.
- [x] The four command states, and the state written at each step.
- [x] Startup recovery: finish `staged`, discard `received`. A command that
      cannot be finished is failed with its reason and the next one is still
      tried, because a server that will not start over one row is worse. The
      binary calls it before it reads the configuration, because recovery can
      change what the configuration is.
- [x] `ConfigManager::submit`, holding the lock for one whole command.
- [x] `Set` through `toml_edit`, preserving comments and layout. A setting the file
      documents and leaves commented is brought to life where its prose is, and a
      comment after a value survives the edit (`02-config-files.md`).
- [x] `ReplaceFile`, for what the watcher sends.
- [x] `Batch`, validated together and applied as one revision.
- [x] Refuse a change that would leave a configuration this server cannot read.
      Staging compares bytes and hashes, which says the directory holds what was
      meant to be written and nothing about whether it parses.
- [x] `CreateFile` and `DeleteFile`, the second becoming a generation deletion.
- [x] `ZoneUpdate`, carrying the journal mark. Needs the zone engine and its
      journal, which is phase 09. ADR-070 makes it a command that appends to the journal and makes
      no generation, and ADR-075 makes it a command that makes no revision.
      `09-authoritative-zones/05-dynamic-updates.md` owns the task.
- [x] Refuse a command that creates or replaces a file under a name that the walk of the config
      root skips (`watcher::skipped`: a name that ends in `~` or `.tmp` or starts with `.`, and
      `bootstrap.toml` or a path inside it at the top). Before, the stage wrote it and the manifest
      recorded it, and the next command, which reads the set by the walk, dropped it. Found by
      review in phase 09, in `04-zone-files.md`.
- [x] Keep every test hook of the `test-support` feature out of a release build. A build with
      `cargo build --release --all-targets` turns the feature on through the dev-dependencies, so
      hooks such as `note_due_for_tests` (`command/checkpoint.rs`) and
      `fail_journal_step_for_tests` (`command/remake.rs`) compiled into it. Each hook of `config`,
      `state`, `zone`, `blocklist-sources` and `resolver` (`test-routes` and `test-flight`) is
      behind `debug_assertions` and the feature, or behind `test`:
      `cfg(any(test, all(debug_assertions, feature = "test-support")))`. A test that calls one
      from another crate carries `#[cfg(debug_assertions)]`, and so does a module of tests that
      is built on one. The gate is for a hook that changes a production path: a fault, a clock,
      a switch. A fixture that only adds to the crate may stay on the feature alone, such as
      `zone::testing::apply_strict`, which the fuzz target `zone_differences` uses
      (`12-zone-replication/03-ixfr.md`). Two guards hold it. Each hook has a private twin of its
      name that exists only in a build with the feature and without debug assertions, so a hook
      that loses its gate is a duplicate definition and `cargo check --release --all-targets`
      (a step of `ci.yml`) fails. And `tadoru/tests/hook_gates.rs` reads every Rust file and
      refuses a `cfg` that names one of the three features without `debug_assertions`, so a new
      hook that has no twin fails `cargo test`. Found by the review of the task above.
- [x] Gate `ControlStore::lock_for_tests` and `stage_again_for_tests` (`state/src/control.rs`).
      They were `#[doc(hidden)]` methods that no feature gated, so every build held a way to take
      the connection of the ledger and to stage a command twice. They are behind the same gate as
      the other hooks now, with twins. Each test that calls one in `config`, `api` and `tadoru`,
      and each fixture that calls one and each test that uses such a fixture, is behind
      `#[cfg(debug_assertions)]` one by one, and a test module with such items carries
      `#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]`, because what only
      the gated tests use is dead in a release test build. So `cargo test --release` of those
      crates skips the tests that need the ledger and still runs the rest, and the four release
      benchmarks stay (`cargo test --release -p config --lib -- --ignored --list`): the one that
      called a hook, `the_start_checks_a_full_window`, writes through a connection of its own, as
      the one test of `state` outside the crate that used them does. `tadoru/tests/hook_gates.rs`
      reads the predicate of both hooks, and has a second rule for a `pub fn` named
      `*_for_tests` that has no `cfg` at all. Found by the review of the task above.
- [x] `Rollback`, as a new revision copying an old one's content, checked against
      the manifest that revision was recorded with. A generation that has grown or
      lost a file since is refused rather than restored. ADR-019 records why a
      rollback is a new revision rather than the pointer moved backwards.
- [x] Refuse a stale revision, and say which is current.
- [x] Recognise a repeated identifier and return the first outcome, whatever
      that outcome was. A retry of a refused command is refused with the same
      reason, and one of a command an earlier run left unfinished says so
      rather than claiming either answer.
- [x] Write an outcome row for a refusal as well as for a success.
- [x] Audit query: every command, with origin, time, outcome and revision.
- [x] At startup, check that the pointer names the newest `activated` command's
      revision, and activate it when it does not. A generation this machine cannot
      serve now is written off rather than activated, so the pointer never advances
      to a revision the next start refuses (`07-hot-reload.md`). Activating a generation flushes
      the directory entry as a warning rather than a failure
      (`01-storage-roots.md` says why), so a power failure straight afterwards
      can lose the rename while the command's row already reads `activated`.
      Recovery walks past an `activated` row, so nothing puts it right today.
      The window is small and the repair is one comparison; it is a task rather
      than a fix here because it belongs with the hot reload that reads the
      pointer at startup (`07-hot-reload.md`).
- [x] Read each text with the `toml` crate before `toml_edit` reads it. For a `Set`, this is the
      file, the value and each text that the edit builds. For an `Unset`, it is the file, the text
      left and each commented line. It also covers the file and the value of an array of tables,
      and the checkout of `tadoru blocklist import`. `toml_edit` 0.23.10 panics on a dotted key over
      a value that does not read. The fuzz target `setting_write` found it in `clients.toml`. The
      comments of a valid `server.toml` reached it on a `PATCH` of `null`. That answered 500 and
      left the row at `received`. Now a broken text is a refusal, and its row says `failed`.
      Comments that do not read stay as they are.
- [ ] Move `toml_edit` to 0.25, which keeps a place for the value that its parser recovers. Check
      the bytes that the writer gives, one case at a time. Cover comments, dotted tables, arrays of
      tables, CRLF, a byte order mark and a file with no last line end. Cover an inline table over
      several lines too: 0.23.10 drops its trailing comma on a `Set` (`config::toml_text` tests).
      Keep the strict read of `config::toml_text` until fuzzing and these checks show it can go.

## Testing

- **Two commands at once produce two revisions**, one after the other, and the
  audit log shows the order. Run them from two threads.
- **A repeated identifier applies once.** Submit the same command twice and
  assert one revision, and that the second answer matches the first.
- **A stale revision is refused**, naming the current one, and the file is
  unchanged.
- **A refusal is in the log.** Submit something invalid and assert the audit row
  exists with the reason.
- **A hand edit and an API edit are the same shape.** Apply one of each and
  assert the two audit rows differ only in origin.
- **A comment survives a `Set`.** The file has comments before and after.
- **A batch is all or nothing.** Two files where the second is invalid, and
  assert neither changed and one revision was not made.
- **Creating and deleting a zone** each make one revision, and the deletion
  appears in the generation's deletions.
- **A failed write leaves the previous generation running**, tested with a
  read-only state root.
- **A crash between the flip and the record is finished at startup.** Leave a
  command at `staged` with its generation activated, restart, and assert the
  command reads `activated` and nothing was applied twice.
- **A crash before staging discards the command.** Leave one at `received`,
  restart, and assert the revision number is skipped rather than reused.

## References

- ADR-005 (every mutation is a command) and ADR-014 (hand edits are commands
  with origin `filesystem`) in `00-project/02-decisions.md`.
- `03-generations.md` - what a command produces.
- `05-file-watcher.md` - where the `Filesystem` origin comes from.
- `08-state-stores.md` - the tables this writes.
