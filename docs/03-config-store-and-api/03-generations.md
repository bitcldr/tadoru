# Configuration Generations

Tracked in [#20](https://github.com/bitcldr/tadoru/issues/20).

## What

Every change to the configuration becomes a numbered, durable generation: a
directory holding the whole file set, written and flushed before anything points
at it, activated by moving one pointer. The running server reads the generation
the pointer names. Going back to an older configuration is a new generation holding
that older content, so the numbers only ever go up (ADR-019).

## Why

A configuration change is several file writes, and a server that applies them
one at a time is a server that can be interrupted halfway. What is running then
is a mixture: the new forwarder list with the old cache policy, or a client
group that refers to a rule that no longer exists. Nothing in the files says
which state that is, so nothing can put it right.

A generation makes the change one event. Either the pointer moved and everything
is new, or it did not and everything is old. That is what makes rollback a
pointer move rather than an attempt to undo edits, and it is what lets the cache
key carry a generation number (ADR-004): an entry from an older configuration is
stale by definition, and the lookup misses instead of the cache being walked.

## Spec

No RFC. ADR-013 decides this; the rules below are what it costs to keep.

### What is built and what is not

The store is here: staging, the pointer, verification, the chain walk, pruning
and rollback. `04-command-write-path.md` calls it: a command is what makes a
generation, and it allocates the revision beside the command that caused the
change.

Projecting a generation back into `CONFIG_ROOT` is built, because the watcher in
`05-file-watcher.md` cannot work without it: without the projection, every
change made through the API leaves the config root holding older text, and the
watcher would read that as an edit and undo the change. The two are one
mechanism rather than two features.

Each generation records, for the journal of each zone that has one, either its marks, a base and
a head (ADR-070), or an entry in the list of zones whose journal it cannot mark (ADR-074).
`09-authoritative-zones/05-dynamic-updates.md` gives the rule.

### What a generation is

```text
STATE_ROOT/generations/<revision>/     the whole config file set, as text
STATE_ROOT/generations/current         a pointer to the active revision
```

A revision is a number that only goes up. A generation holds **every** config
file, not the ones that changed: reading the running configuration is then
reading one directory, and a generation is meaningful on its own rather than
only as a difference from the one before it.

```rust
pub struct ConfigGeneration {
    pub revision: u64,
    /// The revision this was derived from, so a chain can be walked back.
    pub parent_revision: Option<u64>,
    /// Every file, with its hash and its scope.
    pub manifest: Vec<FileEntry>,
    /// Files the parent had and this one does not.
    pub deletions: Vec<PathBuf>,
    /// Where each zone's journal stood when this generation was made: a base and a head per zone
    /// (`ZoneMarks`), each a `JournalMark` (ADR-070).
    pub journals: Vec<ZoneMarks>,
    /// The zones whose journal this generation cannot mark (ADR-074).
    pub unmarked: Vec<String>,
    /// The thaw of each zone that this generation thaws: every field of its journal transaction
    /// (`ThawRecord`, `09-authoritative-zones/06-freeze-thaw.md`).
    pub thaws: Vec<ThawRecord>,
    /// Each serial that this generation moved past the serial witness in the text of a
    /// `records.zone`, with the digest of the text that the move replaced (`MoveRecord`,
    /// `12-zone-replication/01-serial-witness.md`).
    pub moves: Vec<MoveRecord>,
    /// 16 random bytes of this record alone, which the version of the records of a zone names.
    /// `None` in a record that an older build wrote.
    pub nonce: Option<[u8; 16]>,
}

pub struct FileEntry {
    pub path: PathBuf,
    pub bytes: u64,
    pub digest: [u8; 32],
    /// Local files travel with the node; shared files travel with the cluster.
    pub scope: Scope,
}
```

Each record has a nonce of its own, 16 random bytes that the stage step writes. A restore puts
the ledger of the archive back, so the next revision is the one after the last of the archive,
a number that the server can have given before to other files. The version of the records of
a zone (`09-authoritative-zones/07-zone-types.md`) names the record by its nonce, so a version
from before a restore never matches the records after it. A record that an older build wrote
has no nonce, and the version names it by the digest of its stored bytes, which hold its
revision, its parent, every file with its digest and the marks of the journals. A nonce of
another length than 16 bytes does not read.

The manifest carries a hash per file. Without it a generation that was truncated
by a full disk looks exactly like a generation that is fine, and the server
would activate it.

`thaws` exists because activating a generation commits a thaw, and the thaw transaction goes into
the journal after it. Each `ThawRecord` holds every field of that transaction, so a start that finds
the journal without it makes it again with the same checksum, which the marks of the zone name. A
generation written before thaws existed reads with none, and one with none writes no key for them.

`moves` exists because the serve gate of a generation can move the serial of a zone in the text
that it stages, so the server serves a serial past the one that its apex served. Each `MoveRecord`
holds the zone, the serial before and after, and the SHA-256 digest of the text that the move
replaced. The projection of the generation takes a text in the configuration root with that digest
as the edit that the move took, and writes the moved text over it with no copy, as it does for a
bumped thaw. A generation written before the witness reads with none. An older build ignores the
key, so after a downgrade its start can read such an edit as a new one. A build with the witness
then moves the serial once more. A build from before the witness serves the edit at its old serial,
which a secondary that holds the moved serial does not take.

`deletions` exists because a generation is the whole set: removing a zone has to
be expressible, and an absent file is otherwise indistinguishable from a file
that failed to copy.

### A file set names paths, and a path is not allowed to leave

Every path in a file set is relative and goes nowhere but down. A `FileSet`
arrives from a command, and in phase 14 from another node, so it is data rather
than something this server wrote. An entry called `../current` would write over
the pointer that decides what is running, and `../1/node.toml` would rewrite a
generation that is meant to be immutable. Both would then **verify**, because
the manifest describes what was written wherever it went.

The check runs over the whole set before anything is written, so a set with one
bad path in it writes nothing rather than half of itself. Review found this one.

### A generation holds both scopes, and only one of them travels

`02-config-files.md` splits the files into local and shared, and the split is
the cluster replication boundary. A generation holding only shared files cannot
describe what this node is running, and a generation that travelled whole would
carry `node.toml` to another node and tell it to listen on this node's
addresses.

So a generation holds both and every file carries its scope. What is running
here is the whole directory. What phase 14 replicates is the shared subset, and
the receiving node combines it with its own local files to make a generation of
its own.

Review caught this: the first version said "every config file" and said nothing
about scope, which would have replicated a node's listeners to its peers.

### Zone journals are marked, not copied

ADR-070 changes this section. A generation records two marks per zone, the base and the head, and a
rollback appends a transaction rather than truncating the journal. A dynamic change makes no
generation. `09-authoritative-zones/05-dynamic-updates.md` holds the design that replaces the
paragraphs below, which stay as the record of the first plan.

What phase 09 built, in short (ADR-070 to ADR-080):

- A dynamic update is a command that appends one transaction to the journal of a zone. It makes no
  generation (ADR-070) and no revision (ADR-075). An update that changes nothing appends no
  transaction, and the server marks its command `activated` at once. Only the checkpoint below
  makes a generation.
- A checkpoint makes a generation of origin `DynamicUpdate`, with the zone. Its `records.zone` holds
  the zone at the head of the journal, so the base and the head of that zone are the same mark. A
  checkpoint runs when the journal of a zone grows past a limit, or five minutes after the last
  change of a zone without an update policy. `09-authoritative-zones/05-dynamic-updates.md` has
  the numbers.
- A generation does not always have a mark for a journal. ADR-074 lets it list the zone in
  `unmarked`. ADR-076 first-marks a journal with history only when the applier made it under the
  parent revision, which `journal_first_revision` in `control.sqlite` records. ADR-077 gives an
  empty journal the same rules once something knows a sequence past its base. ADR-078 makes the
  start stop a zone whose files are behind its journal. ADR-079 stops a zone whose journal is lost,
  until the journal comes back or an operator cuts or makes it again. ADR-080 narrows this: where
  the ledger cannot be read, a missing file stops only a zone that had a journal.

`updates.jnl` is replicated zone state that lives outside the generation,
because it is append-only and can be large. That leaves a hole the first version
of this file did not see: rolling `records.zone` back to an older revision
leaves the journal holding transactions that were applied **after** it, and
replaying them onto the older master produces a zone that never existed.

So each generation records where every zone's journal stood when it was made:
the last transaction's sequence number and a hash of it. Restoring a generation
restores the master and truncates the journal to that mark, and a journal whose
mark cannot be found is a refusal rather than a guess.

The zone engine owns the journal (`00-project/05-storage-layout.md`), so the
truncation is a request to it rather than a file operation here.

### The order of the steps, and why each one is where it is

1. **Stage.** Write the new file set into `generations/<new>/`, a temporary name
   first, `fsync` each file, and then `fsync` each directory that was made,
   deepest first. Flushing a file does not make its **name** durable, so a
   generation whose files were all flushed inside a directory that was not can
   lose entries in a power failure while the pointer that names it survives.
   A failure here stops the stage, which is honest: nothing points at this yet.
2. **Read back.** Check every file against the manifest, still under the
   temporary name. The rename comes after, so the only thing a crash can leave
   is a directory the next start deletes. Renaming first and checking after left
   a directory carrying a revision's number that nobody had checked, and since
   a revision is written once, that number could never be used again.
3. **Validate.** Parse and validate every file, and check the whole set for
   agreement: a client group naming a blocklist that is not there is valid TOML
   and an invalid configuration.
4. **Flip.** Write the pointer atomically: a temporary file, `fsync`, rename,
   then `fsync` the directory.
5. **Publish.** Build the runtime snapshot and publish it (`07-hot-reload.md`).

Validation comes before the flip because the flip is the point of no return for
this revision. Publishing comes after, because a snapshot that fails to build is
a bug in the server rather than a fault in the configuration, and the durable
record already says what the operator asked for.

Staging under a temporary name and renaming means an interrupted stage leaves a
directory under the staging name, which the next start deletes.

That sweep belongs to whoever owns the state root. A staging directory a running
server is writing right now looks exactly like one an interrupted run left behind.
Deleting it makes that change fail. So opening the store says which of the two
this process is. `Generations::prepare` takes an `Ownership`. A reader beside a
running server opens through `ConfigManager::open_beside`, which sweeps nothing and
records no first boot. It is a reader by intent rather than by type, and a caller
that writes with it is writing a state root somebody else owns. A
backup used to open the store the owner's way, and it swept. Found by a test that
ran a change and a backup together.

There is one window left, and it is deliberate. A crash **after** the rename and
before the flip leaves a complete, checked generation carrying its number and
nothing pointing at it. That is not damage: it is the same state as a stage that
succeeded and was never activated, which the design already allows, and startup
must not delete numbered directories on sight because a command that is being
recovered may be about to activate one. What it costs is that the revision
number is spent, and since numbers come from the command's transaction rather
than from counting directories, that is a number nothing will ask for again.

### One marker says what is running, and the rest is derived

`generations/current` is the marker. It is one pointer, moved by one rename, and what it
names is what the server runs.

`control.sqlite` is not a second marker. It holds the audit and the ledger that makes a
command identifier answer twice the same way, and both of those are derived: a row that
says `staged` is a row whose command reached the pointer or did not, and recovery reads
the pointer to find out which. That is the reason for the write order in
`04-command-write-path.md`. It is also why a command past the flip is never written down
as failed. One aggregate, one marker, everything else reconciled from it (ADR-022).

The config root is derived too, in the other direction, which the next section is
about.

### The generation is the truth; the config root is an editable checkout of it

Two directories hold the same files, and the plan has to say which one decides.
Review found it did not, and that the API, the watcher, first boot and the
running server each needed a different answer.

The answer is: the **active generation** is what the server runs. `CONFIG_ROOT`
is a projection of it, kept in step so that a person has something to read and
edit, and so that `01-storage-roots.md`'s promise about editable text files is
true.

"Editable checkout" is the honest name for that, and it is a different promise from
"the files are the source of truth". What a person keeps is an editor and a file. What
they give up is the file deciding on its own: an edit becomes a command, and the command
is what makes it real (ADR-022).

Which gives one rule per direction:

- **Activating** a generation writes its files into `CONFIG_ROOT`, atomically,
  file by file, after the pointer moves. A crash there leaves the two out of
  step, and the next start finishes it.
- **Editing** `CONFIG_ROOT` is a change to a copy. The watcher turns it into a
  command, and the command makes a generation, and activating that generation
  writes the file back. The round trip is what makes the edit real.

### One question decides which direction wins

A file in the config root that differs from the running generation is one of two
things, and the projection and the watcher have to agree about which.

It is an **edit** when it matches neither the generation being written nor what
this server believed was there before it wrote. It is a **stale copy** when it
matches what the server believed, which means a projection did not finish.

What the server believed is recorded rather than guessed at, and recorded **per
file**: `projected.toml` in the state root holds a hash for every path this
server has written into the config root, updated as each file lands.

A revision number cannot do this job, and three review rounds went into finding
out why. A projection is per file, so its progress is per file: revision 2 can
write one file and fail on the next, and no single number then describes either
what is on disk or what should be. The same shape defeated every variation. A
per-file record answers all of them, including the ones a number made worse:

- A projection that stopped half way has some files recorded and some not, so
  the next start writes exactly the ones that never landed.
- A first boot records what `prepare` wrote, so the first command has a baseline
  and does not keep a copy of every default file.
- A path that is recorded and now **absent** is somebody's deletion, not a write
  that did not happen, so a file deleted while the server was stopped stays
  deleted for the reconcile to pick up.
- Nothing depends on an old generation directory surviving, so pruning cannot
  take the baseline with it.
- A record is never written from a guess. With no usable record the projection
  writes no record at all. One naming only the files it touched says every other
  file was never written by this server. A later deletion of one of those then
  reads as an unfinished write rather than as somebody's change.

A record that is missing or will not parse, with a generation already running,
stops the projection entirely rather than running it on half an answer: a file
that is there would look like somebody's and a file that is absent would look
like nothing, so it would leave the edits and undo the deletions. The config
root is left exactly as it is, and the reconcile in `05-file-watcher.md` judges
nothing either. Neither of them guesses, because the guess writes an older
configuration over a newer one and audits it as somebody's edit.

Two things end that state. A config root that comes to hold exactly what is
running rebuilds the record, because nothing in it then differs from what the
server has. One command through the write path does it too. The projection that
follows puts the two in step and keeps a copy of anything it writes over.

There is one thing this still does not do. Startup writes any missing config
file back before recovery runs (`01-storage-roots.md`), so a **standard** file
deleted while the server was stopped comes back rather than reaching the
reconcile as a deletion. A zone file does reach it. Making the two behave alike
means moving that write after the reconcile, which is `05-file-watcher.md`'s to
do, and it is a task there.

That one question decides both directions:

- **After a command**, an edit is overwritten and a copy is kept. The command is
  newer and wins, and ADR-014 says the race loses data; the text does not have
  to go with it.
  A file that another command of the same pass of the watcher carries is not an edit that the
  command beats: the projection leaves it for that command, so a stop between the two leaves the
  file as it was saved (`11-console-parity/02-allow-and-block-lists.md`, tasks 10c and 10d).
- **At startup**, an edit is left alone. The reconcile in `05-file-watcher.md`
  is about to turn it into a command, and writing over it first would throw away
  a save that file promises to pick up. Review found the first version doing
  exactly that.

A stale copy is written in both cases, because nobody wrote it.

A file of a frozen zone is the exception to both. It waits for the thaw of the zone, which reads it
(`09-authoritative-zones/06-freeze-thaw.md`), whoever wrote it. So no projection writes over it,
removes it, keeps a copy of it, or records it, after a command or at startup, and a put-back of a
refused deletion leaves it too. With no record, no record is built while a file of a frozen zone
differs, because a deletion would then read as a stale copy.

What this does not do is win a race with an editor. A save that lands between
the projection reading a file and renaming over it is neither seen nor kept.
Nothing outside the filesystem can close that window, and the conflict-free path
is `tadoru config edit`, which takes the lock (`06-config-cli.md`).

That is why the watcher compares against the running generation's manifest
rather than against what it read last: the manifest is the truth, and the file
is what somebody typed.

### Nothing in a generation is a symbolic link

A generation's directory must be a directory, every level under it must be a
directory, and every file must be a regular file. A hard link is a regular file under
a second name, and the stage makes one for an unchanged master file of a zone or list
file under `blocklists/` (`09-authoritative-zones/04-zone-files.md`, ADR-337). `revisions` lists what to keep
by reading names and never following links, so anything reached through a link
is outside what pruning knows to protect.

The costly case is a level in the middle. A revision whose `zones` points into
an older revision verifies file by file, because the contents it leads to are
right, and then pruning deletes the older revision and takes the files a newer
generation still needs. Checking only the last component missed it. Review found
this one and the two either side of it.

A file set also names each file by a plain relative path, with no leading `.`.
`./node.toml` and `node.toml` are two keys in a `FileSet` and one file on disk,
so a set could carry two entries and two hashes for one file, and half the
manifest would describe something that is not there. Only a **leading** one can
do that: `Path` compares by components and drops an internal `.`, so
`zones/./zone.toml` and `zones/zone.toml` are already one key.

### The pointer is the only thing that decides

Nothing reads "the newest directory". A generation that was staged and never
activated must not become active because it happens to sort last, and a stage
interrupted after its rename leaves a numbered directory that was never anybody's
configuration.

### Rollback is a flip, not an undo

Rolling back writes a **new** revision whose content is a copy of an old one,
and points at that. The history stays append-only, so the audit log can say
"revision 9 restored the content of revision 6" instead of the number going
backwards and two different configurations sharing a revision number.

Its deletions are worked out from the generation it **follows**, not copied from
the one it restores. A generation's deletions describe it against its own
parent, which is a different transition. Rolling revision 9 back to revision 6:
a zone revision 9 added and revision 6 never had must be recorded as deleted,
and a zone revision 6 had and revision 9 dropped comes back as a file, which
needs no deletion at all. Revision 6's own deletions describe neither of those,
because they are about revision 5. Review found it.

### What is kept

Three rules, and each one keeps what the others do not:

- The last N generations by number, N defaulting to 10. This is what bounds the
  directory. A generation is the whole file set. Without zones it is kilobytes, and
  keeping ten is nothing. Keeping all of them is unbounded growth from a directory
  nobody watches. A zone or a list makes a generation larger: a master file of a zone
  and a list file under `blocklists/` each hold 16 MiB, and a generation holds 256 MiB
  (`09-authoritative-zones/04-zone-files.md`, ADR-337). The stage step links an
  unchanged master file of a zone or list file to the file of the parent generation
  rather than copy it, so the kept generations share a zone or a list that did not
  change.
- The active one, however old. Staging does not activate, so the pointer can name
  a revision far below the newest. Pruning by number alone then deletes what is
  running.
- The active generation's last N ancestors, walked back through
  `parent_revision`. A number is allocated before the change is staged, so a
  change that is refused takes a number. A run that stops between the stage and
  the flip leaves that number's directory behind. The count cannot tell those
  numbers from the revisions that ran. Ten of them used to delete every
  generation a rollback can name, and the audit row for each one stayed. The
  chain is where "this one ran" is written down. Review found it.

The chain is capped at the same N. It reaches back to the first revision, and
keeping all of it is the growth the first rule exists to stop. So a rollback
reaches the ten generations before the one running, whatever else took a number.
The running one is not a rollback target, because a rollback to what is already
running is refused. On a server where nothing is refused the count and the chain
are the same ten, and the store holds eleven directories. Where every number
between was refused they share nothing, and the store holds twenty-one.

A chain that stops before the first revision keeps everything. The walk reads one
record per step, and a record it cannot use ends it: no row, no manifest, a
manifest about another revision, or a parent that is not a smaller number. What is
below the break is then unknown, and pruning on the part that was readable deletes
the reach the walk exists to keep. So the answer is two states rather than a
shorter set, and the broken one deletes nothing and says so in the log. Review
found this, and it was right that a short answer fails open.

What that catches is a record this server did not write. A record naming a smaller
revision that is not the real parent reads exactly like a right one, and the walk
follows it. Nothing here can tell the two apart, because the record is the only
thing that says what a generation came from. Review raised it, and the answer is
that a second copy of the same fact has the same problem.

The walk is in the write path and the count is in the generation store. A parent
is in the **record** of a generation, which `control.sqlite` holds, and the store
holds directories. A directory does not say what it came from.

Pruning runs after a change is applied, and after recovery activates what the last
run left staged. Recovery has to prune as well, or a run of crashes past the
pointer flip keeps every generation each of them wrote. A delete that fails is a
warning rather than a failure: the change is running, the directory costs
kilobytes, and the next change tries again. The bound is therefore what pruning
aims at rather than what the disk guarantees.

### Starting up

Read the pointer. Verify the generation it names against its recorded manifest, files,
hashes and all, and serve that generation. A generation that does not match its record
stops the start, and the message names the file, the difference, and the way out.

One marker decides what is current (ADR-022 rule 1). Two drafts before this one broke
that, in opposite directions. The first read the pointer and trusted the files, so silent
damage was served as configuration. The second walked back to the newest generation that
verified and served that one. The pointer then named one revision while the server ran
another. The write path, a backup and the audit each had to choose which answer was
true, and a command built on the damaged head copied it forward under a manifest of its
own. Both found by review.

So the state to be in is stopped, and the ways out are these:

- `tadoru config rollback <revision>` runs an older revision's content again, as a new
  revision. Its content comes from a generation that verifies, so it does not read the
  damaged one. It works with the server stopped, which is the point (`06-config-cli.md`).
- `tadoru restore <archive>` puts back a whole state root (`14-backup-restore.md`).
- Moving the state root aside starts fresh, with the configuration files in the config
  root as the first generation.

Verification is the whole file set, not the files the manifest lists. A file nobody
recorded stops the start too: the loader reads the directory, so an unrecorded file is
configuration no command adopted. Found by review.

A pointer that is gone with generations still on disk is damage as well, and it is not a
first boot. Writing the defaults and adopting them leaves the history that is still there
with nothing pointing into it. So a start refuses and names the newest generation it
found. Found by review.

One case is no damage: a first start that stopped between the stage of its first revision and the
flip. Then each directory of a revision has a row in the ledger that never activated, and no
revision ever ran. The start lets the recovery settle those rows: it finishes a row at `staged`,
and writes off one at `received`, whose directory stays. A directory with no row, or a ledger that
ran a revision, is still refused (ADR-199).

With no pointer and no generation, a start adopts the files of the config root. A start whose
adoption is refused stops, and the next start judges the files again: the cause can be the build,
the machine or a stop of the last start rather than the files (ADR-199). Each refused attempt
stays in the history as a failed revision, so the first revision that runs can be 2 or later.

An earlier draft started on compiled-in defaults when nothing verified. The reason given
was that damaged history must not become an outage. That trade is wrong here. Defaults are not this
operator's configuration: their zones, their forwarders and their blocking are all in the
generations that failed. A server answering from defaults looks healthy and answers for
none of what somebody set up, until a person notices. A refusal is one message, in the
place the operator started the server.

## Design

Crate: `config`.

```rust
pub struct Generations {
    root: PathBuf,
}

impl Generations {
    /// The active revision, `None` on a first boot, and an error when the
    /// pointer is there and cannot be read. Those are three different things:
    /// treating the third as the first lets pruning run without knowing what is
    /// running, and delete it.
    pub fn current(&self) -> Result<Option<u64>, ConfigError>;

    /// Stage a file set, verify what was written, and return it unactivated.
    ///
    /// The revision is supplied rather than allocated here; see below.
    pub fn stage(
        &self,
        revision: u64,
        parent: Option<u64>,
        files: &FileSet,
        deletions: Vec<PathBuf>,
    ) -> Result<Staged, ConfigError>;

    /// Move the pointer. The only function that changes what is running.
    pub fn activate(&self, staged: Staged) -> Result<u64, ConfigError>;
}
```

`Staged` is a separate type from `ConfigGeneration` so that "validated but not
running" is a state the compiler knows about. `activate` takes it by value, so a
generation cannot be activated twice, and there is no way to activate one that
was never staged.

### Revision numbers come from the control database

`control.sqlite` allocates them (`08-state-stores.md`), inside the transaction
that records the command that caused the change (`04-command-write-path.md`).
Two writers cannot get the same number, and a number is never allocated for a
change that was not recorded.

The number is not the directory's creation time and not a counter in a file, because both of
those can go backwards after a restore. The number of the database comes back after a restore
too. A restore puts the ledger of the archive back, and the next revision is the one after the
last revision of the archive. That number can be one that the server gave to other files before
the restore. So a number names a generation only together with its record. Each record holds a
nonce of 16 random bytes, and the ledger writes a record once, for a command at `received`. What
tells two records of one number apart names the record too: the entity tag of a read
(`09-http-api.md`, ADR-099) and the version of the records of a zone
(`09-authoritative-zones/07-zone-types.md`).

That database does not exist yet, so `stage` takes the revision as an argument
rather than allocating one. Counting the directories instead would be the
counter this section rules out, and it would be a decision made by the module
that has the least reason to make it.

The manifest a revision was recorded with lives beside the command, in the same
database, so what verifies a generation reads the record and not a manifest inside the
directory it describes.

The first version of this paragraph said a manifest inside the directory it
describes cannot say the directory is damaged. That is wrong, and review said
so: an internal manifest finds a missing file and a changed hash perfectly well,
and neither location survives corruption that rewrites the manifest and the
files together. The real reason is that the manifest is already being written
durably, inside the transaction that records the command, and a second copy
would be a second thing to keep in step. The cost is that persisting the
manifest becomes part of the activation protocol rather than a side effect of
writing the directory.

A rollback checks the count as well as the hashes. Every recorded file being
present says nothing about what else the directory holds, so a generation that
grew a file is refused rather than restored. Found by review.

### Hashing

SHA-256 over the file contents, and the manifest holds the hash and the length.
The length is not redundant: a truncation that happens to collide is not the
worry, but a length is cheap to check first and it makes the common failure fast
to detect.

The plan said BLAKE3 and the code uses SHA-256. ADR-001 allows crypto primitives
from ring and RustCrypto only, and the reference BLAKE3 crate is neither, so
taking it would have meant an ADR superseding that rule. The rule is worth more
than the speed: what this hash does is notice a file that a full disk truncated,
which any modern hash does, and these files are kilobytes, so the speed BLAKE3
buys is speed nothing is waiting for. Both digests are 32 bytes, so nothing else
about the manifest changed.

## Tasks

- [x] `generations/` under the state root, created with the mode from
      `01-storage-roots.md`. Its files and its nested directories too, and not
      by the umask: review found them being created with whatever the process
      happened to have.
- [x] `ConfigGeneration` and `FileEntry`, with the hash, the length and the
      scope per file.
- [x] `JournalMark` per zone: the sequence number and the hash of the last
      transaction. ADR-070 gives each zone two marks, the base
      and the head, with the journal id, and `09-authoritative-zones/05-dynamic-updates.md` builds
      them.
      The task that restored each journal to its mark is gone from this file: ADR-070 replaces the
      truncation with a transaction of the journal, and the rollback task of that file owns it.
- [x] `stage`: write into a temporary directory, `fsync` each file, rename.
      It reads every file back against the manifest before returning, because a
      full disk truncates without saying so and a generation first checked at
      startup is one found broken at the worst moment.
- [x] Validate the whole set, including agreement between files, before the
      flip. The per-file validation is `02-config-files.md`. **Phase 04** is where two
      files first refer to each other: a client group in `clients.toml` names a blocklist
      in `blocking.toml`. Two files that cannot disagree need no check between
      them. Phase 04 built it in `crates/config/src/cross_file.rs`, and the write
      path calls it last, after every file is a file on its own.
- [x] `activate`: write the pointer atomically and `fsync` the directory. It
      takes a `Staged` bound to the store that made it, so a generation cannot
      be staged under one store and activated under another.
- [x] Project the activated generation into `CONFIG_ROOT`, file by file,
      atomically, after the pointer moves. Only files whose content differs are
      written, which is what stops the watcher in `05-file-watcher.md` reading
      the projection as a new edit. A projection interrupted by a crash is
      finished at the next start.
- [x] `Staged` as its own type, consumed by `activate`.
- [x] Revision numbers from `control.sqlite`, in the command's transaction.
      `stage` takes the number, and `04-command-write-path.md` is what allocates
      it beside the command that caused the change.
- [x] Rollback as a new revision copying an old one's content. `rollback` reads
      the old generation, checks it against what it was recorded as holding, and
      stages a new revision from it, so a rollback to a damaged generation is
      refused rather than restoring damage.
- [x] Keep the last 10, never the active one, and delete the rest.
- [x] Delete staged directories nothing points at, on startup. The rename is
      the last step of staging, so a directory carrying a revision's number has
      been written and checked, and the only thing a crash before that leaves is
      a staging name. A checked generation that was never activated stays, which
      is the same state as a stage nobody activated.
- [x] `reopen` turns a recorded generation into something `activate` takes, which is how
      a command left staged by the last run is finished.
Not a task, and written here rather than left as one: walking back the parent chain to
the newest generation that verifies. It was built once and removed. Serving an ancestor
while the pointer named the damaged head gave "what is current" two answers (see "Starting
up"). It comes back only with a reason that outweighs that, and a rollback covers the same
recovery in one command. Found by review.
- [x] Startup verifies the generation the pointer names against its record, and a
      mismatch stops the start. `ConfigManager::verified_current` answers that question,
      and the same check refuses a command whose base is that generation. Before this a
      start took the pointer's word. Found by review.
- [x] A command is refused while the generation it builds on does not match its record.
      A rollback is not, because its content comes from a generation that verifies. The
      first write after the damage used to copy it forward under a manifest of its own,
      which makes the corruption part of the history. The same check stops a start from
      writing a damaged generation into the config root, where the next pass offers it
      back as an edit. Found by review.
- [x] A pointer that is gone with generations still on disk stops the start, rather than
      being treated as a first boot. Found by review.
- [x] Pruning keeps the parent chain of the active generation as well as the newest
      revisions by number. Before this it kept the count and the active one alone, so
      staged directories that were never activated crowded out the ancestors a rollback
      needs: ten refused changes took the oldest revision a rollback can name, and the
      audit row for it stayed. `ConfigManager::ancestors` walks `parent_revision` and
      `Generations::prune` takes the chain, because a parent is in the record and the
      store holds directories. The walk stops at `KEEP`, so the store holds eleven
      directories on a server where nothing is refused. A chain that breaks answers
      `Chain::Broken` and deletes nothing, and recovery prunes as well as the write
      path. Found by review, three times: the rule was missing, a partial chain failed
      open, and recovery pruned nothing.
- [x] Verification refuses a file the manifest does not name, as well as checking every
      file it does. The loader reads the whole directory, so an unrecorded file was
      configuration no command adopted. Found by review.
- [x] The 16-byte fields of a generation record are read at their length. `ThawRecord::command`
      and `JournalMark::journal` are `[u8; 16]`, and the reader of a fixed array of serde took a
      list of 17 or more without a word, keeping the first 16. Each now reads through `exactly`,
      which refuses another length or a value past a byte, and so does `JournalMark::checksum`,
      `[u8; 32]`, and the nonce. Found while the nonce of the records version was built.

## Testing

- **A stage that is interrupted leaves nothing running.** Stage, do not
  activate, restart, and assert the previous generation is still the active
  one. A stage interrupted **before** the rename leaves a staging name, and the
  restart deletes it. One interrupted after the rename leaves a complete
  generation carrying its number, and the restart leaves it alone: it is the
  same state as a stage nobody activated, and a command being recovered may be
  about to activate it.
- **A damaged generation is not activated.** Flip a byte in a staged file and
  assert the manifest check catches it, naming the file.
- **The pointer decides, not the sort order.** Activate revision 5, stage 6 and
  do not activate it, restart, and assert 5 is running.
- **Rollback moves forward.** Roll back to 6 from 9 and assert the new revision
  is 10 with the content of 6, and that the audit says so.
- **Rollback puts the journal back too.** Apply dynamic updates after revision
  6, roll back to it, and assert the zone holds the records of 6 rather than
  replaying transactions the master never saw. ADR-070 does it with a transaction
  of the journal, and `09-authoritative-zones/05-dynamic-updates.md` owns the test.
- **A generation names the scope of every file**, so the shared subset can be
  taken without a second list.
- **Retention keeps the active one.** Stage 15 generations and activate an early
  one, then assert it survives the pruning. Staged and activated are different
  states, so this is reachable without writing the pointer by hand: a rollback
  cannot produce it, because a rollback moves the number forward.
- **Retention keeps the chain a rollback needs.** Apply three changes, refuse twelve
  more after they staged, apply a fourth change, and assert the three ancestors are
  still on disk and can be rolled back to. Assert that something was pruned as well,
  or the test passes on a store that keeps everything.
- **Retention is bounded.** Apply 25 changes and assert the store holds the active
  revision and ten ancestors, which is what says the chain is capped.
- **A chain that breaks keeps everything.** Write a record whose parent is itself,
  apply a change, and assert nothing was deleted.
- **A missing pointer is a first boot only when there is nothing else**, and a pointer
  naming a directory that is not there stops the start.
- **The config root follows the generation.** Activate, and assert the files on
  disk match the generation. Interrupt the projection, restart, and assert the
  reconcile finishes it. Waits for `05-file-watcher.md`.
- **A generation that does not match its record stops the start**, and the message
  names the file and the rollback that puts it right.
- The atomic pointer write, tested by a reader in another thread that must only
  ever see one of the two values.

## References

- ADR-013 (durable generations) and ADR-004 (the generation in the cache key) in
  `00-project/02-decisions.md`.
- `01-storage-roots.md` - the state root this writes into.
- `02-config-files.md` - what is validated.
- `04-command-write-path.md` - what causes a generation and what records it.
- `07-hot-reload.md` - what happens after the pointer moves.
