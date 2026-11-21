# Backup and Restore

Tracked in [#31](https://github.com/bitcldr/tadoru/issues/31).

## What

`tadoru backup` writes one archive holding the active configuration generation,
the zone files and their journals, the three databases worth keeping, the
secrets, and a manifest with a checksum for each. `tadoru restore` unpacks into
a staging directory, checks everything against the manifest, and only then
activates it.

## Why

Everything in this phase is durable, and none of it is safe. A disk fails, a
container is recreated without its volume, an operator deletes the wrong
directory. Without a backup, rebuilding a configured server means remembering
what was configured.

A recursive copy of the state root is not a backup. Three of the files in it are
SQLite databases being written to, and copying one while it is mid-transaction
produces a file that opens and is wrong. That is the failure this design exists
to avoid, and it is the reason the steps below are in the order they are.

## Spec

No RFC. `00-project/05-storage-layout.md` sets out the shape; this is what it
takes to implement.

### What is in it

| Included                        | Why                                          |
| ------------------------------- | -------------------------------------------- |
| The active config generation    | What the server is running                    |
| Zone masters and their journals | The zone data, and the updates not yet folded |
| `control.sqlite`                | Revisions and the audit history               |
| `auth.sqlite`                   | Credentials, so a restore does not lock you out. Encrypted where a passphrase is given |
| `leases.sqlite` (phase 15)      | So a restored server does not re-allocate addresses |
| Secrets, encrypted              | Zone signing keys, the node key, ACME material |
| The manifest                    | Checksums, the revision, the version          |

Excluded, because they rebuild themselves: the cache snapshot, compiled
blocklists, signed zone output, secondary zone data, and telemetry. Telemetry is
included on request, since it is the one an operator sometimes wants and never
needs.

### The order, and why

1. **Hold the state root still, where that is free.** `tadoru backup` takes its owner
   lock, so the server is not running and there is no writer to quiesce ("The quiesce is
   the state root's own lock" below). Where a server holds the lock, the backup runs
   beside it. It then carries the revisions it checked ("A backup beside a running
   server" below, and ADR-027).
2. **Copy** the active generation and the zone masters and journals.
3. **Back up** `control` and `auth` through SQLite's online backup interface, not by
   copying the file.
4. **Copy** the secrets, encrypted into the archive. The store of the certificate that the node
   makes, `pki/self-signed/`, is copied on its own, under its lock held shared ("A backup holds
   one lock that a writer takes" below). The ACME store, `pki/acme/`, is copied on its own before
   it, in tries ("A backup copies the ACME store in tries" below).
5. **Write** the manifest: a checksum per file, the revision, and the version
   that wrote it.
6. **Resume** the writers.

Step 3 is the one that matters. SQLite's backup interface produces a consistent
database from a live one; copying the file produces whatever the file happened
to be, which with write-ahead logging is a database missing its recent writes.

The quiesce in step 1 is short and it is not a lock on DNS. Queries keep being
answered throughout: nothing in the answer path writes any of this.

### What a restore must not touch, and what it must not follow

Three rules, and each one is a defect review found:

- `bootstrap.toml` stays. No archive carries it, and the sweep that replaces a directory
  with the archive's version of it deleted the file that tells the next start where every
  root is. The mark this restore wrote stays for the same reason.
- A link inside a root is skipped rather than followed, going in and coming out. Asking
  whether a path is a directory follows a link, so a symlinked directory was descended
  into: the backup copied whatever it pointed at, and the sweep deleted files outside
  both roots on the way past.
- A restore builds every directory of a path itself, one component at a time, and
  refuses where a component is a link. Making all the parents in one call follows any
  link already there. A link planted in the state root then sent a restored file outside
  both roots, and the temporary file beside it as well. The temporary name is created
  rather than opened, for the same reason.
- The archive is written mode 0600. Without a passphrase it holds password verifiers in
  the clear, and the process umask is not a promise about who reads it.
- An archive takes its own name only once it is whole. The bytes go to a name beside it,
  and a flush and a rename follow. Writing in place truncates the archive that was
  there, so a backup that failed halfway replaced yesterday's good one with a partial
  file.

### A manifest is a file somebody can write

Every path in the manifest is checked before it is joined onto a root: relative, no
`..`, no part that is `.` or empty, no root, nothing empty, and no name twice. A path whose first
part is outside ASCII is refused first, because a volume that folds Unicode, as APFS does, takes
such a name as a name of the root (R-W17B-001). A part below the root can be outside ASCII, since a
file of the configuration root can be named so (decision 89). Each check compares
one identity of a path, folded to lowercase, so a volume that ignores case cannot take two
spellings as one file, and a name that a backup writes at the root must keep its case. No path
names a lock of the node, or starts with a name of the serial witness: a restore merges the copy
of the witness and puts no file in its place (ADR-317). A `.` is refused rather than stripped, so
each check compares one spelling of a path (W17P-001, C-001). The archive's own entries go
through `tar`, which checks its own names. The manifest is a **second** mapping from
a name to a place on disk, and it does not. Review found a crafted manifest writing
outside both roots, and it was the worst defect in this file.

The checksums alone protect an archive against damage rather than against an attacker.
Somebody who can rewrite an archive can rewrite the manifest with it. So an archive with a
passphrase carries a MAC over its manifest, which a restore with the passphrase checks before it
unpacks anything ("Encryption" below, ADR-380). An archive without a passphrase has no MAC, and
nothing in it proves that it is as it was written: it is kept somewhere the operator controls. A
restore also refuses an entry of the archive that the manifest does not list, because a check of
the staged files reads them by the directory.

### Secrets are encrypted in the archive

A backup travels: to another machine, to an object store, into somebody's home
directory. The secrets in it are zone signing keys and the node identity, and an
archive holding those in the clear is a way to lose them by ordinary
carelessness rather than by attack.

The passphrase is given at backup time and is not stored. A backup whose
passphrase is lost is a backup of the configuration and not of the secrets,
which is stated plainly rather than discovered at restore time.

### Restore stages, validates, then activates

Unpack into a staging directory, a temporary directory under `TMPDIR` that the restore removes. Check every checksum. Then check that the staged files are ones this
server can **run** on. The configuration files in the generations it carries go through
the same reader the write path uses, one file at a time. The files of one generation then go through the
checks that need two files (`config::check_set`). A group naming a source no `blocking.toml`
defines is refused here, rather than after the state root is already replaced. Found by review.
Each database is opened, which runs its migrations and refuses a schema
from a newer build. Intact is not the same as usable: an archive that passes its
checksums and holds a configuration this build cannot read replaces a working
installation with one that will not start. Found by review.
Check the version: a backup from a newer server is refused, for the reason a
newer schema is refused in `08-state-stores.md`.

A restore says what it will replace **and** what it will delete before it does either.
The sweep removes what the archive does not carry from the directories it owns, and the
first version of the preview said nothing about those: an operator saw the replacements
and not the deletions. Found by review.

A restore writes with the modes the storage layout asks for rather than with the umask of
whoever ran it. A secret and a database are owner-only, everything else is 0640, a
directory it makes is 0750, and a directory of secrets is 0700. Found by review.

The sealed credentials database is the exception, and it has to be. `auth.sqlite`
encrypted with a passphrase, restored without one, stays ciphertext on disk and the
restore leaves it alone. So the usability check skips a sealed `auth.sqlite`. Opening
ciphertext as a database says it is not a database, and that refused a restore that was
going to work.

A configuration file is always checked, sealed or not. A backup this server writes
never encrypts one. So a sealed configuration file means a damaged or a crafted
archive. Reading its ciphertext fails to parse, and that refusal is the one we want.

The query log is different again. It is in an archive only because the operator asked
for it, and a database this build cannot read does not stop a start: the server answers
and records nothing (`08-state-stores.md`). So an unreadable one is reported and the
restore goes on. Refusing there is stricter than the server is with its own file.

An earlier version of this section refused an archive written before ADR-021. That
archive carried a `users.toml`, and the next start read its roles onto this machine's
credentials. Nothing reads that file now. No build that wrote one can be restored
either, because its `auth.sqlite` records a schema version this build refuses. Review
was right that the machinery for a release that never happened cost more than it was
worth.

Only then move it into place, as a new generation with the restored content, so
the restore is itself a revision in the history rather than an event outside it.

A restore never merges. It replaces: a file the archive does not carry is removed
from the directories the archive owns, which are the generation store and any secret
directory the archive carries and could open. The config root is not one of them, because
the restore writes it from the generation instead. `owner.sqlite` is left alone, because
it is the lock the restore is holding, and so is anything the server rebuilds for
itself.

The restore opens the state root once, with no link followed, and refuses a state root that is a
link. A state root that is there is opened before the restore makes a root or takes its claim, and
one that the restore makes is opened after its claim. The sweep works from that handle. Below it, it opens each directory from
the one above, with no link followed, and removes each entry relative to the directory that
holds it. So a link put in place of a directory after the listing fails its open, and nothing
behind it goes. It flushes each directory that stays once its entries are settled, at each run.
A removal that a run made before a crash is then made durable by the next run, which no longer
finds it, before the mark goes.

Right after its claim, a restore takes `auth.gate` and then `auth.lock` exclusive and holds both
to its end, a preview too (ADR-176). Each `tadoru accounts` command takes the gate shared, then
the lock shared, `list` included, lets the gate go, and holds the lock to its end. It refuses at
once where a restore holds either, or where a restore stopped half-way. So no account command
reads or writes `auth.sqlite` while a restore can replace it, or leaves a write-ahead log beside
the restored one. A restore waits for an account command that holds the lock, and says so. A
`flock` lets a new shared hold go before an exclusive one that waits, so the gate is what keeps a
new command out while the restore waits, and a steady run of commands cannot hold the restore off.
The order is the claim, `auth.gate`, `auth.lock`, then `prune.lock`.

The mark names the files that the run leaves sealed, because no passphrase opened them. A run
finishes the restore only where it leaves no file sealed that the run before it restored. So a run
without the passphrase does not clear the mark of a run with it over the files that the first run
had not reached.

The restore runs as the user of the server, with the server stopped, as `tadoru zone export` does.
Run as root, it refuses a state root that another user owns, before it makes a root or takes the
lock, because the files it writes would be root's. It writes its mark, the restored files, and
the removal of its mark through the handle of the state root too, with no link followed and the
mode of the layout set on each open file.
Each directory on the way to a file gets the mode of the layout before it is opened, so a narrow
umask or a run that stopped after a `mkdir` leaves no directory that the next run cannot open. It
does not guard against another writer in the state root or its parent while it runs. That writer
is outside the model, because a restore run by the user of the server, with the server stopped,
has none. The checks before the sweep and the databases after the files go by the path, so the
restore stops where the path no longer names the directory that it opened.

A directory that the archive does not carry goes too, once its files are gone, the deepest
first, and the preview names it. Such a directory is mostly that of a generation after the
archive's revision. Left empty, it kept the number that the restored ledger gives next, and the
revision that records the restore was refused as one that already exists, each time the archive
ran again.

An entry that is neither a file nor a directory, such as a link, in a directory that would go,
would stop the sweep halfway. So the restore refuses before it writes its mark, and the preview
names the entry. The way out is to remove it, as `manual/troubleshooting.md` says.

Each file is copied to a name beside its target, flushed, and renamed on, so a
reader never sees half a file. A database's write-ahead log and shared-memory file
are removed with it: left beside a restored database, the next open can replay pages
from the database that was there. Both found by review.

A restore is not itself a command, and it cannot be: the command log is one of the
things it replaces. So it is recorded **afterwards**, as a revision whose identifier
starts with `restore:`. A failure between the writing and the recording leaves
files that no revision describes, and the message says so. Running the same archive
again finishes the job. Found by review, which was right that this is a gap in ADR-005 and
worth stating rather than implying.

The whole restore is not one atomic step, and it cannot be: a directory of files and
several databases are several durability domains. A restore that fails halfway leaves
a mixture and says so, and running the same archive again finishes the job.

Saying so is not enough on its own, because the mixture starts. Configuration from the
archive beside credentials from the installation that was here is a server that comes
up and looks like it works. So the restore writes `restore-unfinished` in the state
root before it replaces anything, and removes it after the revision is recorded. A
start that finds that file refuses, and the message says to run the same archive again.
The file names the archive, for the person who finds it. Found by review, which was
right that documenting a hazard is not the same as stopping it.

Three rules keep the mark honest, and review found the need for each:

- The mark records which archive left it, as a hash of the whole manifest. A restore
  of a **different** archive is refused while it is there. Finishing one restore with
  another archive leaves the files of the second beside whatever the first left, and
  clears the mark that said so. The first version named the archive by revision and
  creation time, which two archives of one revision share inside the same second.
  Found by review.
- `tadoru backup` refuses while the mark is there. An archive of a mixture carries
  the mixture, leaves the warning behind, and starts wherever it is restored.
- `tadoru backup` refuses while the generation the pointer names does not match its
  record. A restore puts that pointer back and then records itself as a revision built
  on the generation it names, so an archive of a damaged head cannot be adopted where it
  lands: the restore replaces the files, fails to record itself, and leaves the mark. A
  rollback makes a head that verifies and costs one command. Found by review.
- A removal is flushed before the mark is cleared. A removal that is not durable can
  come back after a power loss, and clearing the mark is durable. That pair leaves a
  mixture nothing warns about.

A path that cannot be read counts as a mark. The answer decides whether a server
serves part of one installation and part of another, so an unreadable answer is not a
"no".

It says exactly what it is about to replace before it does, and `--yes` is what
turns the saying into the doing.

### Restoring onto a cluster node needs a new epoch

Phase 14 territory, and the rule belongs here because this is where it is
enforced: a restored node carries an old view of the cluster, and rejoining as
though nothing happened lets a stale node act as primary. The restore therefore
requires a new cluster epoch, which fences the old one.

## Design

Crate: the `tadoru` binary, with a `backup` module in `state` for the database
half.

```rust
pub struct Manifest {
    pub version: String,
    pub revision: u64,
    pub created: i64,
    /// How the secrets were encrypted, and how the keys were made, with a passphrase.
    pub encryption: Option<Encryption>,
    pub entries: Vec<Entry>,
}

pub struct Encryption {
    pub cipher: String,
    pub salt: String,
    /// The settings of Argon2id and the names of the split and the MAC (ADR-380). None in an
    /// archive written before them.
    pub keys: Option<Keys>,
}

pub struct Entry {
    pub path: PathBuf,
    /// Which root it goes back to.
    pub root: Root,
    pub bytes: u64,
    /// The checksum of what is **in the archive**, so a reader can check the
    /// archive without a key.
    pub blake3: String,
    pub encrypted: bool,
}
```

The checksum is over the archived bytes rather than over the original. A reader with
no passphrase can then still tell a damaged archive from a good one, which is what
it needs before it unpacks anything.

The archive is a tar file, compressed, with the manifest first so a reader can
check what it is about to unpack before unpacking it.

### The quiesce is the state root's own lock, where the lock is free

The plan was a `RwLock` that every writer takes for reading and the backup takes
for writing. The lock order was the gate, then the config manager's mutex, then any
SQLite transaction.

What was built has no gate, because the lock it needed already existed. `tadoru
backup` and `tadoru restore` take the state root's owner lock (`06-config-cli.md`),
which one process holds for its whole life. A restore keeps that rule and needs the
server stopped. A backup does not: it takes the lock where nothing holds it, and it
runs beside a running server where something does (ADR-027).

That removes the gate, the third lock and the lock order with it. What is left is
the order the rest of this phase already has: the owner lock, then the manager's
mutex, then a SQLite transaction. A deadlock between a backup and a command cannot
happen. The one lock that a backup shares with a writer of the server, the lock of the
certificate that the node makes below, it holds while it waits for nothing.

The cost of the first rule was real, and it was stated here rather than discovered: a
backup needed the server stopped. ADR-027 reversed that, and the paragraphs below say
what an online backup carries instead.

`tadoru backup` takes the lock where nothing holds it, and runs without it where a
server does. What it needs is not stillness but two facts that were already true. Each database
goes through SQLite's own backup interface, which is consistent against a live one. And a
generation directory never changes after it is written, because a change makes a new
directory and flips a pointer.

What the lock did give was the whole store at one moment. Without it, a generation can be
half staged and pruning can take an old one away while the copy runs. So an online backup
carries the revisions whose content is what was recorded for them. It writes a pointer
naming the revision that was running, and says how many it carried. A revision it left out
is one a restore of that archive cannot roll back to.

What the socket proves is narrow, and it is worth writing down. A server answering on the
runtime root is not proof that the same server holds this state root: the two roots are
named separately, so `--state-dir` and `--runtime-dir` can name roots of different
installations. Nothing on the socket says which state root the server has. So a backup that
finds the lock held and a server answering is reading the likely case rather than a proven
one. A route that answers with the server's own state root would close it, and there is no
such route today.

A revision goes in whole or not at all. Pruning deletes a directory file by file. A copy
that starts while a delete is running therefore reads part of a generation, and every one
of those copies succeeds. The archive then holds a generation with a file missing. A
restore checks each generation against its record and refuses the whole archive. A race
during the backup then becomes a failure on the day somebody needs it.

So the caller says which files each revision was recorded as holding, and a directory
holding anything else is left out. The first version of this read the directory twice and
compared the two reads. Review was right that two reads are not enough: both can land
between the same two deletions and agree on a subset. The record is the only answer that
does not come from the directory being deleted.

The count the command prints comes from the archive rather than from the list it asked
for, because the two differ exactly here. Review found that as well.

A deletion that starts after the comparison ends one of two ways. The copy finishes from
the file it opened, which is a whole generation and belongs in the archive. Or the copy
fails, and that fails the backup with the revision named and no archive written. The
message says to run it again. Failing is right here, rather than deciding for an operator
that a backup missing a revision is the backup they asked for.

A restore still needs the server stopped, because it replaces the files a server is
reading. And a backup checks the restore mark before it starts and again before it
finishes. A restore that began beside it makes half of what this copied one installation
and half another, so the archive is deleted rather than kept.

### A backup holds the lock of the certificate that the node makes

Task 16a of `11-console-parity/07-web-service.md` (review SS-P-003) gives a backup one lock that a
writer of the server takes: the `flock` of `pki/self-signed/lock`. The server holds it exclusive
across each change of the store of the certificate that the node makes. A backup holds it shared
from the listing of that store to its last read, with the server running or stopped, so the
archive holds `current` and each generation that it names at one moment.

- `pki/` is opened once, under the descriptor of the state root, and each directory below it under
  its parent, with no link followed. The listing and each read of `pki/` go through those
  descriptors, so a link swapped in at any level after the open sends no read elsewhere.
- In the store, the listing opens each directory and each file as it finds it, checks that the
  open one is the entry of its `stat`, and holds it open to the end of the copy, so no inode goes
  to another file meanwhile. Each read is of the file that the listing opened. At the end of the
  copy, a lock, `pki/`, the store, a directory or a file whose name no longer names what the
  listing opened refuses the backup, which writes no archive. The name of the lock is checked
  again before each read.
- The archive leaves `lock` out, under any case of its name at the top of the store. A name in
  `pki/` that spells the store in another case is left out unless it is the store.
- Beside a running server a store with no `lock` is refused. With the lock of the state root no
  server runs, and the copy goes on without it.

The order is the owner lock where the backup takes it, then `prune.lock`, then this lock. No
deadlock comes of it: while it holds this lock, a backup takes no other lock and waits for
nothing but its own reads and seals. So each wait for it ends when the backup ends, whether the
waiter is a change of the server or, from task 18, a command whose revision changes the
certificate.

A change of the certificate waits while a backup holds the lock, and checks after its hold that
the name still names the file that it locked. Task 18 takes the lock before the publishing mutex of
`config::Live` and the slots of the listeners, so no wait for a backup happens under them
(ADR-370). The bind half of a preflight waits at most 30 seconds in all, for the open of the store
and its write together, and the renewal task at most 30 seconds at each run. A wait past it is
"the store is busy": the revision is refused, or the task tries again a minute later. The commit of a revision only tries the lock under the slots, and leaves what
it cannot commit to the renewal task, which takes the lock first.

### A backup copies the ACME store in tries

Task 16b of `11-console-parity/07-web-service.md` (review BL-Y-003, the plan pass AB-P, Zeus
decision 813). The ACME store has no lock that a backup could share. Before 16b a backup listed
`pki/acme/` and then read each file by its name, so a renewal between the two could leave an
archive whose `current` named a certificate that the archive did not hold, and its restore served
no certificate.

What a backup promises is narrow: each file that the archive holds is the published file that its
name named when the backup read it, and `current` names a certificate directory whose three files
the archive holds. Both hold against the writer of the server alone, `acme::Store` (decision 817,
review AB-X-102). It writes each file through a temporary file, a sync and a rename
(`config::atomic::write_bytes`), writes a new certificate whole before the rename of `current`
names it, prunes only after that rename, and never renames a directory of the store. Something
else that renames a directory of the store aside, puts another in its place while the backup
reads, and puts the first back before the check goes unseen; only the server writes `pki/`. Nor is
the promise the whole store at one moment: a file that the writer adds while the copy runs can be
missing, as from a backup a moment sooner.

- Each try opens `pki/acme/` under the descriptor of `pki/`, and each directory and file below it
  under its parent, with no link followed, holds each open, and reads each file through its
  descriptor. A temporary file of a write, `.<name>.<process>.<count>.tmp`, is never carried: the
  writer writes it in place, and only its rename publishes it.
- After the reads, the try holds where the store, each directory and each file are still what
  their names name, and each file has the size and the times that it had at its open. A name that
  is gone, a name that names another entry, and an entry whose kind changed between its `stat` and
  its open are changes, and the next try starts after a pause of 50 to 400 ms. Any other error, of
  an open, a read or a `stat` of the check, fails the backup at once (review AB-X-103).
- A try that holds is kept where `current` names a directory of `certificates/` with `chain.pem`,
  `key.pem` and `order.toml`, or where there is no `current`. `current` is read as
  `acme::Store::current` reads it, with every newline at its end taken off (review AB-X-104). A
  try that holds with `current` at anything else is tried again too.
- After the fifth try, a store that changed on each try refuses the backup, which writes no
  archive, and says so. Where a try held with `current` at no whole certificate, the last such try
  goes in as it is: the store stood so when that try read it, which the node may have mended
  since, and a server restored from it serves nothing from it until a new order works.
  `Backed::acme_unserved` names `current`, and `tadoru backup` says that the archive holds such a
  copy, not that the node does (reviews AB-A-102 and AB-Y-004).
- The listing of `pki/` decides which top directory is the store as it finds each entry: one whose
  name spells `acme` in some case and that `pki/acme` names then, with no link followed (review
  AB-X-101). So the exact name is the store, also where it appeared after the open of `pki/`, and
  a name in another case is the store on a volume that ignores case alone. The store goes in once,
  as `pki/acme`; another directory that spells it in another case is walked with the rest of
  `pki/`. A link at `pki/acme` from the start is skipped as every link is, and the store replaced by
  another directory or a link while the copy runs is a change.
- The identity of `pki/` under the state root is checked at the end, also where the store of the
  certificate that the node makes is missing (review AB-P-003), and a `pki/` that moved has a
  refusal of its own (review AB-A-101).

The copy takes no lock, so it adds no lock order. It runs before the hold of the lock of the
certificate that the node makes, so no pause between its tries falls under that lock. Its cost is a
copy of the store in memory and a descriptor for each of its files per try, a few files for each
certificate.

### Encryption

XChaCha20-Poly1305, with per-file nonces, and the manifest records which files are encrypted so a
restore does not have to guess.

The keys come from one run of Argon2id (version 0x13) over the passphrase and the ASCII of the
hexadecimal salt: 64 MiB, 3 passes, 1 lane and 32 bytes out, which `encryption.keys` records. The
cost is for an attack on a stolen archive, not for a login: 113 ms on one server core, and an
estimated 0.5 to 3 seconds on a small board. HKDF-SHA256, with an empty salt, splits the output into
two keys of 32 bytes, by the labels `tadoru backup v2 seal` and `tadoru backup v2 mac`. The first
seals the secrets. The second is the key of an HMAC-SHA256 over the bytes of `manifest.json`, which
goes into the next entry, `manifest.mac`, as 64 lowercase hexadecimal digits. Since the manifest holds
the blake3 of each file, the MAC covers every file that the archive lists, sealed or plain. A backup
with a passphrase writes both also where it seals nothing.

A restore reads the head of an archive, the manifest first and then the entry after it, within a
bound of its decompressed bytes, before `tar` reads anything else. A manifest with `keys` and no
MAC after it, or a MAC with no `keys`, is refused. With a passphrase, it checks the names and the
settings, up to the cost that this build writes, so a crafted archive cannot make it run a dearer
one. It then runs Argon2id once and checks the MAC in constant time, before the staging directory
is made. A wrong passphrase and a changed archive get one refusal, because a changed salt or
setting looks like a wrong passphrase.

An archive written before ADR-380 has no `keys`: its key is the output of Argon2id at the frozen
settings of 19,456 KiB, 2 passes and 1 lane, and it has no MAC. With a passphrase, a restore refuses
it, and an archive written without a passphrase, before it unpacks anything, unless the operator
passes `--without-mac`. The refusal names the three causes. Somebody who drops the MAC of a new archive drops its sealed files with it, since
the old key does not open them. They can then add a plain `auth.sqlite`, which is why the default
refuses. `--without-mac` never passes a MAC that is there. Without a passphrase a restore checks no
MAC, as it never did, and it says so.

The MAC authenticates the bytes of the manifest and, through the size and the checksum of each
entry, the content of each listed file as the archive unpacks. A restore checks the size of a staged
file before it reads it for its checksum, and refuses an entry of a kind that no backup writes, such
as a sparse file, before `tar` writes it. A sparse entry stores a few bytes, which the bound of the
unpack counts, and unpacks to as many as its header says (review AM-X-001). A backup writes plain
files alone, so a symbolic link and a hard link are refused there too: a hard link in place of one of
two equal listed files passes their sizes and checksums, and a link that a later entry overwrites
leaves no trace for the walk after the unpack (review AM-Y-001). The framing is outside
the MAC: the order of the files after the head, the end of the `tar` stream, and an earlier entry
under a listed name that a later one overwrites. A file cut short fails its size.

The output of Argon2id and the two keys of the split are wiped when they drop, and so is the copy of
the key that the cipher holds, with the `zeroize` feature of `chacha20poly1305`. The key of the MAC
lives in a `ring::hmac::Key`, which ring gives no way to wipe.

The file's path is the associated data, so a ciphertext moved to another name inside
the archive does not open. Without it, an attacker exchanges two encrypted files,
fixes the checksums, and a restore puts each key where the other one belongs. Found
by review.

Everything the storage layout marks as secret is encrypted, not only `secrets/`: the
node key and the ACME material are keys as much as a zone signing key is. The setup
token is left out of the archive altogether. It lasts a day and it is spent once,
and a restored server with nobody who can log in writes a fresh one.
The storage layout marks `auth.sqlite` as a secret, so a passphrase encrypts it too.
Without one it still travels, in the clear. What it holds is password verifiers and
token hashes rather than keys, and a backup nobody can take is a backup nobody has.
Review was right that the layout and the first version of this file disagreed.

## Tasks

- [x] A backup beside a running server, which needed no gate (ADR-027). It takes the
      lock where that is free, carries the revisions that verify where it is not, and says
      how many. A revision goes in whole or not at all, measured against the record. The
      count comes from the archive rather than from the list it asked for. Beside a server it opens the store as
      a reader, so it does not sweep the staging directory of a change that server is
      writing. `tadoru/tests/online_config.rs` backs up a running server, restores the
      archive, starts on it, and runs a change and queries beside a backup.
- [x] The quiesce, which is the state root's own lock rather than a gate of its
      own. The section above says why, and what it costs.
- [x] `tadoru backup [--output] [--include-telemetry] [--passphrase-file]`.
- [x] Copy the active generation and the configuration files. Zone masters and
      journals arrive with the zone engine in phase 09. The walk that copies a
      directory takes them without a change once they exist.
      `09-authoritative-zones/05-dynamic-updates.md` adds one rule: the backup copies `control.sqlite`
      first, then the generation, then the journals. A journal only grows, so the ledger never names a
      transaction that the copied journal lacks. Steps 2 and 3 above run in the other order today.
- [x] SQLite online backup for `control` and `auth`. `telemetry` goes in on request,
      and `leases` joins the list with the engine that writes it in phase 15.
- [x] Encrypt the secrets with a passphrase, argon2id and XChaCha20-Poly1305. A
      state root with secrets and no passphrase is refused rather than written in
      the clear. There are no secrets until phase 07, and the path is built and
      tested with one.
- [x] The manifest, first in the archive, with a checksum per file. blake3 rather
      than SHA-256, because a backup reaches gigabytes.
- [x] `tadoru restore <archive>`: stage, verify, refuse a newer version, activate.
- [x] A restore becomes a new revision in the history, by adopting the restored
      configuration files.
- [x] A restore removes the directories that it owns and that the archive does not carry: in the
      generation store, and in each secret directory that the archive carries and opens. It goes
      deepest first, and the preview names them after the files. It removes relative to the
      directories it opened, with no link followed, and it flushes each directory that stays at
      each run. An entry that is neither a file nor a directory, in a directory that would go,
      refuses the restore before its mark and before anything is removed. So a restore of an older
      archive over a state root with later generations records itself as the revision after the
      archive's last, and the same archive finishes a restore that stopped. Review of the records
      version found the directories left empty, and review of the fix found the removal by path,
      the flush that a crash could lose, and the stop after the sweep.
- [x] The restore writes the restored files relative to the state root it opened too. Each
      directory on the way to a file is made or found from the one above with no link followed,
      gets the mode of the layout before it is opened, and the file is created, flushed and
      renamed relative to it. The mode of a file follows its path, and an archive whose manifest
      marks a secret as plain is refused. The path is checked before the sweep, because the checks
      before it read the state root by the path, and after the last file, because the databases
      open by the path (review of the fix of the sweep, RRC1-001, RW1-004, RW1-006).
- [x] A restore that runs as root refuses a state root that another user owns, before it makes a
      root or takes the lock, because the files it writes would be root's (decided by the
      maintainer on 2026-10-20, RW1-003, RWC2-001).
- [x] Write, read and clear the mark of a restore relative to the state root it opened, with the
      mode of the layout whatever the umask, so the mark and the files it guards are always in one
      directory and a retry reads it (RWN1-01, RWC2-002).
- [x] Say what will be replaced, and require `--yes`.
- [x] Mark the state root while a restore is replacing files, and refuse a start
      that finds the mark. A mixture of two installations starts and looks like a
      working server, so saying it can happen is not enough.
- [x] The mark names its archive, so a different one cannot finish the restore and
      clear it. A backup is refused while it is there, and the removals a restore
      makes are flushed before it is cleared.
- [x] `tadoru accounts` takes no lock, so it can write `auth.sqlite` while a restore puts a new
      one in its place, and the change of a password or a role is lost without a word. The account
      commands and the restore take one lock while the database is replaced. Review of the backup
      of journals found it. Test: an account change during a restore is refused or kept. Built as
      ADR-176: `auth.lock`, shared for each account command and exclusive for a restore from its
      claim to its end, behind the gate `auth.gate`, which a restore holds from before it waits. The plan pass found two older defects, fixed with it: a start reads the
      mark again under its claim, and a run without the passphrase cannot finish a run with it.
      Tests in `tadoru/src/cli/tests/restore_accounts.rs`.
- [ ] Refuse to restore onto a cluster node without a new epoch. There is no
      cluster and no epoch until phase 14. The rule belongs here once there is
      something to enforce it against.
- [x] The passphrase comes from a file, not from an argument: an argument is in the
      process list and in the shell's history.
- [x] With a passphrase, a MAC over the manifest from a key that HKDF splits out of Argon2id at
      64 MiB and 3 passes, with the settings in the manifest, checked before anything is unpacked.
      An archive with no MAC needs `--without-mac`, and an entry that the manifest does not list is
      refused (ADR-380, audit SEC-2).

## Testing

- **A round trip.** Configure a server, back up, wipe both roots, restore, and
  assert the configuration and the audit history are as they were. This is the
  phase's exit criterion. The zones join it in phase 09.
- **A damaged archive is refused**, naming the file whose checksum failed, and
  nothing is activated.
- **A newer version is refused**, naming both versions. The same version and an
  older one are accepted.
- **Restoring without the passphrase** restores the configuration and says how
  many secrets stayed in the archive. A secret that nothing opened is not written
  back as ciphertext. Ciphertext in that place looks like a key and is not one.
- **A wrong passphrase is refused** before anything is put in place, and for an archive with a
  MAC before any entry past the head is read.
- **A changed file and its checksum are refused** with the passphrase, plain or sealed, by the
  MAC. So is each changed byte of the manifest or of the MAC.
- **The settings of the archive are the ones read back**, and a setting past the cost that this
  build writes is refused with no run of Argon2id.
- **An archive of b924d293d**, a fixture that the build before ADR-380 wrote, is refused with its
  passphrase and restores with `--without-mac`, through a stop and a run again.
- **An entry that the manifest does not list is refused**, and so is a head of another shape.
- **A state root with secrets and no passphrase is refused**, rather than written
  into an archive in the clear.
- **The secret is not in the archive in the clear**, checked against the archive's
  own bytes.
- **Without `--yes`, nothing is replaced.** The files it replaces are listed
  instead. A preview may make the roots, its claim on the state root, `auth.gate` and
  `auth.lock` where they are missing, and writes nothing else (ADR-176).
- **The query log is left out unless it is asked for.**
- **The restore is a revision**, recorded under an identifier that starts with
  `restore:`. The first version called `adopt`. That does nothing while a
  generation is current, so a restore left no trace of itself. Found by review.
- **A manifest path that escapes the roots is refused**, and so is one that names a
  path twice.
- **Two secrets with the same file name stay apart**, rather than both becoming the
  last of them.
- **A ciphertext moved to another name does not open.**
- **A restore removes what the archive does not carry**, in the directories it owns.
- **A restore leaves `bootstrap.toml` alone**, and leaves a file outside the roots alone
  when a link inside a root points at it.
- **The archive is readable by its owner and by nobody else.**
- **A restored database leaves no old write-ahead log behind.**
- **A restored secret is readable by its owner and by nobody else.**
- **A finished restore leaves no mark**, and a dry run leaves none either. A mark
  left behind is a server that will not start.
- **The mark is not in the archive**, because it describes this machine's unfinished
  restore and not the installation being carried.
- **A different archive cannot clear the mark**, and the refusal says to finish the
  first restore.
- **A backup is refused while the mark is there**, rather than archiving a mixture.
- **An archive with no configuration in it is refused before anything is replaced.**
  There would be nothing to adopt afterwards, and the mark would stay: a state root
  nothing can start.
- **An archive whose generation files disagree with each other is refused too.** A group
  in `clients.toml` that names a source `blocking.toml` does not define passes every
  per-file check. The first version of the preflight ran only those. Such an archive
  replaced the state root and then failed at the adoption. The mark stayed behind.
  Found by review.
- **A backup is refused while the running generation does not match its record**, and
  the message names the rollback that puts it right.
- **A prerelease suffix is not a version.** `0.2.0-alpha` and `0.2.0` are the same
  release to the check that refuses a newer archive.

- **Queries are answered throughout a backup.** Ask before, during and after, and every
  question must come back answered. The query path reads a snapshot in memory, so a
  backup has nothing to take from it.
- **A change lands while a backup runs**, and the archive is one a restore accepts. The
  store is filled past the retention count first, so every change in the test prunes.
  The changes keep going for as long as the backup runs. A refusal is an allowed outcome,
  and it has to say to run it again and leave no archive behind. Both of these tests
  waited for the online backup, and both are in `tadoru/tests/online_config.rs` now.
- **A generation that is not what was recorded is not carried.** A recorded file missing,
  a file that arrived, and the directory gone. The timing is between the copy and the
  server, so this is a test of the rule rather than of the race.
- **The count is the archive's.** Ask for a revision that is not on disk and assert the
  archive says it carries the rest.

## References

- `00-project/05-storage-layout.md` - what is worth backing up and what is
  rebuildable.
- `08-state-stores.md` - the databases and their writers.
- `03-generations.md` - what a restore becomes.
- [SQLite online backup](https://www.sqlite.org/backup.html) - why a file copy
  is not this.
- [RFC 9106](https://datatracker.ietf.org/doc/html/rfc9106) - Argon2, the key function of an archive
  with a passphrase.
- [RFC 5869](https://datatracker.ietf.org/doc/html/rfc5869) - HKDF, which splits its output into the
  key that seals and the key of the MAC.
- [RFC 2104](https://datatracker.ietf.org/doc/html/rfc2104) - HMAC, the MAC over the manifest.
