# Backup and Restore

## What

`ariadne backup` writes one archive holding the active configuration generation,
the zone files and their journals, the three databases worth keeping, the
secrets, and a manifest with a checksum for each. `ariadne restore` unpacks into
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
| `leases.sqlite`                 | So a restored server does not re-allocate addresses |
| Secrets, encrypted              | Zone signing keys, the node key, ACME material |
| The manifest                    | Checksums, the revision, the version          |

Excluded, because they rebuild themselves: the cache snapshot, compiled
blocklists, signed zone output, secondary zone data, and telemetry. Telemetry is
included on request, since it is the one an operator sometimes wants and never
needs.

### The order, and why

1. **Quiesce** the config, zone journal, control, auth and lease writers. Each
   stops taking new work and finishes what it has.
2. **Copy** the active generation and the zone masters and journals.
3. **Back up** `control`, `auth` and `leases` through SQLite's online backup
   interface, not by copying the file.
4. **Copy** the secrets, encrypted into the archive.
5. **Write** the manifest: a checksum per file, the revision, and the version
   that wrote it.
6. **Resume** the writers.

Step 3 is the one that matters. SQLite's backup interface produces a consistent
database from a live one; copying the file produces whatever the file happened
to be, which with write-ahead logging is a database missing its recent writes.

The quiesce in step 1 is short and it is not a lock on DNS. Queries keep being
answered throughout: nothing in the answer path writes any of this.

### A manifest is a file somebody can write

Every path in the manifest is checked before it is joined onto a root: relative, no
`..`, no root, nothing empty, and no name twice. The archive's own entries go
through `tar`, which checks its own names. The manifest is a **second** mapping from
a name to a place on disk, and it does not. Review found a crafted manifest writing
outside both roots, and it was the worst defect in this file.

The checksums protect an archive against damage rather than against an attacker.
Somebody who can rewrite an archive can rewrite the manifest with it, and the
secrets are the only part that carries its own authentication. That is stated here
rather than implied: an archive is kept somewhere the operator controls.

### Secrets are encrypted in the archive

A backup travels: to another machine, to an object store, into somebody's home
directory. The secrets in it are zone signing keys and the node identity, and an
archive holding those in the clear is a way to lose them by ordinary
carelessness rather than by attack.

The passphrase is given at backup time and is not stored. A backup whose
passphrase is lost is a backup of the configuration and not of the secrets,
which is stated plainly rather than discovered at restore time.

### Restore stages, validates, then activates

Unpack into a staging directory under the state root. Check every checksum. Then check that the staged files are ones this
server can **run** on. The configuration files go through the same reader the write
path uses. Each database is opened, which runs its migrations and refuses a schema
from a newer build. Intact is not the same as usable: an archive that passes its
checksums and holds a configuration this build cannot read replaces a working
installation with one that will not start. Found by review.
Check the version: a backup from a newer server is refused, for the reason a
newer schema is refused in `08-state-stores.md`.

The sealed credentials database is the exception, and it has to be. `auth.sqlite`
encrypted with a passphrase, restored without one, stays ciphertext on disk and the
restore leaves it alone. So the usability check skips a sealed `auth.sqlite`. Opening
ciphertext as a database says it is not a database, and that refused a restore that was
going to work.

A configuration file is always checked, sealed or not. A backup this server writes
never encrypts one. So a sealed configuration file means a damaged or a crafted
archive. Reading its ciphertext fails to parse, and that refusal is the one we want.

Only then move it into place, as a new generation with the restored content, so
the restore is itself a revision in the history rather than an event outside it.

A restore never merges. It replaces: a file the archive does not carry is removed
from the directories the archive owns, which are the config root and the generation
store. `owner.sqlite` is left alone, because it is the lock the restore is holding,
and so is anything the server rebuilds for itself.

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

It says exactly what it is about to replace before it does, and `--yes` is what
turns the saying into the doing.

### Restoring onto a cluster node needs a new epoch

Phase 12 territory, and the rule belongs here because this is where it is
enforced: a restored node carries an old view of the cluster, and rejoining as
though nothing happened lets a stale node act as primary. The restore therefore
requires a new cluster epoch, which fences the old one.

## Design

Crate: the `ariadne` binary, with a `backup` module in `state` for the database
half.

```rust
pub struct Manifest {
    pub version: String,
    pub revision: u64,
    pub created: i64,
    /// How the secrets were encrypted, when there were any.
    pub encryption: Option<Encryption>,
    pub entries: Vec<Entry>,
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

### The quiesce is the state root's own lock

The plan was a `RwLock` that every writer takes for reading and the backup takes
for writing. The lock order was the gate, then the config manager's mutex, then any
SQLite transaction.

What was built is simpler, because the lock it needed already existed. `ariadne
backup` and `ariadne restore` take the state root's owner lock (`06-config-cli.md`),
which one process holds for its whole life. So a backup does not run while the
server does, and there is nothing to hold still. The config write path is not
running at all. Each database is copied through SQLite's own backup interface, which
is consistent against a live database anyway.

That removes the gate, the third lock and the lock order with it. What is left is
the order the rest of this phase already has: the owner lock, then the manager's
mutex, then a SQLite transaction. A deadlock between a backup and a command cannot
happen, because the two cannot both be running.

The cost is real and it is stated here rather than discovered: a backup needs the
server stopped. The gate was for an online backup, taken while
the server answers queries. It arrives with whatever needs it. The exit criterion of
this phase is a round trip, and a round trip does not need one.

### Encryption

XChaCha20-Poly1305 with a key derived from the passphrase by argon2id, the same
parameters as `10-auth-tokens.md`. Per-file nonces, and the manifest records
which files are encrypted so a restore does not have to guess.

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

- [x] The quiesce, which is the state root's own lock rather than a gate of its
      own. The section above says why, and what it costs.
- [x] `ariadne backup [--output] [--include-telemetry] [--passphrase-file]`.
- [x] Copy the active generation and the configuration files. Zone masters and
      journals arrive with the zone engine in phase 09. The walk that copies a
      directory takes them without a change once they exist.
- [x] SQLite online backup for `control`, `auth` and `leases`, and for `telemetry`
      when it is asked for.
- [x] Encrypt the secrets with a passphrase, argon2id and XChaCha20-Poly1305. A
      state root with secrets and no passphrase is refused rather than written in
      the clear. There are no secrets until phase 07, and the path is built and
      tested with one.
- [x] The manifest, first in the archive, with a checksum per file. blake3 rather
      than SHA-256, because a backup reaches gigabytes.
- [x] `ariadne restore <archive>`: stage, verify, refuse a newer version, activate.
- [x] A restore becomes a new revision in the history, by adopting the restored
      configuration files.
- [x] Say what will be replaced, and require `--yes`.
- [ ] Refuse to restore onto a cluster node without a new epoch. There is no
      cluster and no epoch until phase 12. The rule belongs here once there is
      something to enforce it against.
- [x] The passphrase comes from a file, not from an argument: an argument is in the
      process list and in the shell's history.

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
- **A wrong passphrase is refused** before anything is put in place.
- **A state root with secrets and no passphrase is refused**, rather than written
  into an archive in the clear.
- **The secret is not in the archive in the clear**, checked against the archive's
  own bytes.
- **Without `--yes`, nothing is written.** The files it replaces are listed
  instead.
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
- **A restored database leaves no old write-ahead log behind.**
- **A restored secret is readable by its owner and by nobody else.**
- **A prerelease suffix is not a version.** `0.2.0-alpha` and `0.2.0` are the same
  release to the check that refuses a newer archive.

Two tests wait for the online backup the section above describes: queries being
answered throughout, and a backup running alongside a configuration change. Neither
can happen while a backup needs the server stopped.

## References

- `00-project/05-storage-layout.md` - what is worth backing up and what is
  rebuildable.
- `08-state-stores.md` - the databases and their writers.
- `03-generations.md` - what a restore becomes.
- [SQLite online backup](https://www.sqlite.org/backup.html) - why a file copy
  is not this.
