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
| `auth.sqlite`                   | Credentials, so a restore does not lock you out |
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

### Secrets are encrypted in the archive

A backup travels: to another machine, to an object store, into somebody's home
directory. The secrets in it are zone signing keys and the node identity, and an
archive holding those in the clear is a way to lose them by ordinary
carelessness rather than by attack.

The passphrase is given at backup time and is not stored. A backup whose
passphrase is lost is a backup of the configuration and not of the secrets,
which is stated plainly rather than discovered at restore time.

### Restore stages, validates, then activates

Unpack into a staging directory under the state root. Check every checksum.
Check the version: a backup from a newer server is refused, for the reason a
newer schema is refused in `08-state-stores.md`.

Only then move it into place, as a new generation with the restored content, so
the restore is itself a revision in the history rather than an event outside it.

A restore never merges. It replaces, and it says exactly what it is about to
replace before it does.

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
    pub created: Timestamp,
    pub entries: Vec<ManifestEntry>,
}

pub struct ManifestEntry {
    pub path: PathBuf,
    pub bytes: u64,
    pub blake3: [u8; 32],
    pub encrypted: bool,
}
```

The archive is a tar file, compressed, with the manifest first so a reader can
check what it is about to unpack before unpacking it.

### Quiescing is a shared gate, and there is one lock order

One `RwLock` that every writer takes for reading while it works, and the backup
takes for writing. That gives "wait for the writers to finish and hold them off"
without each writer needing to know that backups exist.

A gate plus the config manager's mutex plus SQLite's own locks is three things
to take, and review was right that nothing said in which order. So:

1. The quiesce gate.
2. The config manager's mutex.
3. Any SQLite transaction.

Always that order, never any other, and one rule that removes most of the
danger: **nothing waits while holding the manager mutex**. A command that needs
the gate takes it first or not at all.

The backup is the only thing that takes the gate for writing, and it takes
nothing else while waiting for it. That is what stops the obvious deadlock,
which is a backup holding the gate and waiting for the manager while a command
holds the manager and waits for the gate.

### Encryption

XChaCha20-Poly1305 with a key derived from the passphrase by argon2id, the same
parameters as `10-auth-tokens.md`. Per-file nonces, and the manifest records
which files are encrypted so a restore does not have to guess.

## Tasks

- [ ] The quiesce gate, taken by the config, zone, control, auth and lease
      writers.
- [ ] The lock order above, and a debug assertion that nothing waits while
      holding the manager mutex.
- [ ] `ariadne backup [--output] [--include-telemetry]`.
- [ ] Copy the active generation, zone masters and journals.
- [ ] SQLite online backup for `control`, `auth` and `leases`.
- [ ] Encrypt the secrets with a passphrase, argon2id and XChaCha20-Poly1305.
- [ ] The manifest, first in the archive, with a checksum per file.
- [ ] `ariadne restore <archive>`: stage, verify, refuse a newer version,
      activate.
- [ ] A restore becomes a new revision in the history.
- [ ] Say what will be replaced, and require confirmation.
- [ ] Refuse to restore onto a cluster node without a new epoch.

## Testing

- **A round trip.** Configure a server, back up, wipe the state root, restore,
  and assert the configuration, the zones and the audit history are all as they
  were. This is the phase's exit criterion.
- **A backup taken under load is consistent.** Write to `leases` throughout, and
  assert the restored database opens and its last row is a real one.
- **A damaged archive is refused**, naming the file whose checksum failed, and
  nothing is activated.
- **A newer version is refused**, naming both versions.
- **Restoring without the passphrase** restores the configuration and says the
  secrets were skipped.
- **The restore is in the audit log** as a revision, with its origin.
- **Queries keep being answered during a backup**, which is what the quiesce
  must not break.
- **A backup during a configuration change does not deadlock.** Run a loop of
  commands and a loop of backups together, and assert both make progress.

## References

- `00-project/05-storage-layout.md` - what is worth backing up and what is
  rebuildable.
- `08-state-stores.md` - the databases and their writers.
- `03-generations.md` - what a restore becomes.
- [SQLite online backup](https://www.sqlite.org/backup.html) - why a file copy
  is not this.
