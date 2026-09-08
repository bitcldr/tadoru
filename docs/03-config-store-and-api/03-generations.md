# Configuration Generations

## What

Every change to the configuration becomes a numbered, durable generation: a
directory holding the whole file set, written and flushed before anything points
at it, activated by moving one pointer. The running server reads the generation
the pointer names. Going back to a previous configuration is moving the pointer
back.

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
    /// Where each zone's journal stood when this generation was made.
    pub journals: Vec<JournalMark>,
    /// Files the parent had and this one does not.
    pub deletions: Vec<PathBuf>,
}

pub struct FileEntry {
    pub path: PathBuf,
    pub bytes: u64,
    pub blake3: [u8; 32],
    /// Local files travel with the node; shared files travel with the cluster.
    pub scope: Scope,
}
```

The manifest carries a hash per file. Without it a generation that was truncated
by a full disk looks exactly like a generation that is fine, and the server
would activate it.

`deletions` exists because a generation is the whole set: removing a zone has to
be expressible, and an absent file is otherwise indistinguishable from a file
that failed to copy.

### A generation holds both scopes, and only one of them travels

`02-config-files.md` splits the files into local and shared, and the split is
the cluster replication boundary. A generation holding only shared files cannot
describe what this node is running, and a generation that travelled whole would
carry `node.toml` to another node and tell it to listen on this node's
addresses.

So a generation holds both and every file carries its scope. What is running
here is the whole directory. What phase 12 replicates is the shared subset, and
the receiving node combines it with its own local files to make a generation of
its own.

Review caught this: the first version said "every config file" and said nothing
about scope, which would have replicated a node's listeners to its peers.

### Zone journals are marked, not copied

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
   first, and `fsync` each file.
2. **Validate.** Parse and validate every file, and check the whole set for
   agreement: a client group naming a blocklist that is not there is valid TOML
   and an invalid configuration.
3. **Flip.** Write the pointer atomically: a temporary file, `fsync`, rename,
   then `fsync` the directory.
4. **Publish.** Build the runtime snapshot and publish it (`07-hot-reload.md`).

Validation comes before the flip because the flip is the point of no return for
this revision. Publishing comes after, because a snapshot that fails to build is
a bug in the server rather than a fault in the configuration, and the durable
record already says what the operator asked for.

Staging under a temporary name and renaming means an interrupted stage leaves a
directory nothing points at, which the next start deletes.

### The generation is the truth; the config root is a copy of it

Two directories hold the same files, and the plan has to say which one decides.
Review found it did not, and that the API, the watcher, first boot and the
running server each needed a different answer.

The answer is: the **active generation** is what the server runs. `CONFIG_ROOT`
is a projection of it, kept in step so that a person has something to read and
edit, and so that `01-storage-roots.md`'s promise about editable text files is
true.

Which gives one rule per direction:

- **Activating** a generation writes its files into `CONFIG_ROOT`, atomically,
  file by file, after the pointer moves. A crash there leaves the two out of
  step, and the reconcile in `05-file-watcher.md` notices and finishes it.
- **Editing** `CONFIG_ROOT` is a change to a copy. The watcher turns it into a
  command, and the command makes a generation, and activating that generation
  writes the file back. The round trip is what makes the edit real.

That is why the watcher compares against the running generation's manifest
rather than against what it read last: the manifest is the truth, and the file
is what somebody typed.

### The pointer is the only thing that decides

Nothing reads "the newest directory". A generation that was staged and never
activated must not become active because it happens to sort last, and after a
rollback the newest directory is deliberately not the running one.

### Rollback is a flip, not an undo

Rolling back writes a **new** revision whose content is a copy of an old one,
and points at that. The history stays append-only, so the audit log can say
"revision 9 restored the content of revision 6" instead of the number going
backwards and two different configurations sharing a revision number.

### What is kept

The last N generations, N defaulting to 10, and never the active one however
old. A generation is the whole file set, which is kilobytes; keeping ten is
nothing and keeping all of them is unbounded growth from a directory nobody
watches.

### Starting up

Read the pointer. Verify the generation it names against its manifest. If it is
missing or damaged, walk back the parent chain to the newest one that verifies,
activate that, and say loudly what happened.

If none verifies, the server starts on compiled-in defaults and says so. A DNS
server that will not answer because its configuration history is damaged has
turned a recoverable problem into an outage.

## Design

Crate: `config`.

```rust
pub struct Generations {
    root: PathBuf,
}

impl Generations {
    /// The active revision, or `None` on a first boot.
    pub fn current(&self) -> Option<u64>;

    /// Stage a file set, validate it, and return it unactivated.
    pub fn stage(&self, files: FileSet, parent: Option<u64>)
        -> Result<Staged, ConfigError>;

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

The number is not the directory's creation time and not a counter in a file:
both of those can go backwards after a restore.

### Hashing

BLAKE3 over the file contents, and the manifest holds the hash and the length.
The length is not redundant: a truncation that happens to collide is not the
worry, but a length is cheap to check first and it makes the common failure fast
to detect.

## Tasks

- [ ] `generations/` under the state root, created with the mode from
      `01-storage-roots.md`.
- [ ] `ConfigGeneration` and `FileEntry`, with the hash, the length and the
      scope per file.
- [ ] `JournalMark` per zone: the sequence number and the hash of the last
      transaction.
- [ ] Restoring a generation truncates each journal to its mark, through the
      zone engine, and refuses when a mark cannot be found.
- [ ] `stage`: write into a temporary directory, `fsync` each file, rename.
- [ ] Validate the whole set, including agreement between files, before the
      flip.
- [ ] `activate`: write the pointer atomically and `fsync` the directory.
- [ ] Project the activated generation into `CONFIG_ROOT`, file by file,
      atomically, after the pointer moves.
- [ ] `Staged` as its own type, consumed by `activate`.
- [ ] Revision numbers from `control.sqlite`, in the command's transaction.
- [ ] Rollback as a new revision copying an old one's content.
- [ ] Keep the last 10, never the active one, and delete the rest.
- [ ] Delete staged directories nothing points at, on startup.
- [ ] Startup: verify against the manifest, walk back the parent chain, and fall
      back to compiled-in defaults with a loud message.

## Testing

- **A stage that is interrupted leaves nothing running.** Stage, do not
  activate, restart, and assert the previous generation is still the active one
  and the staged directory is gone.
- **A damaged generation is not activated.** Flip a byte in a staged file and
  assert the manifest check catches it, naming the file.
- **The pointer decides, not the sort order.** Activate revision 5, stage 6 and
  do not activate it, restart, and assert 5 is running.
- **Rollback moves forward.** Roll back to 6 from 9 and assert the new revision
  is 10 with the content of 6, and that the audit says so.
- **Rollback puts the journal back too.** Apply dynamic updates after revision
  6, roll back to it, and assert the journal is truncated to its mark rather
  than replaying transactions the master never saw.
- **A generation names the scope of every file**, so the shared subset can be
  taken without a second list.
- **Retention keeps the active one.** Make 15 generations, activate an old one,
  and assert it survives the pruning.
- **A missing pointer is a first boot**, and a pointer naming a directory that
  is not there walks back the chain.
- **The config root follows the generation.** Activate, and assert the files on
  disk match the generation. Interrupt the projection, restart, and assert the
  reconcile finishes it.
- **All of it damaged** starts on defaults and says so, rather than refusing.
- The atomic pointer write, tested by a reader in another thread that must only
  ever see one of the two values.

## References

- ADR-013 (durable generations) and ADR-004 (the generation in the cache key) in
  `00-project/02-decisions.md`.
- `01-storage-roots.md` - the state root this writes into.
- `02-config-files.md` - what is validated.
- `04-command-write-path.md` - what causes a generation and what records it.
- `07-hot-reload.md` - what happens after the pointer moves.
