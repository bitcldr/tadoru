# The File Watcher

## What

Notice when somebody edits a config file with an editor over SSH, and turn that
edit into a command with origin `filesystem`. The change is then validated,
applied and audited exactly like one that arrived through the API.

## Why

The promise is that these are text files you edit. A server that only reads them
at startup breaks that promise quietly: the edit looks like it worked, and the
server keeps serving what it read hours ago.

The alternative promise, that you must restart after editing, is worse for a DNS
server than for most things. Restarting drops the cache, so every client on the
network pays for a change to one setting.

## Spec

No RFC. ADR-014 decides that a hand edit is a command; these rules are what it
takes to detect one reliably.

### An event is a hint, and the content is the truth

Editors do not write files the way a program does. `vim` writes a temporary file
and renames it. Some editors truncate and rewrite in place, which means a reader
arriving in the middle sees a file that is shorter than it will be. Some write
twice. Network filesystems reorder.

So an event never carries a decision. It means "look at this file again", and
what decides is the hash of what is there when we look.

That rule removes a whole family of bugs at once, including the worst one: a
partially written file that happens to parse as valid TOML. Hashing does not
prevent reading it halfway, which is what the debounce is for, but it does mean
the same content is never applied twice and unchanged files are never touched.

### Debounce, then read

Wait for the file to stop changing before reading it: a short quiet period after
the last event for that path, 200 milliseconds to start with. An editor's
several writes become one read.

### What the hash cannot prove, said plainly

A hash proves two reads saw the same bytes. It does not prove those bytes are
the whole file, and review was right to push on this: an editor that truncates
and rewrites in place can leave a file that is valid TOML, stable for 200
milliseconds, and half of what the person meant.

Nothing detects that from the outside. So the plan does not claim to, and it
does two things instead.

An editor that writes beside the file and renames over it is safe, because a
rename is atomic and no reader sees a partial file. `vim`, `sed -i` and every
careful tool do this, and it is what the documentation tells people to use.

For everything else, the damage is bounded rather than prevented: the file still
has to parse and validate, the previous generation keeps serving when it does
not, and the operator's next save is another command. A half-written file that
happens to be valid is applied, and the fix is to save again.

This is the honest version. The first draft said hashing removed "a whole family
of bugs at once, including the worst one", which overstated what a hash can do.

### Renames are the common case, not the exception

`vim`, `sed -i`, and every careful program write beside the file and rename over
it. The watcher therefore watches the **directory**, not the file: watching a
file follows the old inode, and after the first save the watch is on a file
nobody will write again.

### The projection is the other half of this

`03-generations.md` writes the running generation back into the config root, and
without it this watcher would undo every change made through the API: the API
changes a generation, the config root keeps the older text, and the watcher
reads that as an edit and turns it into a command.

So the two share one rule, and it is in that file: a file that differs from the
running generation is an edit when it matches neither the generation nor what
this server believed was there, and a stale copy when it matches what the server
believed. The watcher imports an edit and re-projects a stale copy.

What the server believed is a hash per file, in `projected.toml` under the state
root, written as each file lands. That record is what a failed projection needs,
and a revision number could not be it: a projection is per file, so half of one
describes neither what is on disk nor what should be.

It also settles two cases this watcher meets directly. A path that is recorded
and now absent is a deletion somebody made, so a file removed while the server
was stopped is a change to import rather than a write to redo. And a record that
is missing or unreadable makes every file look like an edit, which hands all of
them to this watcher rather than writing over them.

### Periodic reconcile

Every 30 seconds, hash every config file and compare with what the running
generation says. Any difference becomes a command, exactly as an event would.

This is not belt and braces. It is the only thing that catches an edit made
while the server was stopped, an event dropped by a full queue, and a filesystem
that does not deliver events at all, which is most network filesystems.

### A damaged file is refused, and the old one keeps running

The file is not replaced, not repaired, and not ignored. The command is refused,
the audit log gets the reason, `/health` shows it, and the previous generation
keeps serving. The operator's next save is another command.

This is `01-storage-roots.md`'s rule about damaged files, arriving from the
other direction: at startup a damaged file is refused, and at runtime a damaged
edit is refused too.

### An edit racing a program's write loses, and the log says so

The API and the command-line interface hold the config manager's lock while they
write. An editor holds nothing. So a person who saves at the moment the API
writes has their save overwritten by the projection that follows activation.

ADR-014 already says this race loses data, and the first draft of
`02-config-files.md` claimed program and human edits "survive each other", which
review correctly called false. They survive each other's **content**, because
`toml_edit` keeps comments and layout; they do not survive each other's timing.

What the plan does about it: the projection writes only files whose hash differs
from what it is replacing, and an overwritten edit leaves a copy in the runtime
directory with a line in the log saying where. Somebody who lost a save can get
it back.

The conflict-free path remains `ariadne config edit` (`06-config-cli.md`), which
takes the lock.

### What is not watched

The state root. Nothing in it is a person's to edit, and watching it would
invite the idea that editing it is supported.

## Design

Crate: `config`. The watcher is a task, and it holds nothing but a channel to
the config manager.

```rust
pub struct Watcher {
    manager: Arc<ConfigManager>,
    /// The hash of every file as of the running generation, so an event about a
    /// file that did not change costs one hash and no command.
    known: HashMap<ConfigFile, Hash>,
}
```

`notify` provides the events. Its platform backends differ in what they report,
which is another reason the design leans on hashing and reconciling rather than
on interpreting event kinds.

### The order inside one wake-up

1. Take every path with an event since the last wake-up.
2. Wait for the quiet period.
3. Hash each one. Drop the ones whose hash matches `known`.
4. Send one `ReplaceFile` command per file that changed.
5. Update `known` from the outcome, not from what was read.

Step 5 matters. Updating from what was read would record a hash the server is
not running, so a refused edit would look applied and the next reconcile would
not retry it.

### One command per file, not one per batch

Two files edited together become two commands and two revisions. A batch would
be one revision, which sounds better and is worse: the two edits arrive at
whatever moment the editor finished, so a batch boundary is an accident of
timing, and a failure in one file would reject the other.

## Tasks

- [ ] `notify` watcher on the config directory, recursive for `zones/`.
- [ ] Debounce per path, 200 milliseconds after the last event.
- [ ] Hash on read; compare with `projected.toml`, the record of what this
      server last wrote into the config root. Where they differ, the rule in
      `03-generations.md` decides whether to import the file as an edit or write
      over it as a stale copy.
- [ ] Record an imported edit in `projected.toml` as this server's own, so the
      next projection does not read the text it replaced as a fresh save.
- [ ] Run the reconcile before startup writes any missing config file back, so a
      standard file deleted while the server was stopped arrives here as a
      deletion instead of being recreated first.
- [ ] One `ReplaceFile` command per changed file, origin `Filesystem`.
- [ ] Update the known hashes from the command's outcome.
- [ ] Reconcile every 30 seconds, and once at startup.
- [ ] Handle a watch that dies: log it, and fall back to reconcile alone.
- [ ] Ignore editor droppings: `*.swp`, `*~`, `.#*`, and anything beginning with
      a dot.
- [ ] Do not watch the state root.
- [x] Keep a copy of any edit the projection overwrites, and log where it is.
      An edit is one whose content matches neither the generation being written
      nor the one before it: a file that matches the previous generation is
      something this server wrote, and keeping a copy of that on every command
      would fill the directory with nothing.

## Testing

- **An edit is picked up.** Write a file, wait, and assert a new revision with
  origin `filesystem`.
- **A rename is picked up**, which is what an editor does. Write beside and
  rename over.
- **An unchanged rewrite makes no revision.** Write the same content again and
  assert nothing happened.
- **A damaged edit is refused and the old configuration keeps serving.** Assert
  the answer to a query is still the old one.
- **A truncated file caught mid-write settles.** Write half, wait past the
  debounce, write the rest, and assert exactly one revision with the full
  content.
- **An edit while stopped is caught by the reconcile.** Change the file with the
  watcher not running, start, and assert the revision appears.
- **Editor droppings are ignored.** Create `server.toml.swp` and assert nothing
  happened.
- **An edit overwritten by a projection is recoverable.** Save while the API
  writes, and assert the copy exists and the log names it.
- All of it with a temporary directory per test, since these tests are about the
  filesystem and share nothing else.

## References

- ADR-014 (hand edits are commands) in `00-project/02-decisions.md`.
- `04-command-write-path.md` - what an edit becomes.
- `01-storage-roots.md` - the rule about damaged files, at startup.
- [notify](https://docs.rs/notify/) - the filesystem event crate.
