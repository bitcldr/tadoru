# The File Watcher

Tracked in [#22](https://github.com/bitcldr/tadoru/issues/22).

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

## What happens after the edit becomes a revision

An edit becomes a revision, and the revision is what the server runs from that
moment. `07-hot-reload.md` is the other half, and it is built: the generation is
published, the query path reads it on the next query, and the listeners are
reconciled. A restart is needed for two settings only, and that file names them.

So the promise here is kept end to end. The edit is validated, recorded, audited
and durable the moment it is saved. A broken one is refused with the previous
configuration still serving. A good one is answering queries a moment later.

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

The pass at startup is the exception, and it is one deliberately. The binary runs
it before it loads the configuration. An edit made while the server was stopped
is therefore a revision by the time anything reads the files. A write in flight
at that moment can be read halfway. The rest of it then arrives with the next
pass. If the projection writes over it first, the rest of it is a kept copy.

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

### The pass holds the writer's lock

Reading the config root, deciding what changed, and applying it happen under the
config manager's lock, in one step. Reading outside it let a command land in
between, so a projection could be read as somebody's edit and older text written
over a newer command. Review found it.

That is also why a file this server wrote and did not finish writing is put back
**by this pass** rather than left for the next command: the pass already holds
the lock, and noticing without acting left the config root out of step until
something else happened to run.

### Editor leavings are skipped before anything reads them

Emacs writes its lock as a symbolic link called `.#name`, and the reader refuses
a symbolic link anywhere in the config root. Refusing it before checking whether
the name is ignored stopped every pass for as long as a file was open in an
editor, which is exactly when passes matter. So the name is checked first.

The command path refuses a change that names such a file, through the same
function (`watcher::skipped`), so a command cannot write what the next pass would
not see (`04-command-write-path.md`).

### One unreadable thing stops the whole pass

Anything in the config root that is neither a plain file nor a directory refuses the pass. A
symbolic link, a socket, a pipe, a device. The pass then changes nothing and logs the refusal
with the path, every half minute, until somebody takes the file out. Review read that as a
stray file wedging the reconcile, and it is. It is also the answer this file wants.

The pass reads the config root as one set. Skipping what it cannot read means adopting a
partial view of a directory somebody is editing. A file dropped from a generation is a change
nobody asked for. The alternative to a loud refusal is a quiet one, and the manual says
what the message means.

One set does not mean one set in memory. The pass hashes each file of the config root as it
reads it, and holds one file at a time. It takes the digests of what is running from the
manifest that was recorded with the generation, and does not read the generation. So a pass
holds the digests of two sets, not their bytes, and the bound of a generation is not a bound on
the memory of a pass. A generation file that no longer matches its manifest is damaged, and
the section on damaged files says what happens to it.

Reading a file is one open rather than a look and then an open. `O_NOFOLLOW` refuses a name that
became a link between the two, which is ADR-030's rule for a `path` source applied here. The
kind, the size and the running total come from the descriptor for the same reason. `O_NONBLOCK` goes
with them. The kind is read after the open. So a name that became a pipe waits here for a
writer, while holding the one lock there is. Found by review, which named each of those three.

The walk holds each directory it reads by a descriptor, which is the shape of ADR-030's own walk
(`crates/config/src/walk.rs`). It opens the config root once, with `O_NOFOLLOW` on its last part.
Each directory below opens relative to the one above it, with `O_DIRECTORY` and `O_NOFOLLOW`, and
each file opens relative to its directory. So no path below the root resolves twice. The walk by
path that came before had two windows. A directory swapped for a link between the look and the
listing made the walk list the target of the link. A directory swapped between its listing and
the open of a file in it made the walk open the file outside. Review found the second, and the
plan pass found the first.

After the walk reads a directory, it looks at the name of the directory again. The name must
still name the directory that the walk holds. A directory that was moved, removed or replaced
while the walk read it stops the pass, as a link does. Without this look, a held directory renamed
in the middle gave its files under the old name. The listing above then gave them again under the
new name, which is a set that never stood on the disk. The walk by path stopped on most of those
because the next look by path failed, and this keeps that answer. The look also compares the
modification and change times of the directory with those it had when its listing began, so an
entry added, removed or renamed in it while the walk read it stops the pass as well. The look
proves only what it saw at that moment. It does not see a directory moved away and back, nor a
change within one tick of the clock of the file system.

The walk holds two descriptors for each directory that it lists, the directory and its listing,
and one more for the file it reads. The config root is at most four levels deep, so a walk holds
at most nine. A walk that meets `EMFILE` stops its pass with the path, and the next pass tries
again.

The limits of ADR-030 stay. A link above the root points the whole walk elsewhere. A hard link
reads its target. A mount under the root redirects the walk. And `O_NONBLOCK` keeps the open of a
pipe from waiting, but the open of a device node can still wait or act. The walk judges a file by
its descriptor after the open, so a device swapped in after the look opens before the walk
refuses it.

The window needs a writer inside the config root, which is the operator or this server. The
directories are `0750`, so in practice it is the account of the server or root. The race put a
file that the account of the server can read into a generation, and the secrets of the state root
are such files. A generation goes to backups and to every account that reads it.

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

It also settles a case this watcher meets directly. A path that is recorded and
now absent is a deletion somebody made, so a file removed while the server was
stopped is a change to import rather than a write to redo.

A record that is missing or unreadable settles nothing at all, and that is its
own state. The next section says what the pass does with it.

### A record that cannot be trusted stops the pass

The record tells a file somebody edited from a file this server wrote and did not
finish writing. Without it the two are the same bytes on disk with opposite
meanings, and the pass makes no commands at all.

The first version guessed, and it guessed "everything is somebody's edit". Review
found what that costs. An interrupted projection leaves the config root holding
the older text this server wrote. If the record is lost after that, the pass
imports the older text as an operator's save. The running configuration moves
backwards, the audit row says a person did it, and ten later revisions prune the
generation that held the newer text.

So a pass with no usable record does one of two things. If the config root holds
exactly what is running, nothing in it differs from what the server has, so
nothing in it is anybody's edit. The record is rebuilt from it and the pass
carries on, which is how a deleted state file heals. If the config root differs,
the pass judges nothing and writes an error saying so. It leaves the config root
and the running generation exactly as they are.

One command through the write path ends the second case. The projection that
follows a command writes the running generation over the config root. It keeps a
copy of what it overwrites. The two agree afterwards, and the record is rebuilt
with nothing guessed.

Missing and unreadable are kept apart as well. A fresh record written over an
unreadable one throws away whatever it held. So the message an operator reads
names which of the two states it is. It also names the files that disagree, up
to ten of them, because a refusal nobody can act on helps nobody.

There is a limit worth stating. Nothing but this pass writes configuration today,
so a refusal lasts until somebody makes the two agree by hand. The command that
ends it is `tadoru config apply` in `06-config-cli.md`, and that file is not
built yet.

A refusal repeats every thirty seconds for as long as it lasts. That is
deliberate: the server is not importing edits, and somebody has to know.

### Something has to make the first generation

A generation is built by changing the one before it, and on a first boot there
is none to change. So the watcher had nothing to compare against and did nothing
at all, for ever. Running the server is what showed it; reading the plan did
not, because the plan never said where revision 1 comes from.

`Payload::Adopt` takes the config root as it stands, and startup submits one
before the watcher begins. It goes through the command path like everything
else, so the audit log says the configuration was adopted from the files rather
than appearing from nowhere (ADR-005). A config root that will not validate is
refused, so a broken file cannot become the configuration by being there first.

### An identifier that comes from the edit and the revision

A command's identifier makes a retry safe (`04-command-write-path.md`), and here
it is derived rather than chosen: from the path, the content, **and the revision
that is running**. Three things follow, and all three are wanted:

- Reading the same file twice at the same revision is the same command, so a
  pass that finds nothing changed makes no revision.
- An edit that was refused stays refused while the file is unchanged, instead of
  being retried every thirty seconds for ever. A refusal does not move the
  revision that is running, so the identifier does not move either.
- Fixing the file is different content, so it is a new command.

A refusal can come from outside the file, though: a port in use, a certificate file that is not there
yet, an address the machine does not hold, an empty trust store, a build without the console, or a
stop of the last run between the record and the stage. None of those changes the file, so the name
alone kept the refusal for as long as the file and the revision stayed. So the pass of a start judges
a refused edit again, as a new attempt of the same name, `<id>#<revision>` (ADR-200). It does so
until the edit was refused five times (`START_ATTEMPTS`), counting the refusals of a start, of a pass
of the watcher and of a write-off of the recovery, so an edit that stays refused leaves five failed
rows at most. After that, the start logs that the edit was refused five times and is no longer
judged again, with the way out: edit the file, or apply it with `tadoru config apply`. A refused
deletion is put back at that start too. Every pass of the watcher after the start pass answers with
the newest refusal, so no pass records a row of its own. A machine that is fixed while the server
runs needs a restart, an edit of the file, or `tadoru config apply`.

The revision is in it because content alone was wrong. Saving A, then B, then A
again gave the third save the identifier of the first, so it answered "already
applied" and never applied: the generation stayed at B while the disk said A,
and every pass afterwards saw a difference it would never act on. Review found
it.

### Periodic reconcile

Every 30 seconds, hash every config file and compare with what the running
generation says. Any difference becomes a command, exactly as an event would.

This is not belt and braces. It is the only thing that catches an edit made
while the server was stopped, an event dropped by a full queue, and a filesystem
that does not deliver events at all, which is most network filesystems.

### A refused deletion comes back; a refused edit does not

The two are different, and treating them alike loses data either way.

A refused **edit** keeps the text that was refused. The person is about to fix
it, and overwriting their file with the running version takes away what they
were editing.
That holds in a pass of several commands too: the projection after one command leaves each file
of the other commands of the pass, refused ones included (task 10c of
`11-console-parity/02-allow-and-block-lists.md`). A list that is not text and whose source an
earlier command of the pass takes away is written to `pending-lists.toml` before the first command,
so the walk of the next start takes it as named while its file holds those bytes. It leaves the
record once its command has an outcome, or once a walk finds it gone, changed or running. The
record names the revision that ran when it was written, and a command that is no part of a pass,
activated after that revision, spends it, as its row in the ledger says, also where recovery
finished that command. A record that does not read, or of another history, holds every pass until
`tadoru config recover-pending` sets it aside (task 10d).

A refused **deletion** leaves the config root without a file that is still
running, and there is no text to keep. It is put back from the running
generation, with the operator's own content. Falling through to the shipped
default instead replaced their settings, and the next pass then imported those
as an edit, so the configuration was gone two passes after somebody deleted one
file. Review found that.

Only the paths whose own deletion was refused come back. Putting back everything
that was missing undid deletions the pass had never looked at, which is the same
mistake one level along.

The default files are written on a first boot and nowhere else. Once a
generation is running, a missing file is somebody's deletion; if the pass could
not judge it, the start stops with `load` naming the file. That is the honest
answer, because running on the shipped defaults would be a different server than
the one the operator configured.

### A damaged file is refused, and the old one keeps running

The file is not replaced, not repaired, and not ignored. The command is refused,
the audit log gets the reason, `/health` shows it, and the previous generation
keeps serving. The operator's next save is another command.

This is `01-storage-roots.md`'s rule about damaged files, arriving from the
other direction: at startup a damaged file is refused, and at runtime a damaged
edit is refused too.

A damaged generation file is not put back either. The projection reads each file
of the running generation once: it does not follow a link, does not wait on a
pipe, reads no more than the bound of the file's kind, and compares the digest
with the manifest that was recorded. The bytes it compared are the bytes it
writes, so a file that changes after the check cannot slip in. A file that fails
is left out, the log names it once for its revision, and the other files still
come back. With no record to trust, a pass that left a damaged file out writes
no new record, because the config root does not hold the whole generation. The
next command is refused by the check of its base, and the way out is a rollback
to a revision that verifies, or a restore from a backup.

### The files of a frozen zone wait for the thaw

A frozen zone takes no change that does not come from its files, and its files take no change
until its thaw, which reads them (`09-authoritative-zones/06-freeze-thaw.md`). So a pass makes no
command of a changed file of a frozen zone. An edit, an added file and a deletion by hand all
wait, `zone.toml` included. The other files of the pass, and the other zones, still become
commands.

After a replay, the frozen state that the replay published says whether a zone is frozen, and no
journal is read. A pass at the start runs before the replay, so the journal says there, and only a
journal that is not there says that the zone is not frozen. The files of a zone whose journal does
not read wait for the replay. Only a zone that the running revision holds waits, and so does a
frozen zone moved to another directory. A file of such a zone waits whoever wrote it, so it is no
unfinished write of this server either. `Reconciled::waiting` names each zone that waits, and the
log says each freeze once in the process.

### An edit racing a program's write loses, and the log says so

The API and the command-line interface hold the config manager's lock while they
write. An editor holds nothing. So a person who saves at the moment the API
writes has their save overwritten by the projection that follows activation.

ADR-014 already says this race loses data, and the first draft of
`02-config-files.md` claimed program and human edits "survive each other", which
review correctly called false. They survive each other's **content**, because
`toml_edit` keeps comments and layout; they do not survive each other's timing.

What the plan does about it: the projection writes only files whose hash differs
from what it is replacing, and an overwritten edit leaves a copy in
`overwritten/` of the state root, which a restart keeps, with a line in the log
saying where. Somebody who lost a save can get
it back.

The conflict-free path remains `tadoru config edit` (`06-config-cli.md`), which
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

- [x] `notify` watcher on the config directory, recursive for `zones/`.
- [x] Debounce: 200 milliseconds of quiet after the last event, then one pass
      over everything. Per pass rather than per path, because the pass compares
      every file anyway and one settled moment is simpler than one timer each.
- [x] Hash on read; compare with `projected.toml`, the record of what this
      server last wrote into the config root. Where they differ, the rule in
      `03-generations.md` decides whether to import the file as an edit or write
      over it as a stale copy.
- [x] Record an imported edit in `projected.toml` as this server's own, so the
      next projection does not read the text it replaced as a fresh save. Done
      in `03-generations.md`: the projection records a file it did not have to
      write.
- [x] Write the default config files only when nothing is running, so a config
      file deleted while the server was stopped arrives here as a deletion
      instead of being written back before anything sees it.
- [x] One command per changed file, origin `Filesystem`. `ReplaceFile` for an
      edit, `CreateFile` for a file that appeared, `DeleteFile` for one that
      went.
- [x] Update the known hashes from the command's outcome. The projection does
      it, which is the only place that knows the command succeeded.
- [x] One open per file rather than a look and then an open, with `O_NOFOLLOW` and
      `O_NONBLOCK`, and the kind, the size and the total read from the descriptor. Review found
      each of those.
- [x] A held directory, `walk::Directory` in `crates/config/src/walk.rs`, and a traversal to one
      file through held directories, with a bounded read relative to the held directory
      (ADR-030). Each refusal names its path and says what it met: a link, no directory, no
      regular file, a file past its bound, or a directory that changed while it was read. The four
      tasks below move each reader onto it, and the first of them that writes brings the writes.
      The plan pass of the first one found the readers and writers beside the walk that open by
      path as well.
- [x] One descriptor per step for the directories above the file, which is the shape ADR-030's
      walk has. `O_NOFOLLOW` held the last step alone, so a directory swapped for a link
      between the `read_dir` and the open was still followed. Review found it. The walk of the
      config root now holds each directory, and looks at the name of each directory again once it
      has read it, so a directory moved or replaced in the middle stops the pass. Tests make each
      swap with a hook between two steps of the walk.
- [x] The same for the reads and writes that run under the lock of the applier:
      `ConfigManager::edits_in_root`, `ConfigManager::project`, `ConfigManager::restore_missing`,
      `thaw::check_bumped` and `ConfigManager::project_bound`. Each looked at the steps with
      `lstat` and then opened or wrote by path. Each now reads, writes and removes through held
      directories, and `safe_to_write` is gone. A write makes each missing directory `0750` and
      flushes its parent, writes a temporary file under a name nobody can guess, and after the
      rename checks that the name holds that file and that each directory on the way still has
      its name. That check refuses a temporary that somebody replaced, and it does not undo the
      rename: a writer who can replace the temporary can write the file itself, so a restore
      would protect nothing.
- [x] The same for the looks at the zones of the config root under that lock:
      `hand_edit::owned_or_absent`, `freeze::directory_there`, `Waiting::saw_directories` and the
      names that a refused thaw gives. `owned_or_absent` read with no bound and waited on a pipe
      while it held the lock, and each followed a link at `zones`. Each now lists and reads
      through held directories, and `owned_or_absent` looks at the names of `zones` and of the
      zone again once it has read the files. The directories of zones that a pass sees now come
      from the walk of its files (`walk_set_seeing`), so a pass lists `zones/` once: a listing of
      its own before the walk saw a frozen zone renamed in between under both names.
- [x] Keep a copy of an overwritten edit through held directories. `ConfigManager::rescue`
      writes into `run/overwritten/` of the runtime root by path, so a link at the runtime root's
      `overwritten` directory puts the copy outside the runtime root, and `unique_name` picks a
      name before the write, so two writers can take one name. Found by the review of the walk
      through held directories. What it built: the copies are in `overwritten/` of the state
      root now, because the packaged unit removed the runtime root at every stop then, and a
      restart lost every copy (the maintainer chose it, R-RSC-002). Since task 19f of
      `11-console-parity/04-logs-and-stats.md` the unit keeps the runtime root until a reboot, and
      the copies stay in the state root, which a reboot keeps too. No backup carries the directory, and
      no restore replaces or sweeps it. A restore refuses an archive that names `overwritten` or
      `projected.toml` at its root, in any case, so a crafted archive cannot replace a copy or
      the record (R-RSC2-001). Both names live in `state::backup`. `keep_copy` opens the state root once, with no link at
      its own name, and `overwritten` below it, with no link and made `0750` where it is
      missing, and then flushes the state root and refuses where that fails (R-RSC-001). A
      missing state root is refused. `Directory::create_file` writes the copy once to a fresh
      temporary, sets its mode through the descriptor, flushes it, and links it under the first
      free name. A link never replaces a name, so two writers keep two copies, and past 10,000
      copies of one file no copy is kept: the overflow name that was written over is gone. The
      flush of `overwritten` after the link is a refusal where it fails. Every refusal says what
      follows at once: the edit stays in its file, and the next pass takes it for a new change,
      which undoes the change, so send that change again once the cause is fixed (R-RSC4-001).
      The plan pass of Codex found the flushes and the bound (RSC-P-001, RSC-P-003).
- [ ] An edit whose copy cannot be kept waits as the projection's unfinished work. A refused
      copy refuses the projection before it writes the file, so the edit stays, but the record
      still names the text from before the command, so the next pass takes the edit for a new
      change and undoes the command (RSC-P-002).
- [ ] The rest of the owed note is parked on branch `laneb-rescue-owed`, which holds a note of each
      owed copy in `projected.toml`, written before the copy, and its fixes. It is not landed,
      because the short check of Codex found three more defects in it. The open findings: a crash
      after the link before the note (R-RSC-003); a note that stays after its edit is gone
      (R-RSC-004); a freeze before the note, whose thaw takes the edit for a change (R-RSC-005); a
      refused copy that stops every later file of the projection (A-RSC-001); the offline
      checkpoint that takes a waiting edit for an edit (A-RSC-004); no test of the removal branch
      with a copy owed (A-RSC-005); a note that cannot be written, a note whose flush only warns,
      and a freeze with no record to read (R-RSC2-002 to R-RSC2-004); a failed note that a restart
      forgets (R-RSC3-001); a process note that stays after its edit changed (R-RSC3-002); and a
      way out of a refused freeze that does not work where a frozen zone differs (R-RSC3-003).
- [x] The same for the files of a generation: `generation::verify`, `Generations::rollback`,
      `link_unchanged`, `zone_unchanged`, `running_anchors`, `read_recorded`, `zone_files_in`,
      `Waiting::sources` and the list of the zones of the running generation that a blind
      rollback checks. `verify` and `link_unchanged` read with no bound after their look, and the
      others read by path. Each now opens the files through held directories and reads them to
      a bound. `verify` reads each file once, in one walk, and holds it to its entry as it reads
      it: a check of the entries and then a walk of the names read two different moments. It
      refuses a manifest that names one path twice. It reads a name that the walk skips, which an
      older build recorded, from a directory held from before the walk, and looks at the times of
      those directories and of the root once all is read. The readers
      of one zone look at the names of `zones` and of the zone again once they have read
      them. The hard link of an unchanged master file names the file again, so it is checked to
      be the inode that was read, and the ACL comes from the descriptor. `no_links_below` is gone.
- [ ] The same for the stage of a generation: `Generations::stage` makes directories, creates
      files and links master files under the staging directory by path (`make_directory`,
      `write_and_flush`, and the target of `link_unchanged`). A directory there swapped for a link
      after its `mkdir` takes the write outside the state root. Only the account of the server
      writes there, and that account reads every secret already. Found by the review of the walk
      through held directories.
- [x] The same for the zones of the config root that `tadoru zone import` and
      `tadoru zone check` read: `zones::parts_in_root`, `parts_under`, `parts_of` and `text_of`.
      A swap there hid an edit that the import then wrote over. Each now reads through held
      directories, and looks at the name of each directory again once it has read it.
      `tadoru zone check` resolves the path an operator types once, as ADR-030 says of a root.
- [x] A record that cannot be used stops the pass instead of guessing. If the
      config root holds exactly what is running, the pass rebuilds the record. In
      every other case a command through the write path rebuilds it.
- [x] Reconcile every 30 seconds, and once at startup. The startup pass runs
      before the configuration is read, so an edit made while the server was
      stopped is already a revision by the time anything loads it.
- [x] Handle a watch that cannot be set up: log it, and fall back to the timer
      alone. That is the same path a filesystem which delivers no events takes,
      and most network filesystems are one.
- [x] Ignore editor droppings: anything beginning with a dot, ending in `~`, or
      ending in `.tmp`, at any level of the path. Checked **before** the reader
      looks at what kind of thing it is, because an emacs lock is a symbolic
      link and the reader refuses those.
- [x] Do not watch the state root.
- [x] Keep a copy of any edit the projection overwrites, and log where it is. An
      edit is one whose content matches neither the generation being written nor
      the one before it: a file that matches the previous generation is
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
- **A truncated file caught mid-write settles.** Write half, write the rest
  inside the quiet period, and assert exactly one revision with the whole
  content. Wait for the pass at startup to finish first. That pass has no quiet
  period, so it read the first of the two writes. The test then measured a race
  rather than the debounce.
- **A half read by one pass is finished by the next.** Read half through one
  pass, write the rest, and assert the next pass takes the whole of it. This is
  what an in-place editor produces at startup, where there is no quiet period.
- **An edit while stopped is caught by the reconcile.** Change the file with the
  watcher not running, start, and assert the revision appears.
- **Editor droppings are ignored.** Create `server.toml.swp` and assert nothing
  happened.
- **An edit overwritten by a projection is recoverable.** Save while the API
  writes, and assert the copy exists and the log names it. Tested in
  `03-generations.md`, which is where the projection is.
- **A refused edit is not retried for ever.** The same broken file makes one
  command; fixing it makes another.
- **A lost record with a config root that agrees is rebuilt.** Take the record
  away, run a pass, and assert the record is back and the next edit applies.
- **A lost record with a config root that differs judges nothing.** Assert no
  revision, no file written, and a reason the caller can report. One test for an
  edited file and one for a deleted file, because the two used to take opposite
  wrong turns.
- **An unreadable record says which state it is in.** Write half a line into it
  and assert the reason names the file rather than reading as an empty record.
- **A command ends the refusal.** Submit one, and assert the record is rebuilt
  and the next pass judges normally.
- **The first generation comes from the config root**, and a config root that
  does not validate is refused rather than adopted.
- All of it with a temporary directory per test, since these tests are about the
  filesystem and share nothing else.

## References

- ADR-014 (hand edits are commands) in `00-project/02-decisions.md`.
- `04-command-write-path.md` - what an edit becomes.
- `01-storage-roots.md` - the rule about damaged files, at startup.
- [notify](https://docs.rs/notify/) - the filesystem event crate.
