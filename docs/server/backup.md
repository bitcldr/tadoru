# Backup and restore

One archive holds the [state root](glossary.md#state-root): the generation store, the databases, the secrets, and a
manifest with a checksum for every file.

`tadoru backup` works whether or not the server is running. A restore needs it stopped,
because a restore replaces the files the server is reading.

```bash
# Write an archive. The passphrase encrypts the secrets and is not stored.
tadoru backup --data-dir ./data --runtime-dir ./data/run --output tadoru-backup.tar.gz \
  --passphrase-file ./passphrase

# Say what a restore will replace and what it will delete, and replace nothing.
# The same passphrase as the real one, or the two see different files.
tadoru restore tadoru-backup.tar.gz --data-dir ./data --runtime-dir ./data/run \
  --passphrase-file ./passphrase

# Do it.
tadoru restore tadoru-backup.tar.gz --data-dir ./data --runtime-dir ./data/run \
  --passphrase-file ./passphrase --yes
```

## A backup beside a running server

Nothing has to stop. Each database is copied through SQLite's own backup interface, which
is consistent against a live one, and a generation never changes after it is written.

Each database is copied in one pass, from one snapshot. The copy holds the database as it was when
its pass began. The server keeps answering and writing meanwhile. What the server writes during the
pass stays in the write-ahead log (the `-wal` file beside the database) until the pass ends. The
server folds it in afterwards. A pass reads the whole file, so a large database takes longer to
copy on a slow disk.

The query log is no database. The backup copies each file of its tree as it is. Meanwhile the
server adds new rows at the end of the newest files
([What is in the archive, and what is not](#what-is-in-the-archive-and-what-is-not)).

The backup stages all that goes into the archive in a staging folder of its own. The folder is
beside the archive where no other user can change a part of the path of the folder of the archive:
each part is owned by this user or by root, and no group or other user can write it.

- On Linux, a part that group or other can write passes where it has the sticky bit, as `/tmp` has.
- On macOS, the sticky bit does not help: a part with the sticky bit fails, so `/tmp` fails. A part
  also fails where an entry of its access control list lets a user change it. `ls -le` shows the
  list. The folder of the archive fails too where such an entry goes to each new file in it and lets
  a user read the file, and where its volume ignores the owners of files.

Else the folder is in `$TMPDIR`, which must pass the same test, and the backup says why on a line of
its own. Where neither passes, the backup refuses before it copies anything, and names the part of
each path that failed.

On macOS, another account can possibly read the archive although its mode is 0600. The backup writes it all the
same, and says so on a line of its own:

- The volume of the archive ignores the owners of files, as an external disk of a Mac often does. Then each
  account of the machine can read the archive. Give a [passphrase](#the-passphrase), which seals the secrets.
- The folder of the archive gives the archive an access control list. The line names `chmod -N`, which removes the
  list.
- The backup cannot read the access control list of the archive. The line gives the error.

A volume that ignores owners never holds the staging folder, because it holds plain copies while the backup
runs. Where the folder of the archive and `$TMPDIR` are both on such a volume, the backup refuses.

Beside a running server on macOS, the backup also looks for
[a secret that an access control list opens](troubleshooting.md#a-secret-that-an-access-control-list-opens) before
it copies anything, and refuses as a start does.

The backup needs free space while it runs:

- Where it stages:
  - For each database that it copies: the size of its file and of its `-wal` file together. Pages
    that are only in the `-wal` file go into the copy too. The databases are the parts `auth`,
    `control`, `serials` and `query_log` of `state.sqlite`, each copied into a file of its own.
  - The size of each [revision](glossary.md#revision) of the configuration that it carries, at most
    the `generations` directory of the state root.
  - Where the archive carries the query log: the size of its tree, `telemetry/`.
  - With a passphrase: the size of the secrets, which it stages sealed. Add the size of
    `state.sqlite` once more, its file and its `-wal` file together, for the sealed copy of the
    accounts beside the plain one. The plain copy goes once the sealed one is on the disk. Each
    sealed file is 40 bytes larger than what it seals.

  Where `$TMPDIR` is in memory, such as a `tmpfs`, all of it takes memory.
- Where the archive goes: the size of the archive, beside the old archive until the new one replaces
  it.
- On the disk of the state root: room for what the server writes during the copy. That stays in
  the `-wal` files until the copy ends.

Where two of these places are on one file system, add their sizes.

The backup reads these sizes before it copies anything, and refuses where a place has too little
room. It checks two places: where it stages, and the folder of the archive. Where those two are on
one file system, it adds their sizes. It does not check the disk of the state root, so size that
disk yourself. Each place keeps 64 MiB to spare. The refusal names the place, its free bytes and
the bytes that the backup needs there.

The backup takes a ZFS dataset, an APFS volume or a btrfs subvolume as a file system of its own,
even where it shares the free space of one pool with another. Where the staging and the archive
are in two such parts of one pool, add their sizes yourself.

Until the new archive is renamed onto the output path, the archive that was already there stays as
it was. After the rename, the output path holds the new archive, whole. Each check of a backup comes
before the rename, so a refused backup leaves the archive that was there as it was. An error after
the rename, such as a failed write of its report, leaves the new archive in place, whole. A backup
that is killed before the rename can leave its staging folder and a partial archive behind, as the
end of this section says.

A backup beside a running server differs from one taken with the server stopped, and the output
says so. With the server stopped, the archive carries every revision on disk. With it running, the
archive carries the revisions whose content is what was recorded for them. A revision can
be half written at the moment the copy passes it. Such a revision is left out. The line reads like this:

```
taken beside a running server, carrying 4 revisions of the configuration. One it left out
is one a restore of this archive cannot roll back to
```

A revision goes in whole or not at all. The server deletes old revisions as changes land,
so a copy can start on a revision that is going away. Such a revision is left out rather
than half carried, because a restore refuses an archive that holds half of one. The count
above is the count in the archive. A second line names the rest:

```
2 more changed while this ran and are not in the archive. The server deletes old revisions
as changes land, and a revision this leaves out is one a restore of this archive cannot
roll back to
```

That is not a problem with the archive. It says that the reach of a rollback after a restore of
it is two revisions shorter.

One case ends the backup instead of leaving a revision out. A revision deleted in the
middle of being copied can stop the copy. Nothing is written then. The message names
the revision and says to run the backup again.

The backup checks the names of the archive and its pointer before it renames it into place. The
pointer must name the revision that runs, and that revision must be in the archive. A restore runs
more checks than that. So a restore can still refuse an archive that a backup wrote. An example is
an active blocklist that names a file that the config root skips. A later build moves those checks
into the backup.

A backup, with the server running or stopped, leaves out an older revision whose names clash in
case: two names that differ in ASCII case alone at one part of their paths, or a name as a file
and a directory in two cases. A restore refuses such a revision on every volume. The backup says
so on a line for each, and logs a warning:

```
revision 2 is not in the archive: generations/2/Zones/a.md and generations/2/zones/b.md name one
directory in two cases, and a volume that ignores case takes them for one. A restore of this
archive cannot roll back to revision 2
```

The count of the revisions that "more changed" names leaves those out. Such a pair in the
revision that runs refuses the backup, with no archive written. Rename one of the two in the config
root, and back up again.

An older build could write a revision that records a file under a name that the [config root](glossary.md#config-root)
skips, such as `.notes`. A backup, with the server running or stopped, carries that revision with
its history. It says on a line of its own that a rollback to it is refused, with the words of
that refusal. A restore of the archive does not change that:

```
revision 2 is in the archive with its history, and a rollback to it is refused, after a
restore too: generations/2/.notes, setting generation: has a name that starts with `.`, ...
```

An older build could also take a forwarder under `onion` with addresses, such as
`tls://resolver.onion (192.0.2.1)`. This build refuses one in a new configuration. A restore of
an archive whose active configuration holds one goes on. That configuration is read as the one
that runs. The restore prints a line for each such entry before it replaces anything, in its
preview and in its run:

```
warning: generations/7/server.toml, setting forwarders[0], entry tls://resolver.onion: a forwarder under onion with addresses is served as before, and its addresses go past Tor. The next change of the configuration is refused until the entry is taken out, so take it out
```

The server then starts with it, and logs the same warning at each start
([A forwarder under onion with addresses](troubleshooting.md#a-forwarder-under-onion-with-addresses)).
The next change that keeps the entry is refused, so take the entry out. A generation of the history
that holds one restores too, and a rollback to it is refused.

A backup beside a running server reads its passphrase file first. It then holds `prune.lock` in
the state root from its first look at the state root to its end, after the rename and its report.
A restore with `--yes` takes that lock before it finishes a publication of a state file or writes
its mark. So while the backup holds the lock, no restore replaces a file that the backup reads, and
none writes its mark. A restore that starts while the backup runs waits for it. Where a restore or
a start holds the lock, the backup waits for it, and says so once on standard error:

```
tadoru backup: waiting for the exclusive hold on /var/lib/tadoru/state/prune.lock to end
```

Each of the two waits for 15 minutes at most. Then it refuses, with nothing written, and says to
run it again once the lock is free. Every writer of the password `tls_pkcs12_password` holds the
lock too, for a short time each, so a backup can wait for one of them as well. The prune of old
revisions of the configuration deletes none while a backup holds the lock, and the next change
deletes them.

Do not move or replace the state root, or a directory above it, while a backup or a restore runs.
Root, and any user who can write the directory that holds the state root, can move it. On Linux and
macOS, a backup watches the state root and each directory above it. The watch begins before the
backup takes its first lock, and it ends right before the archive takes its name. Where one of them
moves in that time, also where it comes back at once, the backup refuses with `was moved while this
ran`. It writes no archive, and an archive that stands at the output path stays as it was. Make sure
that the right directory is at the path, and run the backup again.

The backup can already have worked in the other directory then. It can leave a lock file or a side
file of a database there. With the server stopped, a journal or a write-ahead log of the other
directory can go into a database of the state root, where the move came in the middle of an open.

Some moves leave no trace for the backup to find:

- A mount that is put over one of these directories and taken off again, and a mount that is moved
  or taken off and put back.
- A move that another machine makes on a network file system.
- A move below an overlay file system, in one of its layers.
- A move that a process in another mount namespace, such as one in a container, makes below the
  place where a mount of the backup starts.

The backup cannot watch a directory that its user cannot read, and the system has a limit of
watches for each user. Then it warns on standard error, as below, and names each directory with the
reason. A missing watch alone does not stop the backup, and every other refusal still can. It looks
at the path of such a directory at its start and at its end, so a move of it away and back between
the two stays unseen. The other directories keep their watch:

```
tadoru backup: warning: this backup cannot watch a part of the path of the state root for a move: /srv/private: Permission denied (os error 13). It looks only at its start and at its end that these directories are at their paths, and it watches the others. Do not move one of them while the backup runs
```

Where the backup has no watch at all, the warning says so. On Linux, that is a run where the system
gives no queue of events or `/proc` is not mounted. On macOS, it is a run where the system gives no
descriptor for a queue, or where no file system of the path has such a watch:

```
tadoru backup: warning: this backup cannot watch the state root or any directory above it for a move: the system gives no queue of events: Too many open files (os error 24). It looks only at its start and at its end that they are at their paths. Do not move one of them while the backup runs
```

A restore has the same watch, with the same limits and the same warning. Its watch begins before it
reads the mark of an earlier run and before its first lock. Where the restore makes the state root,
the watch begins right after that. It ends right before the restore clears its mark. The restore
looks between its steps, and it stops at the first look after a move. So it reports success only
where no move came. A preview places nothing. It looks a last time before its last line, so it
reports a plan only where no move came.

A restore follows a link above the state root or above the config root once, at its start. A
change of that link while the restore runs does not lead it to another installation. A link there
that leads to no directory refuses the restore: correct the link, and run the restore again.

A restore that stops for a move says what it did, which mark stands, and which run comes next:

| When the move is found | What stands | The next run |
| --- | --- | --- |
| Before the mark of this run | The state root as it was, with the mark of an earlier run where one stood. A run that first finished the publication of a state file that a stop cut short says so | The same command, with its flags |
| After the mark of this run | Files of two installations, and the mark. The server does not start | The same archive, without `--replace-unfinished` |

Make sure that the right directory is at the path first. The next run places every file of the
archive again. One case is shorter: where the earlier run of the same archive stopped in the
publication of the state file, every other file is in place. The next run then finishes that
publication and places no file again. That holds only where the mark of the same archive still
stands and the run restores the same selection of its files.

The watch finds a move and does not prevent it. So a restore can have worked in the other directory
before it stops:

- It can finish the publication of a state file there, or begin one.
- It can record a revision there, and change its pointer and its config files.
- It can delete staging folders there, and leave a lock file, a side file of a database, or a folder
  whose name starts with `.`. Such a folder can hold accounts and password hashes of the state
  root. The next restore of that directory deletes it.

The state root can also have taken rows of the other directory. The next run takes the accounts and
the serial witness of the node from the state file that it finds. Where a run again finds no state
file, and earlier restores moved some aside, it warns with the name of each. The number at the end
of a name does not tell which file is the newest, so look at their times:

```
warning: no state file stands in /var/lib/tadoru. Earlier restores moved these aside: /var/lib/tadoru/state.sqlite.replaced, /var/lib/tadoru/state.sqlite.replaced.2. Each can hold accounts and a serial witness of this node, and this restore takes nothing from them. Keep them until the restore checks out
```

The restore does not watch the config root.

The lock also keeps the prune of a journal out of the copy. Where the server prunes a journal
at that moment, the backup waits for the prune to end. The server makes the file at its start,
so a backup beside a running server refuses where the file is missing. A backup with the server
stopped needs no such lock.

A backup also holds `pki/self-signed/lock` while it lists and reads the store of the certificate
that the node makes, with the server running or stopped. After it, it holds
`pki/transfer-client/lock` the same way while it copies the store of the client identity of zone
transfers, one store at a time. A change of that certificate holds the
same lock. Such a change is a new certificate, or a renewal and the removal of the old one after
it. So one waits for the other, and the archive holds the store as it was at one moment. Where a
change holds the lock, the backup waits for it to end, and says so on a line of its own:

```
a change of the certificate that the node makes holds /var/lib/tadoru/pki/self-signed/lock. The
backup waits for it to finish
```

The wait is short, because a change writes a few small files. A change waits for a backup at most
30 seconds. A revision that writes a new certificate in that time is refused as busy. It applies
once you send it again.

The commit of a revision never waits for a backup. It leaves its new certificate for the renewal
task, which tries every minute, and the old one serves meanwhile. So a backup that is stopped part
way, as with Ctrl-Z, holds new certificates off until it goes on or ends. It holds nothing else of
the server.

Beside a running server, a store with no `lock` is refused, because nothing then holds it still.
The server makes the file when it changes the store. A backup that finds one of these replaced or
moved while it copies writes nothing and says to run it again:

- A file of the store.
- A directory in the store.
- The store.
- `pki/`.
- `lock`.

No archive carries `lock`. A name in `pki/` that spells `self-signed` or `transfer-client` in another
case, and that is not the store, is left out of the archive, with a line that names it.

A backup that fails replaces no file of the state root, and removes its staging folder and its
partial archive. Where a removal fails, the error names what stays. The archive is renamed onto its
name only once it is whole, and the backup looks at its staging folder by its device and inode
before it takes the checksums and before it writes the archive. A backup that is killed, as with
Ctrl-C or `kill -9`, can leave two things behind:

- Its staging folder, `.tadoru-backup-` and 16 hex digits, with mode 0700, of the user who ran the
  backup. It is beside the archive, or in `$TMPDIR` where the backup said that it stages there. The
  backup prints its path as soon as it makes it.
- Its partial archive, with mode 0600. Beside the archive it is `archive.partial` inside the staging
  folder. Where the backup stages in `$TMPDIR`, it is `.tadoru-archive-` and 16 hex digits in the
  folder of the archive, and the backup prints its path as soon as it makes it.

The staging folder holds plain copies of the databases, the accounts included where no passphrase
seals them, and the sealed secrets. Each staging folder holds a claim, `.tadoru-staging`, which the
backup locks and gives a line that names the folder and the host, by the name that `uname -n`
prints. The next backup that stages in the same place removes a staging folder whose claim proves
it stale: a folder and a claim of this user with modes 0700 and 0600, a line that names the folder
and this host, and a lock that no backup holds. It says each folder that it removes, and each one
that it keeps with the reason. A file system that takes no lock, or a host with no name, leaves the
claim empty, and the backup says so. Delete such a folder by hand, and each partial archive of a
backup that no longer runs.

The archive is written outside the state root, and a path inside it is refused. So is a folder of
`TMPDIR` inside it, where the backup stages there. The backup looks at each of the two folders when
it opens it, and again right before the archive takes its name. So a link in the path that changes
in between, or a folder that somebody moves into the state root, puts no archive there. A move
between that last look and the rename is not seen.

For this look, the backup goes from the folder up to `/`. Where a directory above the folder does
not let the user of the backup pass, it cannot tell what is above. It then refuses, and names that
directory.

On Linux, the backup also refuses a folder that a bind mount shows from inside the state root. It
needs a kernel of 5.8 or later for that, and `/proc`. On an older kernel, in a `chroot`, and for a
file system that is mounted in the state root and at a second place too, it does not find such a
mount. An archive that you write through it can then replace a file of the server that has the same
name. So write no archive into a folder that shows a part of the state root.

Run the backup as the user of the server, as the restore. It does not guard against another writer
who changes a link in the path of the archive to a different folder outside the state root.

## What is in the archive, and what is not

A database goes in through SQLite's own backup interface rather than as a file copy. A copy
of a live database is missing whatever is in its write-ahead log.

So an archive holds no side file of a database: no `-wal`, `-shm` or `-journal` beside a `.sqlite`
file, outside `generations/`. A restore refuses an archive whose manifest names one, in any case. It refuses an
archive that unpacks one that its manifest does not list, too. Both refusals come before it opens
any database of the archive. A planted log beside a database would be read over it, with the rows
of another store.

These rules hold for the names in an archive:

- A file of the config root keeps its name under `generations/`, whatever it is, since no database
  opens there.
- Outside `generations/`, every name in an archive is ASCII.
- Beside its state root, an archive holds its manifest and nothing else.
- A restore refuses an archive that holds a link, since no backup writes one.
- No two names differ in ASCII case alone at any part of their paths, and no name is a file and a
  directory at once. A volume that ignores case takes such a pair for one entry: `Zones/a.md`
  beside `zones/b.md` names one directory, and `notes` beside `NOTES/a.md` names a file and a
  directory at one place.

The restore unpacks the archive into a folder of the state root, `.restore-stage-` and 16 hex
digits, with mode 0700, whatever modes the archive gives. So it needs room in the state root for
the files of the archive, with 64 MiB to spare, and refuses before it unpacks where the room is
less. Before its mark it also needs room for each file that it puts in place, since the staged copy
stays until the end. It checks that room after it builds the new state file in the state root, and
refuses before its mark, with nothing replaced, where the room is less. It counts as free only the
blocks of each file that it deletes and that has no other name, so a link or a sparse file counts
for less than its size. The preview checks that room before it builds the state file, and says when `--yes`
would refuse for it. So `--yes` can still refuse before its mark where the preview did not. The preview stages there
too, and makes its scratch copies there. A restore needs a state root that only its user and root
can change: it refuses where group or other can write the state root, or where a folder above it
fails the test of the staging of a backup. The staging folder has no claim. The restore and the
server both hold the lock of the state root, so a folder of that prefix there is one that a
restore which stopped left. A run with `--yes` removes each one before it stages, and says so. The
start of the server removes them too, and logs each one. A preview names them and removes none. Before a restore puts a database in place, it deletes the `-wal`, the `-shm` and
the `-journal` of that database here. So no page of the store that was there is read over the
restored one. Where one of those names is no file, such as a directory, the restore refuses before
it replaces anything, and the preview names it.

The configuration files you edit are not in it, and that is deliberate. The generation is
what the server runs. The config root is a copy of it that you can edit, so a restore writes that
copy from the generation it put back. An archive that carried both would restore an edit nobody
adopted, and then adopt it.

The archive carries a copy of the serial witness, the part `serials` of `state.sqlite`, as
`parts/serials.sqlite`. It is copied in a second read of the state file, after the generations, so it
holds a row at or past each serial that a carried revision serves. A restore merges it into the
witness of the node. It puts no file of it in place, as [The serial witness](#the-serial-witness)
says. Where the part is no witness that a restore can read, the backup leaves the copy out. It says
so on a line of its own. A state root with no state file, or a state file with no part `serials`,
gives an archive with no copy. An archive of an older build, which kept the witness in
`witness-copy/`, is refused before the restore changes anything. Restore it with the
build that wrote it, or make a new backup.

The query log is left out unless `--include-telemetry` asks for it. It is the one an
operator sometimes wants and never needs. A backup carries the query log only from the state root.
The archive never carries `telemetry.sqlite`, the query log of an older build, which this server no
longer reads. Where that file stands in the state root and the backup asks for the query log, the
backup says so on a line of its own, and the file stays as it is. It takes no room in the staging.
With the query log, the archive also carries its tree, `telemetry/`: the segments, the month files
and the job of a redaction that waits. The backup says how many files of the tree it carries, and
each name of the tree that it leaves out with the reason, such as a file in its write, `set-aside/`
or a link. Where a writer of the query log holds `telemetry/rollups.lock`, the backup says that it
waits for it.

Beside the tree, the archive carries the part `query_log` of `state.sqlite`, as
`parts/query_log.sqlite`: the id of the store of the log, the end of its reserved ids, and the
records of its redactions. It is copied in a third read of the state file, after the tree, so its
reserved end is at or past each id of the carried segments. Its rows are checked as a start checks
them. Where the part does not read, is past this build, or is not made yet, because the server did
not start once since its upgrade, the backup leaves the copy out and says why on a line of its own.
The archive still carries the tree, and a restore of it makes the part empty. A file
`telemetry/state.sqlite` of an earlier build, which kept the part in the tree, is never carried. An
archive of such a build, with that entry, is refused before the restore changes anything. Restore it
with the build that wrote it, or make a new backup.

A restore of an archive with the tree puts it in place of `telemetry/` here. The tree here goes
whole: its segments, its month files, `set-aside/` and its job. Only
`telemetry/rollups.lock` stays, because a writer holds it by its inode. The restored files have mode
0600, in folders of mode 0700. The preview and the run say the tree in one line with its counts,
and name each file of `set-aside/` that goes. They also say where the newest segment of the archive
ends in half of a frame, which the restored server cuts at its start with a gap of an unknown count,
and where the archive holds a redaction job, which the restored server runs at its start. A restore
replays no redaction.

The tree of the archive brings back each value that a redaction of this node cleared after the
copy. So before it replaces anything, the restore lists every redaction of this node that it
replaces, with no look at a clock: each retained record of the part here, and each request of the
pending job here. The restore reads both parts from checked copies in its staging folder, and never
opens the state file here for it. A record of the archive that equals one here marks that line, but
an equal record proves no redaction, so the line stays. The list names the node that wrote the archive and the time
of its copy. The preview prints it, and the run with `--yes` prints it again before its mark. Run
those redactions again after the restore. Where the query log here is in memory, the job is in the
tree of the runtime root, and the list says that the restored server does not run it. On a new
machine, with no tree and no state file in the state root, the list says that no redaction of this
node comes back. Where the staging folder has no room for the copies, the restore refuses before it
changes anything.

The run with `--yes` keeps the list inside its mark, `restore-unfinished` of the state root, with
mode 0600. One rename writes the whole mark, so the mark and its list never disagree, and no cut
leaves one without the other. A run again of the same archive after a crash past the mark prints
that list, since the query log here is then the log of the archive. The list goes with the mark.

A build before this one kept the list beside its mark, in `restore-unfinished.redactions`. A run
again of this build under such a mark reads that file, and moves the list into the mark that it
writes. The file goes only after the new mark is on the disk for good. Where such a mark stands and
the file is missing or does not read, a run that places the tree refuses before it changes anything,
and names the file. Where you know that the list is lost, write an empty file at that path. The run
then says that values of unknown redactions can come back, and goes on. The server never writes an
empty list. A file of that name with no mark goes at the next run with `--yes` or the next start.

A build before this one does not read the mark of this build. It refuses it as the mark of another
archive, before it places a file of the restore. It still stages the archive and removes the stale
`.restore-stage-*` folders first, and it does not look for its archive in them. So finish a restore
with this build, or a later one, and do not run an older build on a state root whose restore did
not finish. Keep no archive inside a `.restore-stage-*` folder.

Where the restored configuration keeps the query log in memory, or `telemetry.place` does not read,
the restore leaves the whole tree in the archive, and the tree here stays.

- Where `telemetry.place` names the [runtime root](glossary.md#runtime-root), the query log is in
  memory. The archive carries none, and the backup says so. The files of the query log in the state
  root are then an old copy, which no archive carries as the log.
- Where `telemetry.place` does not read, the place is not known. On the disk the log still runs in
  the state root, and no backup carries it until the file is reset.
- A query log in memory is the one of `telemetry_storage = "memory"`. A restart of the packaged
  service keeps it, a reboot empties it, and no archive ever holds it.

An archive holds the query log as the backup's copy of it ended, which is before the backup writes
the archive. While the copy runs, a redaction writes no file of the tree. A request for a redaction
then waits up to 20 seconds for the end of the copy. Past that it answers 429 `busy`, and nothing is
cleared: ask again after the backup. So the archive holds the tree before the redaction, the tree
after it, or the job of the redaction with the files that the job still owes. The restored server
runs such a job at its start.
A copy of the tree before the redaction holds the values that the redaction cleared, even when the
archive ended after it. A restore of that archive brings them back. Delete such archives, or redact
again after the restore.

A redaction writes each file that holds a cleared value again, as a new file, and renames it over
the old one. So after its 200 answer, no file of the tree holds a value that it cleared. A backup
that starts after that answer carries none.
[What a redaction clears from the file](query-log.md#what-a-redaction-clears-from-the-file) says
what a redaction clears.

A restore puts the query log of an archive only into the state root. Two cases differ.

- The restored configuration keeps the query log in memory. The log of the archive stays in the
  archive, and the query log here stays as it is. A store in memory keeps its rows and runs after
  the restore.
- The query log runs in memory here, and the restored configuration keeps it on the disk. The
  restore puts the log of the archive in the state root. The store in memory stays as an old copy,
  which the server reports and never deletes.

In the second case the restore says what the next start reports of the old copy. It can say that a
copy can still be at its old path, with no directory. That holds where the runtime root is missing
or was swapped in this boot. It names an older copy in memory whose record it ends, since the record
keeps one old copy only.

That restore refuses before it changes anything in these cases:

- The state root holds a file of the tree of the query log already, an old copy of an earlier
  change. Remove those files by hand, and run it again. Under `telemetry/` this is any file but
  `rollups.lock`, and the file `state.sqlite` of an earlier build with its side files and its
  `state.sqlite.make`, which hold no row of the log.
- The store in memory is, holds or sits inside the state root, since the server could not report it
  as an old copy then.
- `telemetry.place.new` stands as no file. This holds for a restore that writes `telemetry.place`.

Where `telemetry.place` does not read, the log of the archive stays in the archive, and the restore
says so and goes on.

A restore never puts `telemetry.sqlite`, the query log of an older build, in place, and never opens
it. Where an archive of an older build holds it, the restore leaves it in the archive, and says so
on a line of its own. The file at that name here, its side files, the copies that a rewrite of it
left and a file that such a rewrite held aside stay as they are, and refuse nothing. The restore still
checks the bytes of `telemetry.sqlite` against the archive, as it checks each entry, so the staging needs
room for it. An archive that names another file of the old query log, such as `telemetry.sqlite.rewrite`
or `telemetry.sqlite.damaged-<time>`, is refused before the restore changes anything.

An archive holds the part `auth` as the backup's copy of it ended, and that copy comes before the
archive is written. The archive keeps what a later change removed: a removed account, an old
password, a session that ended or a revoked token. That holds also where the archive ended after
the change. A change before the copy left no verifier in the space that it freed, so the archive
holds none either. The unused space inside pages in use can still hold old copies, as
[What a removal leaves in the file](accounts.md#what-a-removal-leaves-in-the-file) says.

The cache snapshot, `cache/snapshot.bin`, is never in the archive. It is a copy of answers that the
server fetches again at no cost. A restore does not touch the file. The next start loads it only
where the part of the configuration that decides an answer did not change after the write. So a
restore that changed that part starts with an empty cache.

Each list file of a source with a `path` is in the archive, an uploaded list included, because it
is a file of the generations. The compiled set of each source, `blocklists/<id>.bin` of the state
root, and the body beside it are not. After a restore, the first pass compiles each list file again
from the generation that runs, with no request to the network. A source with a URL waits for its
host.

The copies of overwritten edits, in `overwritten/` of the state root, are never in the archive.
They are the text of saves that a change wrote over, and they belong to this machine. A restore
neither replaces nor deletes them, so they are still there after it. `projected.toml`, the record
of what the server wrote into the config root, is never in the archive either. A restore refuses
an archive that names either one, in any case, so a crafted archive cannot replace them.

`pending-lists.toml`, the record of the lists that a change of files still owes, is never in the
archive. A restore does these things with it:

- It deletes `pending-lists.toml` and `pending-lists.toml.new`, under its mark and at each run.
- It keeps each copy set aside.
- It refuses an archive that names one of them.

The copy of a secondary zone is never in the archive, and neither is the copy of the local root.
It is `secondary.zone` in the directory of the zone under `zones/` of the state root. Its check
`secondary.checked` is not in the archive either, nor `secondary.zone.damaged`, which a start set aside, nor a temporary file of the first
two. A copy holds serials that this node served, which the serial witness of the archive never saw.
`signed.next`, the next signed version of a zone, is not in the archive either, nor its temporary
file. After a restore, nothing says that this version is good to serve.
So a restore with `--yes` deletes each of these files, in the directory of every zone, under its
mark and at each run:

- It deletes them through the state root that it opened. It follows no link, and it crosses no
  mount point at the directory of a zone. A server runs with `zones` on a mount, but a restore
  refuses each mount point below the state root, `zones` too, as
  [The supported setup](#the-supported-setup) says.
- It moves a directory at one of the names aside, as `<name>.aside`.
- The preview names each file in `this deletes`.
- Where `zones` or the directory of a zone does not read, such as a link at `zones`, it refuses before it replaces anything, and the
  preview names the cause.
- A run that only finishes the publication of a new state file deletes them too, before the finish.
  Its preview names them.
- Where the delete fails or stops, its mark stays, and a start refuses. Run the same archive again,
  which deletes the rest.

After the restore, each secondary zone serves nothing until it transfers again from its primaries.
A secondary of a signed zone gets its signatures with that transfer.
The local root has no copy either. Where the server walks from the root, the walk asks the root
servers until the local root transfers again. The preview and the run name each secondary zone and
the local root.

`signed.zone`, the signed version of a zone, is not in the archive. A restore keeps the file of this
machine and does not serve it. The preview names each one that stays. A link or a directory at that
name stays too, and the preview says what it is. This list refuses no restore: where only the look at
a `signed.zone` fails, a warning says so, and the restore goes on.

A restore refuses an archive that names a file under `zones/`, in any case, because no backup writes
one. Under `secrets/dnssec/` it refuses each name but the key file of a zone, which
[The keys of signed zones](#the-keys-of-signed-zones) describes.

A backup of an older version can hold another file under `secrets/dnssec/` that a person put there.
This version refuses such an archive. To get its other files back, restore it with the version that
wrote it, into a new and empty state root and config root. Then move `secrets/dnssec/` out of that
state root, and make a new backup.

Each refusal of a name of the machine covers two things. One is a name of the manifest. The other is
a file that an archive unpacks and that its manifest does not list.
[Troubleshooting](troubleshooting.md) says what they are and how to delete them.

`state.sqlite` in the state root is the state file. Its part `record_times` holds the time at which
each record of a zone last changed. Each machine keeps its own times, from the changes that it saw.
The file is never in the archive, and its side files are not either. The server writes the part
after each change of the records of a zone.

A restore with `--yes` puts a new state file in place of the one here. It builds the new file
before its mark, in a folder of the state root that only the user of the restore can enter,
`.state-build-` and a random part, mode 0700, and checks it whole. The new file holds no time of
records. After the restore, every record shows no time until it changes again:
`GET /api/zones/{id}/records` gives it no `modified_at`. The other parts of the new file come from
the archive or from the node:

- The accounts: those of the archive, where the archive carries accounts that the restore opens.
  An archive with no passphrase, or one whose passphrase the restore was given, is such an archive.
  Else the accounts of the node, copied whole into the new file.
- The ledger: that of the archive, where the archive carries one. Else that of the node.
- The serial witness: the one of the node, one with the mark of a lost history, or none, as
  [The serial witness](#the-serial-witness) says.
- The part `query_log`: that of the archive, where the restore puts the tree of the archive in
  place. Empty, where it puts the tree in place and the archive carries no part. Else that of the
  node, copied whole. A part that the restore takes and that does not read refuses the restore
  before its mark: the restore never puts an empty part in place of one that it was given. Where
  the part of the node does not read, start the server once, which makes it again, then run the
  restore again.

After its files, the restore publishes the new file at `state.sqlite`, and the file of the node
goes aside as `state.sqlite.replaced`, mode 0600, with its side files. The preview names the file
and says what the new file holds. The file that goes aside still holds the accounts, the password
hashes and the sessions of the node, and the run names it. Delete it once the restore checks out.

Where the part of the times does not read, or a page that the parts of the file share does not, the
preview says `so a new state file with no time in it takes its place`. Where the accounts of the
node stay and do not copy, the restore refuses before it replaces anything, and says to give the
passphrase of the archive, so that its accounts take their place. Where there is no state file, the
restore makes one. Where a name of the file or of its side files is no regular file, such as a
directory or a link, the restore refuses before it replaces anything, and the preview names it. The
restore also refuses before it replaces anything where the file is not the state file of this build:
a file of another program, a file that is no database, or a file that a later build wrote. It
refuses too where a new state file of a start waits to be put in place and cannot be, where the
marker of another restore stands, where the user of the restore cannot write the file, by its owner
and its mode, and where the file has a second name, a hard link. To find all of this, the preview
and the run with `--yes` check a copy of the file and of its side files, in a folder of the state
root that only the user of the restore can enter: `.state-check-` and a random part, mode 0700. So
the file of the node stays as it was. The folder goes when the check ends. The next run with `--yes`
deletes a folder that a crash left, before its checks, and a preview leaves it. Where a restore
stopped, a run of the same archive takes it up again. A restore refuses an archive that holds a name
that starts with `state.sqlite` in any case, in its manifest or not. That includes its side files
and every name of a publication or a copy aside.

The root keys file, `trust-anchors.toml`, is never in the archive either, and a restore leaves
the file of the machine as it is. The root can withdraw a key because somebody else holds it. A
copy from before that withdrawal trusts the withdrawn key again. So each machine keeps the keys
it tracked itself. A restore onto a new machine starts from the root keys built into the server
there.

## The passphrase

A passphrase encrypts the secrets. Give one, and the TSIG keys, the node key and the credentials
database travel encrypted. Leave it out, and a state root that holds secrets is refused, so those
never leave in the clear. The keys of signed zones, in `secrets/dnssec/`, are secrets too.

A server that gets its certificate through ACME holds the key of its account and the key of its
certificate under `pki/acme/`. The server writes the account key when it starts its first order,
whether the order works or not. From then on, a backup without a passphrase is refused.

The archive holds whole the certificate that `pki/acme/current` names, also where a renewal runs
during the backup. Where the copy of `current` names no certificate that the copy holds, the backup
says so and carries that copy as it is. Where the store changes during each of five tries, the
backup is refused and writes no archive, so run it again. This rests on the server alone writing
`pki/acme/`.

A server that holds a secret of its own, or that makes its own certificate, has more places
that the backup seals:

- `secrets/node/` holds the secrets of this node, such as the password of a PKCS #12 file.
- `secrets/shared/` holds the secrets that are the same on every node, such as the client secret of
  an outside login, `secrets/shared/oidc_client_secret`.
- `pki/self-signed/` holds the key and the certificate that the node makes for itself.
- `pki/transfer-client/` holds the key and the certificate of the client identity of zone
  transfers, which a primary that asks for mutual TLS allows by its pin.

Without a passphrase, two rules decide whether a backup is refused. For `pki/` and `cluster/`, the
directory alone refuses it, as for `pki/acme/`. For `secrets/`, anything there that is not a
directory refuses it: a key of a signed zone, a temporary file, a link, or a file that the server
does not know. The backup looks through `secrets/` two times: before it starts, and shortly before
the archive gets its name. If either look finds such an entry, the backup is refused and writes no
archive. A file that came and went between the two looks is not seen, and the archive does not hold
it.

One file is the exception: `secrets/accounts/seal.key`, the key that seals the second factors of the
accounts. Any person with an account can turn on a second factor, so this file does not stop your
backups. A backup without a passphrase leaves it out, and says so. Its temporary file,
`secrets/accounts/.seal.key.tmp`, does not stop the backup either, and no archive holds it. Each of
the two must be a regular file with no second name (a hard link). A second name can lie in a directory
that the archive carries as it is, so the backup is refused then. A directory at one of the two names
refuses it too.
[What a restore does with the second factors](#what-a-restore-does-with-the-second-factors) says what
such an archive gives back.

A backup with a passphrase follows no link in `secrets/`. It is refused if the client secret in
`secrets/shared/` has a second name (a hard link), or holds a value that the server does not take.
The server takes 1 to 1024 bytes of printable ASCII, alone or with the lines of its provider
([The provider of the client secret](cli.md#the-provider-of-the-client-secret)). The message names
the file and not the value.
To repair it, write the secret again or remove the file. A start does not read a file in
`secrets/shared/` that has a second name.

A restore puts them back only with the passphrase, as files of mode 0600 in directories of mode
0700. Without the passphrase, `secrets/node/`, `secrets/shared/`, `pki/self-signed/` and
`pki/transfer-client/` stay sealed in the archive, and the restore writes none of them. No command
carries them to another node, so an archive is the only way they travel.

The server writes a secret to a temporary file first, such as
`secrets/shared/.oidc_client_secret.tmp`. A backup with a passphrase leaves that file out, because
the server does not use its value yet. A restore refuses an archive that holds such a file of
`secrets/shared/`. It also refuses an archive where a name of the shared secrets is spelled in
another case, or stands for something else, such as a file at the name `secrets/shared`.

A server with TSIG keys ([TSIG keys](tsig.md)) has one more such place. `secrets/tsig/` holds the
key file, `secrets/tsig/keys.toml`. Once it exists, a backup without a passphrase is refused. A
restore puts it back only with the passphrase, as a file of mode 0600 in directories of mode 0700.
Without the passphrase it stays sealed in the archive, and the restore leaves the keys of this
server as they are. A restore with the passphrase puts back the keys of the archive: a key added
since the backup is gone, and a key removed since then is back. A key travels to a peer by its
`key` clause, or by `tadoru tsig add --secret-file` on the peer.

The archive holds the certificate that `pki/self-signed/current` names when the backup runs. A
change of the certificate can fail part way. It can leave `current` naming the new certificate
while the server still serves the old one, and the next change puts the old name back. A backup in
that moment carries the new name, so a restore of it serves the new certificate. It keeps the old
one as the one before it. Compare the fingerprint after such a restore.

The archive holds the client identity that `pki/transfer-client/current` names when the backup
runs, with its generation. A restore with the passphrase puts the two back together, so the pin of
the node stays, also on a new machine, and its primaries keep allowing it. A restore without the
passphrase leaves the client identity on this machine as it is. A later revision that needs the
identity makes a new key only where the machine holds none, and its new pin then has to go to each
primary that pins the node. Anybody with the key can transfer from every primary that pins it, so
keep the archive as a secret.

A transfer reads the client identity from memory. While a backup copies the store, it holds the
shared lock of `pki/transfer-client/lock`, and a key that the server loaded goes on serving each
try. A make or a replace of `POST /api/node/transfer-identity` waits for the backup 15 seconds at
most, a read of `GET` 3.75 seconds, and an open or a make beside a revision 30 seconds. The server
tries again by itself after it. The next start after a restore with the passphrase opens
the store with its first revision, and shows the restored key. An archive from before a replace
puts back the old pin, and a primary that took only the new pin then refuses the node with REFUSED
and the Extended DNS Error 18. A restore of one archive onto two nodes gives both one pin. Keep the
second node stopped, or its encrypted zones turned off, until a replace gave it its own identity.

A restore of an older archive can put back an older password beside a PKCS #12 file that changed
since. The start would then fail, because the file does not open with that password. So the restore
checks the file first, as [The PKCS #12 file and its password](#the-pkcs-12-file-and-its-password)
says.

The credentials database is the one exception. Without a passphrase it travels in the clear,
because a backup nobody can take is a backup nobody has. It holds password verifiers and
token hashes, not keys.

A passphrase also signs the archive. The backup writes a MAC over the bytes of its manifest, which
holds the size and the checksum of every file, plain or sealed. A restore with the passphrase checks
the MAC before it unpacks anything. Then it checks each file that it unpacked against its size and
its checksum in the manifest. So nobody without the passphrase can change a configuration file, a
database or a secret in a way that the restore takes.

Every restore, with a passphrase or without one, also refuses two things. One is a file or a
directory that the manifest does not list. The other is an entry of a kind that no backup writes,
such as a link or a sparse file.

Where the MAC does not match, the refusal says `the passphrase is wrong, or the archive changed
after it was written`. The check cannot tell the two apart. Other changes get a refusal of
their own, such as a file whose checksum does not match.

What the MAC does not cover:

- An archive without a passphrase has no MAC. Somebody who can write where it is kept can change
  it, and a restore takes the change. Give a passphrase, or keep the archive where only you write.
- A restore without the passphrase checks no MAC, and says so.
- An older archive of the same passphrase passes in place of a newer one. The restore names the
  revision and the version of the archive first, so read them.
- The MAC does not cover how the archive is packed. That is the order of the files, the end of the
  stream, or a second entry under the name of a listed file. A later entry under the same name
  replaces the earlier one as the restore unpacks. The file that is left must still match its
  checksum.

The key costs 64 MiB of memory and three passes of Argon2id, once for each backup and once for each
restore. That takes about a tenth of a second on a server. On a small board such as a Raspberry Pi
it takes up to a few seconds. The archive records these settings.

A version before the MAC wrote archives with no MAC. A restore with the passphrase refuses such an
archive until you add `--without-mac`. Somebody who removed the MAC of a newer archive would make it
look the same. Use the flag only for an archive whose origin you know. It never passes a MAC
that an archive carries.

A passphrase comes from a file rather than an argument. An argument is in the process list
and in the shell's history.

## The keys of signed zones

No build signs a zone yet, so `secrets/dnssec/` is empty, unless you put a file there. The backup and
the restore already have the rules for it.

The key file of a zone is `secrets/dnssec/<zone id>/keys.toml`. A backup takes each one that reads
as the keys of its zone, sealed with the passphrase. The next and the older key files of a zone stay
out. The backup names each key file that it leaves out, with the cause. That can be a key file that
the server took away while the backup ran.

`tadoru zone signing import` puts a key of your own there, in a build that can sign zones, with the server
running or stopped ([`tadoru zone`](cli.md#tadoru-zone)). Once a key file is there, a backup without a passphrase is
refused. Make a backup after each import, because an older archive holds the older key or none. A key file
with a name such as `keys.retired-1.toml` is in no backup. If the parent zone can still name its key, copy
that file to a safe place yourself.

The serial witness says which zones were served signed. Where the archive has no copy of the
witness, for example because its part of the state file is damaged, the backup leaves out all the
keys. It writes the archive, says so with the repair, and ends with exit code 3. A backup that a
timer runs then shows as failed, although its archive is there and whole in all else. To repair it,
stop the server and start it again. The start makes the serial witness again where it does not read.
Then run the backup again. An older version refuses such an archive before it replaces
anything. A server with no `secrets/dnssec/` has no key to lose, so its backup ends with exit code 0
as before.

A restore puts a key of the archive in place only where this node has no key file of that zone. It
moves and replaces no key file of this node, because the key of an archive can be older than the
last change of the keys. It deletes one thing alone: a prepared key file, `keys.toml.next`, that is
in the way of a key of the archive and has nothing to lose:

| This node has, for the zone      | What the restore does                                                         |
| -------------------------------- | ----------------------------------------------------------------------------- |
| No key file                      | It puts the key of the archive in place, where the archive has one that reads |
| A key file that reads            | It keeps it, and leaves the key of the archive out                            |
| A damaged file                   | It keeps it, and leaves the key of the archive out. Nothing uses the file     |
| Keys of another zone             | The same                                                                      |
| No key file, and a prepared one that is empty or damaged, or that has the key of the archive | It deletes the prepared file, and puts the key of the archive in place |
| No key file, and a prepared one with another key, or one that it cannot judge | It refuses before it replaces anything, because that file can be the only copy of its key |
| A file that it cannot read now   | It refuses before it replaces anything. So it does for a file of a later version, and where `secrets/dnssec/` does not read |

With no passphrase, the keys of the archive stay out too. So do the keys of a zone that the restored
configuration does not have, and a key file that a later version wrote. Where a key of the archive
does not load and this node has no key that reads for the zone, the restore refuses before it
replaces anything, because the key can be good. Run it again. Where this node has such a key, the key
of the archive stays out. The preview says what stays at each place, what comes from the archive, and what is left out
and why.

To take the key of the archive in place of a file here, stop the server, move that file to another
name beside it, and restore again. The restore prints the command, with a name that no file has.
Where the path of the state root is not plain text, it says in words which file to move. Do that only where you know that the archive has the newer key.

Where a prepared key file refuses the restore, stop the server, and move that file to another name
beside it, as the refusal says. Then restore again. Where the file has a key of the same zone, look at
the DS records at the parent of the zone. If they name that key, give the file the name `keys.toml`
instead, where no file has that name. The restore then keeps it, and leaves the key of the archive
out. The refusal prints both commands, and neither replaces a file.

A zone that was served signed is held after a restore, and answers SERVFAIL. The preview and the run
print the steps that end each hold, in order. They depend on the key file at its place:

| The key file of the zone | The steps                                                                                          |
| ------------------------ | -------------------------------------------------------------------------------------------------- |
| It reads                 | Start the server, then serve the zone signed with it. Or end its signing, for example where the zone never was signed |
| It is damaged or foreign | Move it to another name with the server stopped, then go on as with no key file                    |
| There is none            | Run the restore again with the passphrase, where the archive has the key. Where a later version wrote that key, run it with that version. Else import or make a key, start the server, and serve the zone signed |

The ledger of an archive can have an override of a hold that did not end before the backup. Where the
archive has the proof of its end, the next start writes that end. Else the restore ends it as
unknown, because the other node can have carried it out after the copy of the ledger. The zone is
held in both cases.

The serial witness can stop the zone too. The steps then name its command first, with the server
stopped: `tadoru zone witness raise` where the zone is fenced or has no row after a loss, and
`tadoru zone witness reset` where its history has no serial left for a raise. For a fenced zone, the
raise has a serial 10,000 past the last one that the serial witness has, or the last serial with
room. This serial is an estimate, so ask each secondary for its SOA. Give a serial ahead of the
serial of each secondary: 1 to 2147483647 past it, where 0 follows 4294967295. After the raise and a
start, ask the server for the SOA of the zone, and compare its serial with the one of each
secondary. If the range of the step has no such serial, run the reset first, and then the raise. If
no serial is ahead of all of them, a secondary needs a fresh transfer, so delete its copy of the
zone there. For a zone with no row, the step has no number. It names the serials that this node
wrote for the zone, which are no proof of what a secondary holds. Where the server serves no zone at
the name, the raise needs `--max-expire` too. `tadoru zone witness accept` writes no row of a signed
zone, because the files hold the serial of the source. A frozen zone is thawed before you end its
signing. The step gives the thaw `--serial-bump` where the serial witness needs a new serial. Where
a damaged frame follows the freeze in the journal of the zone, the start stops the zone, and after a
restore no thaw and no command of the journal takes it. The steps then move the journal to another
name, and make an empty one with `tadoru zone journal remake`. The commands `tadoru zone signing`
that the steps name come with the build that signs zones.

A restore that stopped can have put a key in place. A restore over it keeps that key, says that it is
not known to be of this node, and holds its zone.

A restore opens the secrets of the archive in a directory `.restore-stage-*` of the state root, which
only the user of the server can open. Where a preview or a restore is killed, that directory stays
until the next restore or the next start removes it.

Change nothing below `secrets/` while a restore runs. A key that you move or copy there in that time
can be lost.

## What a restore does

A restore first opens the archive and the passphrase file. It then checks that it runs in a setup
that it supports, as [The supported setup](#the-supported-setup) says, and that neither of the two
is a file of a root, as [Where to keep the archive](#where-to-keep-the-archive) says. It does so
before it makes or narrows a root or makes a lock file. It checks
the MAC of the archive next, where it has the passphrase. It then checks the names of the archive,
as the rules above say, before it makes its staging folder. Before that check, it changes the disk
only in these ways:

- It makes a missing root, the default one or one of `--data-dir` with its missing parents, and
  narrows the mode of each root that stands.
- It makes a missing lock file under a temporary name, which it links onto the name, and gives a
  lock file of its user mode 0644, whether that widens or narrows it.
- With `--yes`, it removes the staging folders that a restore which stopped left in the state
  root, and a file or a link of that prefix too. The preview names them and removes none.

It then stages the archive and checks every checksum. The pointer `generations/current` must read as
the revision that the manifest of the archive restores, and that revision must hold a file below its
directory. It reads the configuration inside the archive's generations
with the server's own reader, and it opens the control database and the credentials database. So a
configuration or a schema that this build cannot read is refused before anything is replaced.

A pair of names in the revision that the archive restores refuses the restore on every volume. The
refusal names the two paths, where they meet, and the version that wrote the archive:

- Two files in two cases, as `A.md` beside `a.md`, are a pair that no build takes. Restore another
  archive.
- Two spellings of a directory, or a file and a directory in two cases, are a pair that a build of
  the version that wrote the archive takes, on a volume that tells case apart. One version names
  several builds, so check that build first with a preview of the restore. Then rename one of the
  two in its config root, back up, and restore that backup with this build.

A pair in an older revision of the archive refuses the restore too, and the refusal names
`--leave-out-clashing-revisions`. With that flag, the restore leaves such a revision out: it
writes no file of it, says so on a line, and removes that revision here. A rollback to it is
refused after the restore. The flag takes no pair of the revision that the archive restores.

Where a restore that did not finish left its mark, each of these refusals also names the archive of
that mark. The mark holds the path as its first run showed it, so check that it is that archive:

- Where the refused archive is another one, finish the restore of the mark first. Run its archive
  again with the roots, the passphrase file and the flags of its first run. Where it cannot finish,
  replace it with an archive that this build takes, with `--replace-unfinished`.
- Where it is the archive of the mark, run it again with the flags of its first run, such as
  `--leave-out-clashing-revisions`, without `--replace-unfinished`.
- Where the pair is in the revision that the archive of the mark restores, a build of before an
  upgrade can have begun that restore on a volume that tells case apart. Finish it with that build,
  with the roots and the passphrase file of its first run. Else replace it with another archive
  that this build takes, with `--replace-unfinished`, as
  [Replace a restore that cannot finish](#replace-a-restore-that-cannot-finish) says.

A zone frozen on this machine refuses the restore with the name of the zone and
`tadoru zone thaw`. The archive carries no journal, so the freeze would stay over the restore while
the restored revision serves other files. Thaw the zone, then restore. `tadoru zone thaw` with the
server stopped runs under the mark of a restore too, so the same way works for a restore that
did not finish. The preview shows its plan,
then names each frozen zone and when `--yes` refuses the restore for it.

The preview judges the serial witness and each frozen zone over scratch copies of the stores. The
copies are in the staging directory of the restore, a folder of the state root. The preview can
fail to write those copies, or find no room for what it writes on them. Then it says that it could
not judge them, and names each frozen zone from its journal. `--yes` makes no such copies. Free
space on the disk of the state root to see what `--yes` does.

A preview with no copy of the ledger also judges no stub zone. This happens where it could not
write its copies, or where the serial witness refused before the copy was made. It then names each
stub zone of the running configuration that has a journal file here. `--yes` refuses the restore
for such a stub where the restore changes it. A stub whose only trace of a journal is in the ledger
gets no line, because the preview opens no database of the node.

A stub zone of the running configuration can hold the journal of a primary zone. Such a stub
refuses a restore that changes it, or makes it a primary zone. The restore says `is a stub zone that holds
the journal of a primary zone` and what it found, before anything is replaced. The archive carries
no journal, so the journal would stay under the restored zone. Delete the stub first, in one of two
ways. Start the server, delete it with `tadoru zone delete`, and stop the server. Or, with the
server stopped, roll back with `tadoru config rollback` to a revision that does not hold it. Then
restore.

A restore that cannot tell which zones of the running configuration are such stubs is refused too,
with the reason. A restore that removes the stub, or holds it as it is, goes on. A stub over a
journal that ends in a freeze gives a warning there, because no thaw takes a stub. A run of a
restore that did not finish, with the same archive, makes these checks a warning. Its first run made
them before its mark, and the server does not start until the restore ends.

A frozen journal that no thaw of the running configuration takes stays over the restore as it is.
Three kinds are such:

- A journal of a zone that the running configuration does not hold.
- A journal with a damaged frame after the freeze.
- A thaw that waits for the next start.

The restore holds each such journal to the serial witness after it. The witness holds a serial for
the apex of its zone. Where that serial lies too far past the freeze for a thaw to pass it in one
step, the restore is refused with the way out that the zone allows here. A thaw, a cut and a
statement take a primary zone of the running configuration alone. The way out depends on the zone:

- For a zone that is not here, or that runs as a stub, the way out is an archive that does not hold
  it. The other way out is a primary made at its id first with the server running. The restore run
  again then names the way out of a primary.
- For a primary zone, the way out is the thaw. For a damaged journal it is the cut, the statement
  of the freeze, a start and the thaw.

A journal that does not say whether its zone is frozen, such as one that does not read, refuses the
restore too, wherever the apex of its zone has a row in the serial witness after the restore. With
the server stopped, run `tadoru zone journal cut` or `tadoru zone journal remake`. Then run
`tadoru zone journal settle-freeze` with `--not-frozen`, or with `--frozen-at <serial>` where the
zone was frozen. Then restore. For a zone that is not here, or that runs as a stub, the way out is
the one of the list above. Each refusal names the zone, and comes before anything is replaced.

For a zone with a signing policy, only a damaged frame after a freeze out of reach refuses the restore,
because the thaw of such a zone counts from its source alone.

A restore reads each journal file of the state root to find a freeze. It reads only a regular
file, and it follows no link at the journal, at the folder of its zone or at `zones`. A named pipe,
a socket, a device or a link in the place of a journal refuses the restore with its path. Put the
journal file itself in that place. Where what stands there is no journal of this node, move it
away. A link at the folder of a zone or at `zones` refuses the restore too: put the folder itself
there. This check comes before every other check of the journals and before anything is replaced,
and the preview names this refusal alone. Then restore.

A frozen journal inside the reach of a thaw gives a warning, and the restore goes on. The warning
says whether the restored revision holds the zone of the journal.

- If it holds the zone as a primary zone, the start after the restore reads the journal. A damaged
  journal stops the zone, and the warning gives the [steps that bring it
  back](troubleshooting.md#a-frozen-zone-whose-journal-has-a-damaged-end). A whole one serves the
  zone frozen where the restored [ledger](glossary.md#ledger) holds the history of that journal, as
  in an archive taken after the freeze. Else the start stops the zone until `tadoru zone journal
  settle-freeze` states its freeze.
- If it holds the zone as a stub zone, the start serves the stub, which reads no journal. The
  journal stays, for a primary zone made at that id.
- If it does not hold the zone, the journal stays, for a zone made again at that id.

A thaw that waits for the next start belongs to the running revision, which the restore replaces.

A revision that a thaw made records that thaw, and the archive carries no journal. A machine that
holds no journal of the zone, such as a new one, takes such an archive, and no thaw waits after the
restore. Its start stops the zone as for any journal that is gone, until `tadoru zone journal
settle-freeze` states its freeze. Then the zone serves its restored files.

Where a journal of the zone is here and does not hold that thaw, the restore is refused before
anything is replaced. The server could not record the revision of the restore after its files.
Where the thaw waits for the next start on this machine, start the server first, so that it
appends the thaw, then restore. Where a start cannot append it, such as after a damaged frame or for
the thaw of another machine, take one of these ways:

- Restore an archive of a revision made after that thaw.
- Restore an archive of a revision from before it.
- Restore onto a machine with no journal of the zone.

An older build did not check this. Its restore stopped after its files, with its mark, saying
`the files are restored and the revision could not be recorded`. Keep that server stopped, and do
not delete `restore-unfinished` by hand: a start would then take the configuration files from
before the restore as edits. This build does not take the state root of such a build, which holds
`owner.sqlite` and the files of the stores of that build, and no run replaces its restore. For such
a node, keep the server stopped and the state root as it is, make a separate empty directory, and
restore an archive into it with `tadoru restore <archive> --state-dir <that directory>`, without
`--replace-unfinished` and first without `--yes`. That run writes the config root that it is given,
so give it its own `--config-dir` where the config root here must stay.

A restore also compares the files of one generation against each other. A group that names a source
that `blocking.toml` does not define is refused here too, and nothing in your state root is
touched. [Troubleshooting](troubleshooting.md) has that refusal and the way out.

An older build could write a revision that records a file under a name that the config root
skips, such as `.notes` or `notes~`. The restore says so on a line of its own, with the
revision it records, which leaves that file out. A file at that path in the config root is left as
it is, and none is made where there was none.

A restore of a revision with `enabled = false` in `blocking.toml` says on a line of its own that
blocking is off for every client. The server warns of it again at its next start.

An older generation of the archive, which a rollback can make active again, is checked with less
than the newest one:

- A `[[forward]]` or a stub zone can sit below a cut that its zone files lack. This does not
  refuse it, because an update can have added that cut to the journal of the zone.
- Its stub zones are not checked against its zones.
- The rules of an ANAME that read `node.toml` do not run for it.

A later rollback to such a generation checks the whole generation against the zones as they are
then. It can refuse it, because the archive carries no journal.

An `http_trust`, an `api_trust` or a `proxy_protocol_from` can hold every public address of a
family in its allow entries, such as `["0.0.0.0/0"]` or `["2000::/4"]`. An older build took them.
Such a generation is not refused for it either. The generation that the restore
makes active is refused for it. So is a later rollback to the earlier generation, with the message
that [A list of proxies the server will not take](troubleshooting.md#a-list-of-proxies-the-server-will-not-take)
gives. A refusal of a generation of the history names it, such as `generations/4/node.toml`.

An archive from before the upgrade that refuses a `path` the config root skips is taken the same
way. Its earlier generations can hold a source whose `path`, such as `.local-list`, names a file
that no revision holds, and the restore takes them. A later rollback to such a generation is
refused, with words that say to choose another revision. The generation that the restore makes
active is refused for it, naming `generations/<revision>/blocking.toml`. Before you take a backup
for such a restore, make the change of
[A blocklist this server will not take](troubleshooting.md#a-blocklist-this-server-will-not-take)
as one revision.

Then the preview says what the restore will replace and what it will delete, and replaces nothing.
`--yes` is what makes it write. Read the deletion list. A file in your state root that the archive
does not have is a file the restore removes. So is a directory that the archive does not have,
such as that of a revision after the archive's. The preview names those directories after the
files. A restore of an older archive over a state root with later revisions then finishes. The
revision that records it is the one after the last revision of the archive.

A directory that would go can hold an entry that is neither a file nor a directory, such as a link.
That stops the restore before it writes anything. The preview names it under `this cannot remove`. The restore
removes and writes each file relative to a directory it opened, and follows no link.

Right after it takes the state root's lock, a restore takes `auth.gate` and `auth.lock` in the
state root. A preview does too. Each holds them until it is done. An `accounts` command holds the lock
while it runs, and refuses while a restore holds either. So no account changes while the restore
can replace `state.sqlite`. Where an `accounts` command runs, the restore waits for it, and says so
on standard error. A new `accounts` command is refused while it waits.

A retry of a restore that stopped needs the passphrase file of the first run, where the first run
had one. A run without it would leave the credentials and secrets that the first run had not
reached.

With `--yes`, a restore takes `prune.lock` in the state root after it reads its passphrase and
stages the archive, before it finishes a publication of a state file, and before its mark. It holds
it until it is done. It takes the lock in the state root that it opened, and refuses where the path
names another directory after the wait. A backup that started beside the server and still copies
holds that lock. The restore waits for the backup to finish, and says so on standard error. The
restore keeps `prune.lock` in place. A preview takes no such lock.

A preview is not a read-only command. It makes the three roots if they are absent. It
takes the state root's lock. It makes the empty `auth.gate` and `auth.lock` where they are
missing. So a preview against an empty path leaves the directories behind.

Run a restore as the user of the server, with the server stopped, as `tadoru zone export` runs.
The files that a restore writes belong to the user that runs it, and the server cannot open files
that root owns. So a restore as root over a state root that another user owns is refused. A
restore follows no link that is in the state root, and no link put in place of a directory that
it opened. It does not guard against another writer in the state root or its parent while it
runs. A restore as the user of the server, with the server stopped, has no such writer.

Before its mark, a restore holds `state.sqlite`, `state.sqlite-wal`, `state.sqlite-shm` and
`state.sqlite-journal` of the state root each to a regular file with one name, or to no file. The
state file holds the ledger. There are three reasons:

- A link sends each read of the ledger and the move of the file aside to the file it names,
  outside the state root.
- A file with a second name is one file under both names, so a change here changes the file under
  the other name too.
- A directory, a pipe or a device at that name is no state file, so a restore can neither keep its
  ledger nor replace it.

[Troubleshooting](troubleshooting.md) has the message of each.

After it writes, the restored configuration becomes a revision of its own, which is also
what writes your config root.

A zone that took dynamic updates keeps them in its journal, and the archive carries no journal.
So the revision of a restore cannot say which updates the restored files hold. It lists such a
zone in two cases:

- The archive's revision marked or listed it.
- Its journal ends short of what the restored ledger knows, or is gone, as on a new
  machine.

A listed zone serves the records of the restored files and takes no update. Every update in its
journal that the restored files do not hold is gone from it. On a new machine such a zone has no
journal at all, and it comes back in two steps:

1. The first start stops the zone with `freeze-uncertain`, because its journal is gone and it can
   have held a freeze. Stop the server, run `tadoru zone journal settle-freeze <zone-id>
   --not-frozen`, and start the server again.
2. The zone then serves its files, and its reason is `the journal is missing, and the revision lists
   the zone as unmarked`. It takes no checkpoint and no update. Stop the server, run `tadoru zone
   journal remake <zone-id>`. Then run `tadoru zone journal settle-freeze <zone-id> --not-frozen`
   again, because the remake cannot read the journal that it replaced. Start the server.

The zone then serves its journal and takes updates again. A zone at its files keeps a record past its
expiry time until then, because the expiry sweep passes over it. A rollback reads a zone with updates
the same way.
[A zone that answers SERVFAIL, or takes no update](troubleshooting.md#a-zone-that-answers-servfail-or-takes-no-update)
says what each state of a zone means.

A server that answers DNS-01 adds a TXT record for each challenge, and removes it after the
order. `pki/acme/challenges.toml` lists each such record until its removal commits. The
control database keeps the add of each one. The archive carries both, each as it was at its own
moment, so at its end a restore holds them to each other:

- A record that the control database still holds and the file does not list gets a line. The
  server then removes it, or finds it gone.
- A line whose add the control database does not hold goes. Its record is listed.
- Each other TXT record at the name of a challenge in `acme_names` is listed too. One example is a
  record that a checkpoint of the zone wrote while a challenge stood.

A listed record can be yours, or another ACME client's. So check each one before you delete it.
The restore deletes none of them, and a start lists nothing. The list reads the zone files that
the restore put back. It does not read the journal of a zone, so a record that only a journal holds
is not on it.

Without the passphrase, `pki/` stays sealed in the archive, so the lines on this machine are held
to the restored control database instead.

Without the passphrase, a restore does everything else. It leaves the sealed secrets alone on
disk, and says how many stayed in the archive.

A restore that puts the credentials database back ends the sessions the archive carried. A
session is a cookie one server issued, and the machine you restore onto never issued it.
The accounts stay, because carrying them is what the archive is for.

The accounts come back as the archive holds them, with their passwords and their API tokens. A
password that changed after the archive was made comes back as the old one, and so do the tokens
that the change ended. So after a restore, set again each password that changed since the archive
was made, for example one that changed after a leak.

A recovery code of a second factor that somebody used after the archive was made works again too,
because the archive does not know of that use. So each person with a second factor makes new
recovery codes after a restore. A code of a phone lives for a minute and a half at most, so an old
one does not come back.

A restore without the passphrase leaves that database alone, so the accounts and the
sessions you have now are the ones you keep.

The ledger keeps the stored answers of changes of records through the API, apart from the
commands of those changes in the audit. A restore puts back the stored answers of the archive and
closes them at once, whatever their time. A settled answer of the archive is never sent again for
its key. A change of the archive that was still pending never replays its answer. The commands
of those changes stay in the audit by its own rules.

Closing the answer of a key is not the end of its change: a change of the archive that was still
pending stays pending after the restore. The archive carries no journal, so the restored
configuration does not read the journal of the change, and nothing says whether it landed. Its zone
takes none of these until a later build of this server settles the change: an update, a change of
records, a checkpoint, a freeze and a thaw. `tadoru health` names the zone and the change.

An archive that carries no ledger keeps the one of the node, which the new state file takes. The
restore closes the stored answers of that one the same way. A restore refuses an archive whose
stored answers it cannot close, before it replaces anything.

After a restore, a request of `POST /api/zones/{id}/records` under a key of the archive answers by
what the archive kept for that key:

- A settled answer, a `200` or a refusal of `404`, `409`, `422` or `500`: the key is new. The
  request runs again against the restored zone, and answers what that run gives. An `If-Match`
  read before the restore is usually `409` `version-moved`, because the restored zone has no
  journal.
- A change that was still pending: its zone is held. A request of that zone answers `503`
  `unsettled` with the command, until a later build settles the change. The same key with other
  lines answers `503` `recovery-owed`, which says that a restart does not clear it.
- A `429` or a `503`: the archive kept nothing, so the request runs as a new one.

The commands of dynamic updates, of ACME, of aging, of serial witness moves and of expiry sweeps in
the ledger carry a stamp. The server writes it after a command finishes, and deletes the
command by it. A restore brings the stamps of the archive, or none from an archive of an older
build. The first start after a restore deletes none of those commands in its first 7 days and 1
hour. It stamps the commands that have no stamp, up to 1,000 a batch from its first batch on. Each
command then waits 7 days and 1 hour from its own stamp. The start brings each stamp that is ahead
of its own clock back to that clock. So a repeat of an id still gets its first answer for at least 7
days. An archive with no ledger keeps the ledger here, with its stamps.

### What a restore does with the client secret

The client secret of an outside login is the file `secrets/shared/oidc_client_secret` of the state
root. What a restore does with the file on this machine follows the archive:

| The archive                                            | The client secret on this machine      |
| ------------------------------------------------------ | -------------------------------------- |
| Holds a client secret, and the passphrase opens it     | The one of the archive takes its place |
| Holds other secrets in `secrets/` that the passphrase opens, and no client secret | The restore removes it |
| Holds secrets, and you give no passphrase              | It stays as it is                      |
| Holds nothing in `secrets/`, or keys of signed zones alone | It stays as it is                      |

If the restore leaves the file or removes it, the preview says so with the path of the file. The run
with `--yes` says so again when it finishes. No line holds the value. If a run stops and you run the
same archive again, the second run says no line for a file that the first run removed.

After a restore, make sure that the client secret is the one that your provider has now. An archive
can hold an older one. The file holds the provider that the secret was written for, and the server
sends it to no other. So if the restored configuration names another provider, write the secret
again.

A rollback of the configuration changes no secret. It does not bring back an older client secret,
because no revision holds one.

A restore looks at each directory of secrets that it writes into, and at each directory above it,
before it changes anything. This is for `secrets/`, `pki/` and `cluster/`. The preview and the run
are refused if one of these is true:

- The directory belongs to another user than the user of the restore. Give the directory to that
  user, and run the restore again.
- A link or a file stands at the name of the directory. Remove it by hand, and run the restore again.
- A link or a directory stands at the name of the client secret. Remove it by hand, and run the
  restore again.
- A link or a directory stands at the name of a secret in `secrets/node/` that the archive puts there.
  Remove it by hand, and run the restore again.

The run gives these directories the mode 0700. It does not change the mode of another directory
there. For example, if the archive holds no client secret that the passphrase opens,
`secrets/shared/` keeps its mode, and a start still refuses it if that mode is wrong. If a restore
stopped right after it made a directory, that directory can be closed to its owner. The same restore
with `--yes` sets the mode and finishes.

### What a restore does with the second factors

The state file holds the secret of each authenticator app, sealed with the key
`secrets/accounts/seal.key`. The accounts and this key belong together. So a restore takes the key of
the archive only where it also takes the accounts of the archive:

| The archive                                              | The accounts   | The key         |
| -------------------------------------------------------- | -------------- | --------------- |
| Has a passphrase and holds the key, and you give the passphrase | Of the archive | Of the archive |
| Has a passphrase and holds no key, and you give the passphrase  | Of the archive | Of this machine |
| Has a passphrase, and you give none                      | Of this machine | Of this machine |
| Has no passphrase                                        | Of the archive | Of this machine |
| Holds no accounts                                        | Of this machine | Of this machine |

An archive without a passphrase on a new machine brings the accounts and no key. Then no code of an
app logs these accounts in.

Before it replaces anything, the restore tries each second factor with the key that the machine will
have. The preview does the same. It says how many apps still work, and it names each account whose app
does not. The restore is not refused for this. Such an account keeps its second factor. Each person
needs a recovery code, or you run `tadoru accounts totp-off NAME` on the host.

If the mode of the key file or of a directory above it is wrong, the restore cannot read the key of this
machine. Then it says so and names no account, because the restore itself can correct the mode of a
directory. The next start tells if the key reads.

If the archive replaces another key of this machine, a line says so. No copy of the old key stays. The
state file that goes aside then holds second factors that no key opens. To keep the key, make a backup
with a passphrase before the restore.

### Replace a restore that cannot finish

A restore that stops leaves its mark, and only a run of the same archive finishes it. Where that
run cannot finish, because the archive is lost, damaged, or refused by this build, restore another
archive over it with `--replace-unfinished`:

```bash
# Say what the run replaces, and replace nothing.
tadoru restore other.tar.gz --replace-unfinished
# Do it.
tadoru restore other.tar.gz --replace-unfinished --yes
```

The run reads the mark before it changes anything, and again under its lock. It refuses with
nothing changed where no restore stands unfinished, where the restore that stands is of this
archive, and where a copy of the archive of that mark lies in the state root or the config root,
since the run could delete it. Move such a copy out of both roots first. Under the lock it refuses,
with nothing replaced, where it would leave a file of this archive sealed, where the archive carries
no accounts or no ledger, and where the secrets hold a file that the other restore may have put
there and that this archive does not replace. Each refusal says what to do next. The last one names
each file or directory to move out of the state root. Move only those. Leave `secrets/dnssec/`, the
keys of the signed zones, in place.

A publication of a new state file that the other restore left between its steps is finished
first, and with `--yes` the list of the redactions comes after it. Where the archive places the
query log, a preview over such a publication says no list, and says that the list comes once that
publication is finished. The thaw of a frozen zone with the server stopped works only once no
publication waits, and a run with `--yes` finishes that publication before it checks the frozen
zones, so it names the thaw only then. The list is the one of the first run of the
restore that stopped. Where that run judged it against another archive, the run says it stripped,
with each record whose value can come back. Where that restore placed no tree of the query log,
the run reads the node as a first run does. A run that places no tree refuses where the other
restore may have started to replace the query log: use an archive with the query log, from
`tadoru backup --include-telemetry` with the query log on disk.

After a stop, the mark that stands decides the next run. Where it still names the archive of the
restore that this run replaces, preview the takeover again with `--replace-unfinished`. Where it
names this archive, run this archive again without the flag, which finishes it. The words of a run
that stopped because the state root moved say which of the two it is.

Stay on a build that has the flag until the restore finishes, on a node like a Raspberry Pi that
follows the releases too. A build before the fourth form of the mark refuses this mark as the
mark of another archive. A build that reads the fourth form and has no flag can run the same archive
again, but cannot replace the restore.

Where nothing else works, and always for a state root of the layout of a build before the state
file, keep the server stopped and the state root as it is, make a separate empty directory, and
restore an archive into it with `tadoru restore <archive> --state-dir <that directory>`, without
`--replace-unfinished` and first without `--yes`. That run writes the config root that it is given,
so give it its own `--config-dir` where the config root here must stay.

### Where to keep the archive

Keep the archive and the passphrase file outside the state root and the config root. A restore
deletes and replaces files in both, so it could take its own archive. It refuses an archive or a
passphrase file that is a file of either root, in the preview too, before it changes anything:

```
this restore is refused: the archive ./data/state/before.tar.gz is the file /srv/tadoru/data/state/before.tar.gz of the state root, by its path, by a link or by a hard link. A restore deletes and replaces files there, so it could take that file. Copy it to a directory outside both roots, and run this again with the copy. Nothing was changed.
```

The restore tells a file by its device and its inode, not by its path. So it also refuses a path
that reaches a root through a link or through a bind mount of a root, and a file outside the roots
that has a hard link inside one. That holds under any name, also one that the restore would leave
alone. A copy is another file, so it passes.

A FUSE file system that mirrors a root, or a second mount of a network share, can give the same file
another device, and the restore does not see that. Do not give a path through one.

**Do not move or link the archive or the passphrase file into either root, or from one directory of a
root to another, while a restore runs.**
The restore searches the roots once, at its start. It looks again only where it removes the staging
folders that a stopped restore left. If it finds an entry there that is one of the two files, it stops,
keeps the file, and says what it removed before. It does not look into a staging folder that it cannot
read: that folder stays, and the restore goes on. No later step looks.

The restore reads both files through the files that it opened at its start. So another file that takes
one of the two paths later changes nothing.

The start of a restore has these rules too:

- The archive is a regular file. A pipe, a device or a directory refuses. A link to a regular file
  is fine.
- The passphrase file is a regular file or a pipe, such as `--passphrase-file <(command)`, or
  `--passphrase-file /dev/stdin` behind a pipe. The restore reads the pipe once, and waits until its
  writer opens it and closes it. A terminal, a device or a directory refuses.
- The path of the archive holds no control character, such as a line break, since the mark of a
  restore names the archive on one line. Give the archive another name.
- The search passes over a directory of a root that the user of the restore may not open, such as
  `lost+found` at the top of a volume, and a line that starts with `warning:` names it. The restore
  does not know what is in there, so keep both files out of it.
- Where an entry of a root does not read for another reason, the restore refuses and names it, as
  it cannot tell whether one of the two files is there. Repair the entry, or move it out of the root,
  and run the restore again.

## The supported setup

A restore judges each file that it leaves by its path under the state root or the config root.
Some setups give one file two paths, and then the judgement of one path does not hold for the file.
So a restore supports this setup, and refuses any other before it changes anything:

- The user of the restore owns each root, and neither its group nor other users can write it. Run
  the restore as the user of the server, and give each root the mode 0700 or 0750.
- No mount point lies below the state root or the config root. A root on a volume of its own is
  fine.
- The two roots do not overlap: neither is the other, lies inside the other, or is a bind mount of a
  directory of the other.
- The volumes of both roots tell case apart: `a` and `A` are two names.
- The restore runs on Linux. On macOS it refuses for now: it cannot read the access control list of
  a root from the open root, so it cannot tell whether another user can change the root. A volume
  of macOS mounted with no owners refuses with its own reason.

The refusal names the reason and the setup that is supported:

```
this restore is refused: /srv/tadoru/state/pki/m is a mount point under the state root /srv/tadoru/state. A restore supports this setup: two roots that the user of the restore owns and others cannot write, no mount point below the state root or the config root, two roots that do not overlap, and volumes that tell case apart. Nothing was changed.
```

The restore checks the setup four times: by the paths of the roots before it makes them, after it
takes the lock of the state root, after it waits for a backup that still copies, and right before
its mark. A refusal at the first ends with `Nothing was changed.`, or it names a probe that stays. A
refusal at the second says that a root, a lock file or a mode that the run made stays. A refusal at
the last two ends with `Nothing was replaced.`, or, where the mark of an
earlier run of the restore stands, with the words that the mark stays and the server does not start
until a run of the archive finishes. Off Linux the first check refuses by the path of the state
root, before the restore makes a root. Two roots that the restore would make below two bind mounts
of one directory refuse too, as they would be one directory. To tell case apart, the check
makes a directory `.tadoru-probe-<16 hex digits>` at the top of each root, with one empty file in it,
and removes both at once. It removes the directory only where it is empty, so it never removes a
file that another put there, and a refusal names a probe that stays. A crash in between can leave
one such directory. Delete it. The walk of the config root skips it.

The check has limits:

- It reads the mounts of its own mount namespace. Run the restore in the mount namespace of the
  server. A unit with bind paths of its own runs the server in another one.
- On Linux it needs a kernel of 5.8 or later, which gives the mount ID of an open directory.
- A mount made after its last check is not seen. Make no mount under a root while a restore runs. A
  restore can delete the files below such a mount, also the signing keys of another directory.
  With no `openat2`, it can sync the directory of such a mount in place of the one of a zone, so a delete
  there can come back after a power loss.
- A directory under `zones/` that a folding file system takes for the directory of a zone, but whose
  name differs in more than case, such as by an invisible character, is not found, and its files stay.
- A FUSE file system that mirrors a root has a device of its own, and is not seen.
- A directory inside a root that folds case of its own, as `chattr +F` makes on ext4, passes the
  check. The check of the PKCS #12 file reads that flag on the directories of the file and of its
  password.

## The PKCS #12 file and its password

A restore with the passphrase replaces the secrets here with those of the archive, and so the
password `tls_pkcs12_password`. The PKCS #12 file that `tls_pkcs12_file` names is not in the
archive, unless it lies in a directory of the state root that the archive carries, or in the
config root. Where the file changed since the backup, the password of the archive may not open it,
and the next start stops.

So before its mark, the restore reads the file that the next start will read at that path, as the
restore leaves it, and tries the password of the archive and the password here on it:

- Where the password of the archive opens it, the restore goes on.
- Where only the password here opens it, the restore is refused.
- Where the restore cannot tell what the next start reads, it asks for `--replace-pkcs12-password`.
  It cannot tell where the path passes more than 32 links or a loop, or depends on the process that
  reads it (`/proc`, `/dev/fd`, or a procfs mounted at another path), or reaches a directory of a
  root by another path, such as a bind mount of a directory of a root or of the whole root. It also
  cannot tell where the path lies inside a root through a link or `..`, or where a step of the
  restore writes, moves or deletes the name. Nor can it tell where a link, or an entry that is
  neither a file nor a directory, stands at the name of a file that the archive puts in the state
  root, or on the way to it: the restore refuses to write there after its mark. It cannot tell a name that the walk of the config root skips,
  a directory that folds case, or a name outside ASCII on a volume that takes two Unicode forms of
  one name for one name. Nor can it tell where the directories of the secrets, as the restore
  leaves them, fail the start, or where the password here or the file does not read.
- Where the restore deletes the file, and the password here opens it or does not read, it asks too:
  save both.
- Where the password that the restore leaves is proven not to open the file, the restore is
  refused too: the next start would stop. That holds for a password here that the restore keeps,
  for no password at all where the file needs one, for one where only the empty password opens the
  file, and for a password of the archive that does not open it. It holds at a path outside the
  roots, which the restore leaves as it is. `--replace-pkcs12-password` does not let such a run go
  on. `--restore-needs-pkcs12-password` does, and its line says that the start stops until the
  password that opens the file is set, with `tadoru secret set tls_pkcs12_password`, or cleared
  where the file has none.
- Where no password is set here and no file is there, a line says so, and the restore goes on.

A file in the config root has two outcomes: the file that the projection of the restored
configuration writes, and the file there now, which stays if the projection stops before it. The
restore judges both, unless both are regular files of at most 64 KiB with the same bytes. A file
there that the generation lacks can be deleted by the projection, so a line says that the restore
can delete it. A projection that replaces a file that the server did not write keeps a copy in
`overwritten/` of the state root, but none of a file that the server wrote.

The check reads the file and the passwords again right before the mark, after any wait for a
backup, and a run again of the same archive checks again. The check covers the file of the restored
revision alone. Pause every job that rotates the file, a link on its path, or its password, from
the start of the restore to the next start of the server.

A restore changes `secrets/node/tls_pkcs12_password` last, after every other file that it puts in
the state root is in place and on disk, a PKCS #12 file in `secrets/` too. So where a run stops
before its end, by a crash or a write that fails, the old password stays beside the old PKCS #12
file, and the run again checks that pair again. The check of the free room before the mark counts
the blocks of that password as taken, since the restore frees them after every other write.

A name that ends in `.restoring`, in any case, is the temporary name of a file that a restore
places. A backup leaves out no file by its name: it refuses a secret with such a name, and a
revision that holds a file of the configuration with such a name. It refuses before it writes or
replaces the archive. If the file is the leftover of a restore that stopped, run that restore again,
which clears it, or remove the file. Else rename it. Then back up again. A restore refuses an archive
that holds such a name, before it changes anything. So the restore clears that name only of a
leftover of a run that stopped.

A refusal, and a request for the flag, say why, and give the ways on:

- Where the archive allows it, restore without `--passphrase-file`: the secrets here stay, and so
  does this password.
- Or save a copy of `secrets/node/tls_pkcs12_password` of the state root, and of the PKCS #12 file,
  in a directory that only you can read, with mode 0600 on each file. Then run again with
  `--replace-pkcs12-password`.

A run with `--replace-pkcs12-password` replaces the password and says why, before its mark. Where
only the password here opens the file, the password of the archive does not, so that run needs
`--restore-needs-pkcs12-password` as well. Once it finishes, start the server. If the start stops because no password opens the file, put your saved
copy of the file back at its path. Then set your saved password with
`tadoru secret set tls_pkcs12_password`, and start the server again. `tadoru secret set` does not
check the file. The projection or the archive can leave a file that the password of the archive
opens: then the start works, and the saved copies are not needed.

### A staged password

A change of the PKCS #12 file and its password through `PUT /api/node/pkcs12` keeps the new password
beside the one in place, in `secrets/node/.tls_pkcs12_password.staged.<id>` and
`secrets/node/.tls_pkcs12_password.pair`, until the revision is in force. The server settles a
staged password that a crash left at its next start, and every 30 seconds while it runs. While one
is there:

- A backup refuses, and writes nothing, so no archive holds a staged password.
- A restore refuses at the start of its run, before it reads its passphrase, and changes nothing.
  A restore of an archive that holds one is refused too.

Beside a running server, wait for it to settle the staged password. It tries every 30 seconds, and
its log says what it did, or why the staged password stays. With the server stopped, start it once,
so it settles it, or run `tadoru secret set tls_pkcs12_password`, which settles it first. Then run the
backup or the restore again.

A restore without the passphrase keeps the password here. Where the restored revision names a PKCS
#12 file that this password does not open, after a change of the file and its password since the
backup, the restore is refused: the next start would stop. Give the passphrase, so the password of
the archive comes back with the file. Or give `--restore-needs-pkcs12-password`, and set the
password that opens the file with `tadoru secret set tls_pkcs12_password` before the start.

`prune.lock` stays in the state root while the server runs. Where somebody removed it, a change of
the password refuses with 503 `secret-unwritten`. Let a backup that runs finish, because it can
still hold the lock of the file that was removed. Then restart the server, which makes the file
again.

## The serial witness

A secondary server follows a zone by its serial, and takes a serial only where it is ahead of the
one it holds. The serial witness, the part `serials` of `state.sqlite`, holds the first and the last
serial that each apex served on this node, so that no serial goes back. It belongs to this node, so
a restore never replaces it. The restore merges the copy of the archive into it, row by row:

- An apex with no row here takes the row of the archive.
- An apex whose rows share one first serial keeps the last serial that is ahead.
- Two rows with another first serial meet two histories of one apex, and only you can say which
  one its secondaries follow. The row keeps the first serial of this node. It stops its zone with
  `witness-fenced` until `tadoru zone witness accept` or `raise`.
- A row whose zone stops with a fence or with the mark of a spent history keeps that.
- Each apex keeps the later of the two whole-zone times. That is the time until which this node
  answers an incremental transfer with the whole zone. The apex also keeps the old serials of both
  sides. These are the serials that its zone must serve past first, as the shortest range that
  holds both. An archive from a build before this one does not know its old serials, so its apex then
  waits for `tadoru zone witness raise`.
- A whole-zone time whose deadline passed comes in from the archive while either side holds a row
  of its apex.

The part also has tables for DNSSEC signing. The restore has these rules for them:

- An apex that either side served signed, or that either side held, is held. It answers SERVFAIL until a person
  ends the hold, or until the server ends it because the parent shows the keys of this node, as
  [Configuration](configuration.md) says.
- A restore that stopped before its end can have put each key file here into its place. So the next run also holds
  each name whose key file is here, unless this node signed with that key. That can be a zone that was never signed.
  The way out works only in a build that can sign a zone. Start the server, and give the zone the table `[signing]`
  with `enabled = true`. Its `algorithm` and `split_keys` must fit the key file that is there, or `--serve` is
  refused. Then run `tadoru zone signing override <apex> --serve`. The server signs the zone with that key file.
- A decision about signing that did not finish ends here, and the rest of its work is cancelled. What it changed
  before the restore stays. This holds for the decisions of this node and for those of the archive.
- The archive can replace the ledger of this node. The result of a decision of the archive then comes in where the
  ledger of the archive has the row of the same change. A backup copies the ledger before it copies the serial
  witness, so a decision that began between the two copies has no such row. Its result stays out, and the preview does
  not name it.
- One gap stays. If the server wrote a result into its ledger between the two copies, and then deleted the decision,
  the archive has neither. After the restore, that command reads as not carried out, though the server carried it out.
  Only this word is false: the holds and the serials come from the copy of the witness, which has the change.
- An archive with no readable copy of the witness does not say which zones were served signed. The restore then marks
  these facts as lost. It also does so where neither this node nor the archive has a witness and a key file is here or
  in the archive, or where the archive says that the backup left the keys out.
- Each wait of a change of keys goes, so the wait starts again.

The preview prints each hold, each decision that ends, and the mark of the lost facts. For each decision it says
whether it was of this node or of the archive. It does not print the waits.

The revision of the restore then judges each restored zone against the merged rows, as a start does.
A zone backed up at serial 100 that served 105 since comes back at a serial past 105, with the
records of the archive. The preview with no `--yes` prints what the merge would change: which zone
moves to which serial, and which zone stops and why. It changes no name, byte or mode of a database
file in the state root, or of its side files. It runs on copies of the state file. It can make a
missing root and the lock files of the roots.

On a new machine, with no witness of its own, the restore makes one with the mark of a lost
history. So each restored zone comes in fenced, and answers SERVFAIL until `tadoru zone witness
accept` or `raise` with the server stopped. The machine cannot tell which serials the secondaries of
the old one hold. Read them with `dig soa @secondary <apex>`, and `raise` an apex where a secondary
holds a serial ahead of the zone. For a signed zone, only `raise` ends the stop. An archive of a node
whose witness was lost carries that mark,
and a restore keeps it. An archive with no copy and no mark onto a node with no witness and no
mark makes none. The next start is a first start, which starts the history of each zone at the
serial that it serves. A lone `state.sqlite-wal`, `-shm` or `-journal` with no state file says
that a state file stood, so the restore reads it as a lost witness, with the mark or without it.

Before its mark, the restore decides the witness from what stands on this node, the copy and the
mark of the archive. The state file that the restore writes holds that decision from its first
publication, so a run again after a stop reads the same witness. Where a start or a restore left a
publication of the state file unfinished, the run with `--yes` finishes it first, and then reads
the witness. The preview finishes nothing, and reads the witness from a copy of the file that the
finish would put in place.

Before its mark, the restore also reads the witness of this node. It settles each command of
`tadoru zone witness` that did not finish, and runs the merge on a copy, so a refusal replaces
nothing. After the files are in place, it merges the copy. A merge that refuses then leaves the
mark of the restore, and the same archive run again takes it up.
[A restore that the serial witness refuses](troubleshooting.md#a-restore-that-the-serial-witness-refuses)
lists each refusal and its way out.

The serial witness holds for the commands of this server alone. Do not copy, edit or roll back
`state.sqlite` by hand. Use `tadoru restore`. Two losses go round it, and the witness cannot see
them:

- A copy of `state.sqlite`, old or from another node, put into place by hand. It reads as
  valid, and misses what this node served since. `tadoru restore` brings a copy in the supported
  way.
- A snapshot of the whole state root put back, by a VM or a file system such as ZFS. It takes
  `state.sqlite`, with the ledger and the witness, and the journals back together, and each zone
  goes back with no word.

## Notes, expiry times and the way back

The comment and the expiry time of a record are in the archive where the files of a generation
hold them. A note that the journal took after the last checkpoint is not in the archive. A restore
loses it, as it loses an update after the last checkpoint. Run `tadoru zone checkpoint
<zone-id>` before a backup to carry the notes of the journal too.

A restore keeps the `aging.clock` of the state root that it writes, the file of the
[zone clock](glossary.md#zone-clock). It puts none of the archive in its place. So a restore onto a
state root with no such file, such as a new machine, starts with none. Where a zone has
`record_expiry`, the server then holds the zone clock until `tadoru zone clock resume`, and no
record expires until then. A restore over a state root that has the file keeps it, and the clock
runs.

A zone that a restore lists serves its restored files and takes no change, and the expiry sweep
passes over it. So a record past its expiry time stays until the zone serves its journal again, as
the way out of its reason says. [Troubleshooting](troubleshooting.md) names the way out of each
reason.

### Going back to an older build

Before you upgrade, make a backup with the older build, because only an archive of the older build brings
you back.

Do not run an older build on the state root of this build. This build keeps the ledger in the part
`control` of `state.sqlite`. The build before this one kept the ledger in a file of its own, which
this build never opens and leaves as it was. No check makes such a build refuse the state root
of this build, so it can start on its own old files and serve what they held. An older build also
refuses the new settings of `zone.toml`, and reads a journal frame with notes as damage. So the way
back takes the older binary and a fresh state root.

Versions 0.1.0-alpha.5 and 0.1.0-alpha.6 keep the ledger in `state.sqlite` too. They refuse the state root
of this build and an archive of this build, also of a node that signed a zone. They change and place no
file. Their way back is the same:

1. Stop the server of this build. Move its state root aside, and keep it unchanged.
2. Install the older binary.
3. With the older binary, restore an archive that the older build made. Restore it into a new, empty
   state root and a new, empty config root.
4. Start the older server on the new roots.

After step 3, a zone with a row of the serial witness is stopped, because the new state root does not
know which serials its secondaries have. A secondary took later serials from this build, so it ignores a
zone that comes back behind them. With the older server stopped, do this before step 4:

- For each zone with a secondary, ask each secondary for its serial, such as with `dig soa @secondary
  home.arpa`. Raise the zone to the highest one with the older binary: `tadoru zone witness raise
  home.arpa 2026122701`. After step 4 the zone serves one serial past it, and each secondary takes it.
- Then run `tadoru zone witness accept` for the zones with no secondary.

The restore loses each change after that archive. Step 3 needs the new roots, so that the older
build finds none of the files of this build. The journals
of the state root of this build stay in it, apart, and no build reads them. Each zone that took
updates comes back as on a new machine.

A build from before the merge of a zone file also keeps the ledger in a file of its own, so the
same way back holds for it: a fresh state root, never the one of this build. Nothing is known to
refuse the root of this build to that build, or to its restore, so step 1 is yours to keep.

A build from before allow lists also keeps the ledger in a file of its own, so the same way back
holds. Such a build does not know `action` of a source or `enabled` of `blocking.toml`, and holds
each file of the config root to 4 MiB. You can take the configuration of this build along, rather
than the one of an older archive. While this build runs, first make the changes that
[`blocking.toml`: the lists this server blocks from](configuration.md#blockingtoml-the-lists-this-server-blocks-from)
names for an older build. Then start the older build on a copy of the config root with a new, empty
state root. That start is a first start: the accounts, the history of revisions and the rest of the
state root of this build stay behind.

## After a restore

Start the server and read `GET /api/health`, which says the revision it is running. `GET
/api/revisions` says what the restore became and what came before it.

A restore that replaced the credentials database ends every session, so everybody logs in
again. API tokens from the archive keep working, because a token belongs to an account
rather than to a machine.

### What to do again

A restore puts back what the archive has, as it was when the archive was made. So everything that you
revoked or changed after that moment has to be done again. The preview and the end of a restore give
the time at which the archive was finished, and say for each part if it comes from the archive or
stays. A change that you made while the backup ran can be missing from the archive too.

The configuration always comes from the archive, so each setting is the old one.

The ledger comes from the archive if the archive carries one. The history of the changes since then is
gone. If the archive carries none, the ledger of the node stays.

The accounts come from the archive if the archive carries them and the restore can open them. An archive
with a passphrase opens only with that passphrase. Without it, the restore still replaces the ledger,
and says `the accounts of this node stay, because no passphrase opened those of the archive`. If the
accounts come from the archive, this is what you find:

| Since the archive was made            | After the restore                               | Do this again                                                    |
| ------------------------------------- | ----------------------------------------------- | ---------------------------------------------------------------- |
| You turned an account off             | It is on, and its tokens work                   | `tadoru accounts disable <name>`                                 |
| You removed an account                | It is back, with its tokens                     | `tadoru accounts remove <name>`                                  |
| You made an account                   | It is gone                                      | `tadoru accounts add <name> --role <role>`                       |
| You revoked a token                   | It works                                        | `DELETE /api/tokens/{token}`, or a new password                  |
| You changed a password                | The old one works                               | `tadoru accounts password <name> --password-file <path>`         |
| You turned a second factor off        | It is on, with its old secret                   | `tadoru accounts totp-off <name>`                                |
| You turned a second factor on         | It is gone, or the one before it is back        | Turn it on in the app again                                      |
| You used a recovery code              | It works                                        | Turn the second factor off and on, which makes new codes         |
| You took a role away                  | It is back                                      | `tadoru accounts role <name> <role>`                             |
| You took a right or a membership away | It is back                                      | [Groups and rights](accounts.md#groups-and-rights)               |

The history of the accounts and of the sessions since then is gone too.

The secrets come from the archive if the restore opened them, such as the TSIG keys. A secret that you
replaced since is the old one again. The keys of signed zones follow a rule of their own: a restore keeps
each key file that this node has. [The keys of signed zones](#the-keys-of-signed-zones) has that rule.

If you restore after a leak, do these steps before you start the server where a command allows it. The
`tadoru accounts` commands work while the server is stopped. A new password ends the sessions and all the
API tokens of an account, so it also ends a token that came back. Then make a new backup, and only after
it delete the archives from before the leak.
