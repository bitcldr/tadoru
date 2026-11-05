# Freeze and Thaw

Tracked in [#189](https://github.com/bitcldr/tadoru/issues/189).

## What

Two commands that make a hand edit of a dynamic zone safe. `tadoru zone freeze <zone-id>` writes
every change of the journal into `records.zone` and stops the changes that do not come from the
file: updates, record changes through the API, ACME challenges and aging. The operator then edits the
file. `tadoru zone thaw <zone-id>` checks the edited file, makes it the zone, and lets the changes
in again.

A dynamic zone is a zone with an update policy. A zone whose journal holds change transactions
after the base of the current generation is dynamic too (`05-dynamic-updates.md`). A freeze, a thaw
and a base transaction change no record, so they never make a zone dynamic. A static zone with
`$INCLUDE` can be frozen and thawed like any other, and it stays static. A zone that is neither stays what it was in
phase 04: the operator edits the file, and the watcher imports the change. A change through the API
or an ACME challenge makes such a zone dynamic for a short time. The server checkpoints it five
minutes after its last change, so a script of many changes makes one checkpoint. A hand edit in those
five minutes is refused, and the message names the five minutes and `tadoru zone freeze`
(`05-dynamic-updates.md`).

## Why

A dynamic zone lives in two places: `records.zone`, and the transactions of the journal after it. A
hand edit of the file while the journal holds transactions has no clear meaning. The edit started
from a file that did not show the latest updates. Replaying the journal onto the edited file can
apply an update twice, or bring back a record that the operator deleted on purpose. Dropping the
journal loses updates that the server accepted.

`docs/00-project/05-storage-layout.md` lists this as a failure mode to design against. BIND solves it
with `rndc freeze` and `rndc thaw`, and an operator who knows BIND expects the same two steps.

## Spec

No RFC covers the hand edit of a zone. Two RFC rules apply to the result.

- **The serial moves forward.** A secondary asks for the SOA and transfers the zone only where the
  serial is larger by RFC 1982 arithmetic
  ([RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) section 3.2,
  [RFC 1996](https://datatracker.ietf.org/doc/html/rfc1996)). An edit can change records and keep the
  serial. A secondary then stays on the old data.
- **The serial does not jump by half the space or more.** A step of 2^31 or more is not "larger"
  under RFC 1982 section 3.2, and a secondary reads it as a smaller serial.

## Design

### Freeze

`tadoru zone freeze <zone-id>`, and `POST /api/zones/{id}/freeze`, submit one command. The command
applier, under the lock of the zone:

1. Applies the updates already in the queue of the zone, in order.
2. Makes a checkpoint where change transactions sit after the base, so `records.zone` holds the zone
   at the head (`05-dynamic-updates.md`). A zone with none, such as a static zone, needs no
   checkpoint and gets none.
3. Appends a freeze transaction to the journal and syncs it. The transaction changes no record, and
   it records the serial of the zone at that moment.
4. Publishes the frozen state, so the next update meets it.

The journal holds the state, so the state survives a restart and travels with the zone. A frozen
zone answers queries as before.

While a zone is frozen:

| Change                          | Answer                                                         |
| ------------------------------- | -------------------------------------------------------------- |
| An update                       | REFUSED, with Extended DNS Error 18 and the text `zone frozen` over a connection. Over UDP, REFUSED with no code |
| A record change through the API | `409 Conflict`, with a problem that names the freeze           |
| An ACME challenge record        | The order fails and names the freeze (`09-acme-dns01.md`)      |
| The aging sweep                 | Skipped until the thaw                                         |
| A save of any file of the zone  | Not imported until the thaw                                    |
| `PATCH /api/zones/{id}`         | `409 Conflict`, with a problem that names the freeze           |
| `DELETE /api/zones/{id}`        | `409 Conflict`. Thaw first, then delete                        |
| `tadoru config edit` and `config apply` on a file of the zone | Refused: edit the files in the configuration root, then thaw |
| `tadoru zone import --replace`  | Refused the same way                                           |
| A rollback that changes a file of the zone | Refused. Thaw first, then roll back                 |

The watcher leaves every file of a frozen zone alone, `zone.toml` included, and it logs once that
the file waits for the thaw. The projection of each new generation into the configuration root leaves
them alone too
(`03-config-store-and-api/03-generations.md`). Another command during the freeze writes every other
file, and the edit in progress stays. The start compares the configuration root with the
generation. It reads a changed file of a frozen zone as an edit that waits, not as a
difference. So a half-finished edit never answers a query. That is the BIND model, and it makes the thaw
the one moment that the new data goes live.

### Thaw

`tadoru zone thaw <zone-id>`, and `POST /api/zones/{id}/thaw`, submit one command:

1. Read every file of the zone, `zone.toml` and the `*.zone` files, from the configuration root, the
   way the watcher reads them.
2. Check the zone as a generation is checked. A file that does not read is a refusal that names the
   line, and the zone stays frozen.
3. Compare the records with the zone at the freeze. With no change, go to step 5.
4. With a change, the serial of the new file must be larger than the serial of the freeze
   transaction, by RFC 1982 arithmetic. A refusal names both serials, and the zone stays frozen.
5. Make a generation with the files. Its base and head are the thaw transaction of step 6, whose
   sequence number is the freeze plus one, because nothing else appends to a frozen zone. Its
   manifest records the thaw. Activating it is the commit of the thaw.
6. Append the thaw transaction, sync it, and publish the zone.

The thaw transaction is a base, like the base transaction of a rollback (`05-dynamic-updates.md`):
the edited file holds the zone at that mark, and replay starts after it. So the freeze mark keeps the
records before the edit, and the thaw mark the records after it. No mark stands for two states.

The thaw transaction holds no records, so the journal cannot tell what the hand edit changed. The
incremental transfer of phase 12 takes the difference from the two versions of the zone instead,
while the server runs (`12-zone-replication/03-ixfr.md`, ADR-195).

A crash can fall between the two steps. A start reads the journal of each zone and the manifest of
the current generation:

- The journal ends in a freeze, and the manifest records no thaw of it: the zone is frozen, and the
  edit waits in the configuration root.
- The journal ends in a freeze, and the manifest records its thaw: step 6 did not run. The start
  appends the thaw transaction before the zone serves, so the zone and its state agree.
- The journal ends in a thaw: the zone is thawed.

`tadoru zone thaw --serial-bump <zone-id>` moves the serial for the operator where step 4 refuses. The
command writes the new serial into the file through `Document::apply`, which keeps the layout
(`04-zone-files.md`), and then thaws. The serial moves by the scheme of the zone
(`08-zone-defaults.md`).

### A new apex

A change of `name` in `zone.toml` of a dynamic zone is refused, as an edit of its records is. The
transactions after the base belong to the old apex, and replay onto a new apex fails. A frozen zone
has no such transactions, so the operator writes the new name into `zone.toml` in the configuration
root, as any edit of a frozen zone. A command that changes it is refused. The thaw reads `zone.toml`
with the record files, so the new name and the new records go live together.

### A hand edit without a freeze

The command applier refuses a `ReplaceFile`, `CreateFile` or `DeleteFile` of a `*.zone` file of a
dynamic zone that is not frozen. Every writer of a file sends one of those, so the watcher,
`tadoru config edit`, `tadoru config apply` and `tadoru zone import --replace` all meet the refusal
in one place. The message names the command: `freeze the zone first: tadoru zone freeze <zone-id>`.
`tadoru zone import --replace` follows the same rule. On a frozen zone, a command that changes any
file of the zone is refused, and the message says to edit the files in the configuration root and
then thaw, as the table of the freeze says. The maintainer chose the refusal on 2026-10-18, in place
of a write of the configuration root that makes no generation: a command then always makes a
generation or nothing, and the editor of the configuration root is the one way to the thaw.

The rule is about editing the records of a zone that stays. A command that deletes a whole zone, all
its files in one `Batch`, and leaves no zone of that id, is not an edit. A command that creates a
whole zone where no zone of that id was is not an edit either. A `Batch` that deletes a zone and
makes it again under the same id is an edit, whatever its records and its apex. So is a change of
`name` in `zone.toml`, because the journal holds names under the old apex. Where the parent marked
the journal, `journal::marks` moves the marks forward over both, so the refusal is what stops them.
`DELETE /api/zones/{id}` on a dynamic zone that is not frozen passes, because it deletes the whole
zone, and its journal is kept as `05-dynamic-updates.md` says. A frozen zone is thawed first, as the
table says.

A zone that is not dynamic takes a hand edit at once, as in phase 04. Where the records change and the
serial does not move, the server logs a warning and imports the file. Phase 04 zones were edited
without a serial for a month, and nothing reads the serial of such a zone today. Phase 12 makes the
serial rule a refusal for every zone that a secondary transfers.

### The marks in the journal

A freeze, a thaw and a base are the marks of the journal (`zone::journal`). A mark changes no
record, so it holds none: `Transaction::write` refuses a mark with a record, and the reader reads
such a frame as damage of its fields, because it does not write again. `Transaction::freeze` holds
the serial of the zone at the freeze as both its serials, and the writer refuses a freeze that moves
the serial. `Transaction::thaw` starts from the serial of its freeze and ends at the serial of the
edited file. A freeze replays as the same zone, at the serial of the zone and no other. A thaw is a
base, so no replay crosses it: the files of its generation hold the zone at its mark, and a replay
starts after it.

`Outline::state` reads the frozen state from the marks of the outline of the journal. A freeze
stands until the thaw that follows it at once, from the same serial, because nothing else appends to
a frozen zone. A thaw that is the
first transaction of a journal whose header base is past 0 follows a freeze that a prune dropped, and
it is in order. A cut keeps the base of the journal that it cuts, and the first journal and a remake
start at 0, so a first thaw at base 0 has no freeze, and it is refused.
A change or a base while a freeze stands, a second freeze, a thaw after anything but a freeze, and
a thaw from another serial are orders that no writer makes, and the start stops the zone. The fuzz
target `journal_read` holds the reader to the rule of the marks and `Outline::state` to a second
reading of the order.

### The frozen state

The journal holds the state, so the state survives a restart. Every replay of a journal, at the
start and in the check of a generation alike, reads the order of its marks with `Outline::state`, and
an order that no writer makes stops the zone with the reason `the marks of the journal are out of
order`. Where the journal ends in a freeze that stands, the zone is published frozen (`Zone::frozen`,
set by `Zones::with_frozen`), with the serial and the time of the freeze: by the start, and by each
generation, which reads the journal again. The command applier keeps the freezes that each replay
read, as a cache for the triggers, and no zone stopped. A generation that deletes a zone keeps its
journal, so a zone made again over it is frozen again, in process and after a restart. A frozen zone
keeps its records and answers as before. A stopped zone is never frozen. An update and a replay keep
the freeze of the zone. No trigger checkpoints a frozen zone: the scans note it not, the tick drops an
entry that names it, and a triggered checkpoint is refused, from the freeze that the command applier
keeps. So a triggered checkpoint never writes `records.zone` over an edit in progress. The refusals
of a frozen zone come with the task of the refusals.

### The freeze as built

`ConfigManager::freeze` (`crates/config/src/command/freeze.rs`) runs under the lock of the applier,
so no update, generation or checkpoint comes between its steps. Before it writes anything, it
refuses a zone that this process holds stopped, or whose last update did not settle. It refuses a
ledger that holds an unfinished command of a revision, of this zone, or of no named zone, because a
start settles that command first (ADR-079). A command id that the ledger holds already is refused
before the checkpoint, so it makes no revision. It refuses a live snapshot that serves a revision other than the one that runs. It
also refuses a zone that the running revision does not hold, or that its configuration turns off.

It then finishes what a writer of the journal left (ADR-079), and reads the journal as the next
start reads it. A zone that this reading stops is refused, with the reason of the stop. A zone that
the reading leaves at its files is refused too, because nothing places its files against its
journal. A freeze there would bind the journal to files that can lack its updates, so a checkpoint
by hand comes first. A zone whose journal ends in a freeze answers that freeze and writes nothing,
so a second run is safe.

Otherwise the freeze checkpoints the zone where change transactions sit after its base, and reads
the serial of the zone at its files after that. It records the command in the ledger as an update is
recorded, with no revision, and makes the first journal of a zone that has none. It then appends
`Transaction::freeze`, synced. The zone is unsettled from the append until it is published frozen.
So where a zones hook panics, the freeze stays on the disk, and the next update meets an unsettled
zone rather than a thawed one. The ledger records the place of the freeze, so a journal of a frozen
zone that goes missing reads as lost. A ledger that does not finish the row records the place
alone, as after an update. A write that fails on the disk leaves the zone unsettled and the row at
`received`, which the recovery of the next start decides by the digest of the command.

A frozen zone refuses an update with REFUSED, under the lock of the applier. An update of a frozen
zone does not make a missing journal again either. A frozen zone refuses a checkpoint by hand or by
a trigger. The checkpoint reads the freeze from the journal after it finishes what a writer left, so
it reads a journal that a writer left in place of the current one too. A remake of a journal that
ends in a freeze is refused, because the new journal would drop the freeze and thaw the zone without
a thaw. A cut is refused the same way, but for one case (`decide_cut`): the file is the anchored
current journal of the zone, its whole frames read in order and end in the freeze, and the point is
the freeze itself. That cut keeps the freeze, and it is the way back for a frozen zone stopped for a
damaged tail after its freeze: the next start finds it frozen at its files, and its thaw comes as
usual. A cut at any other point of such a journal is refused. A cut that would keep the freeze that a
thaw of the running generation follows is refused too, because it would end the wait for that thaw
with no thaw: the wait stays, and the start appends the thaw. A freeze whose own frame is damaged,
or whose journal is gone, no longer reads as a freeze, and nothing here stops a journal command over
it; a task below records the typed witness of each freeze that would. Under the serial witness, the
start stops such a zone with `freeze-uncertain`, and each cut and remake records in its row of the
ledger whether it read the journal that it replaced to its end, so a cut or a remake does not lift
that stop (ADR-309, `12-zone-replication/01-serial-witness.md`, "The freeze").

### The answer to an update, as built

The query path answers an update of a frozen zone before the queue (`pipeline::update::judge`,
`Verdict::Frozen`), because the channel back from the command applier carries the code alone. It
reads the freeze that the manager publishes with the zone (`Zone::frozen`). The check comes after
the zone section, the transport and the policy, and after the stop, in the order of the applier. So
a stranger still gets the REFUSED of a name outside every zone, and a refusal by the policy keeps
its code 18 with no text. An update that the policy lets in gets REFUSED, with code 18
(Prohibited, RFC 8914 section 4.19) and the text `zone frozen`. It never reaches the channel, so the
applier writes no command row, and `dns_updates_total` counts it as `refused`. The code goes over a
connection only, and only in an OPT record, as every other code 18 on this path does, because the
source of a datagram can be forged. Over UDP the answer is REFUSED with no code.

A freeze that lands while an update waits in the queue still reaches the applier, which refuses the
update with `UpdateFailed::Frozen`, REFUSED. The binary sets `UpdateAnswer::extended` from it, so
the answer carries code 18 and the text `zone frozen` over a connection, by the same rule as the
refusal before the queue. Over UDP it is REFUSED with no code. The update path counts each code it
sends in `dns_extended_errors_total`, as the query path does. A test holds the codes that the answer
carries (`sent_codes`), not the count itself, because the recorder that reads the counters in a test
is private to the crate root of `pipeline`.

### The watcher as built

`watcher::decide` asks `Waiting` (`command/freeze.rs`) of each file that differs from the running
revision, before it sorts the file as an edit, a file that is not text, or an unfinished write of
this server. A file under `zones/<id>/` of a frozen zone that the revision holds waits, whatever it
holds and whoever wrote it, so it makes no command and no put-back. A file there that is no file of
a zone waits too. So does every file of a zone that the revision does not hold where that zone came
from a frozen one: its `zone.toml` names the apex of the frozen zone, or it holds the same files
with the same bytes, every one. That is a frozen zone moved to another directory, and its files wait
together. A file that two zones share, such as a common include, says nothing alone, so a new zone
that shares one with a frozen zone and names another apex is added. A frozen zone whose directory
is renamed, with a new apex in its `zone.toml` and every file edited, is paired by its absence:
where the directory of a frozen zone of the revision is gone from the configuration root, every
new zone of the pass waits with it, whatever it holds (`Waiting::vanished`). A `zone.toml` that an
editor saves by a rename leaves the directory, so it moves nothing. A pass decides that rule from
its own walk, once the walk is done (`Waiting::saw`, `Waiting::walked`), so a move back during the
pass cannot let the new zone in, and every file of a new zone is noted before the pass asks about
it, so a new zone that names the apex of a frozen zone that is there waits for that zone. The walk
lists the directories of zones too (`Waiting::saw_directories`), so an empty directory of a frozen
zone is there. A projection, which walks nothing, looks at the directory where a new zone is there
(`Waiting::look_at_directories`): only a directory that is not there is gone, and any other failure
of the look fails the projection with the reason, rather than hold every new zone. It removes a file that this server wrote
for a zone that the generation no longer holds before it reads the rule, so a rollback that
deletes a zone takes its files while a frozen directory is gone. One new zone is that zone moved,
and the log says `the directory of a frozen zone is gone and a new zone is there`. More than one
leaves it unclear which moved where, so all of them wait, and the log names the doubt. Each pair of
a new zone and a vanished zone is logged once in the process. A copy beside a frozen zone whose
directory stays is no move, so an edited copy is added, and an exact copy waits until the thaw by
its bytes. A new zone added while a frozen directory is gone waits too, which is the cautious side.
The command applier holds every writer to the same rule (`ConfigManager::check_frozen`): a command
that makes a zone, a batch of `zone import` or a rollback, while the directory of a frozen zone of
the running revision is gone, is refused, and the message names that zone. Review found the write
path letting such a zone in. A rollback that makes a zone again takes it from a revision that ran,
so it is no zone moved: it passes where the directory of that zone is not in the configuration
root, or holds only files that this server wrote, and only a directory that a person made there
refuses it (`ConfigManager::owned_or_absent`). Review found the first version blocking such a
rollback, the way back from a bad revision. The maintainer kept the limit of an unpaired rename on 2026-10-17 for
one round, and this pair replaced it.

`ConfigManager::files_held` says whether the files of a zone wait. After a replay, the start's or a
generation's, the frozen state that the replay published says, and no journal is read. The freeze
puts its zone into that state as soon as the freeze is on the disk, before any hook of its publish
runs, so a hook that panics leaves the files waiting. Before one, as in the pass of the start, the
journal says, read as the replay reads it (`freeze_in`). Only a journal that is not there says that
the zone is not frozen. A journal that does not read, holds another zone, is damaged, or holds its
marks out of order holds the files until the replay says what the zone is. A zone that the replay
stops is not frozen, so its files take edits again. Only a zone that the running revision holds
waits, so a zone added by hand over an old journal that ends in a freeze is added, and its replay
publishes it frozen.

Each freeze is logged once in the process, by the zone and the sequence of the freeze, whichever
reconciler sees it first: `the zone is frozen, and the files of the zone wait for its thaw`, at
`info`. A journal that does not say before the replay is logged once at `warn`. A later freeze of
the zone is logged again.

### The projection as built

`ConfigManager::project` asks `Waiting` of each file that differs from the generation, before it
asks who wrote the file. A file of a frozen zone, or of a frozen zone moved to another directory,
gets nothing: no write, no removal, no copy in the runtime root, and no change to the record. It is
listed in `Projected::frozen`. That holds for an edit, a deletion by hand, a file that the
generation lacks and the unfinished write of this server alike. It holds for a file that a new
generation changes too, such as a restore past an edit of the zone. A rollback that changes a file
of a frozen zone is refused (`hand_edit.rs`). So every projection leaves the file: after a generation, at
the start, and the put-back of a reconcile (`reproject`). `restore_missing` asks again under its own
lock, because the zone can be frozen after the pass that refused a deletion and before the put-back.
The record of a file of a frozen zone stays too, where the generation lacks the file and the file is
gone, as after a rollback past a file that somebody deleted. With no record, no record is built
while a file of a frozen zone differs. A record built then would name a file deleted by hand as
never written, and the next pass would put it back as a stale copy.

### The thaw as built

The generation of a thaw records it in `ConfigGeneration::thaws`, one `ThawRecord` for each zone
that it thaws (`crates/config/src/generation.rs`). The record holds every field of the thaw
transaction: the zone, the sequence, the serial of the freeze, the serial of the edited file, the
time and the digest of the command. `ThawRecord::transaction` makes the transaction again, and
`ThawRecord::mark` gives its mark with the checksum of its frame. The checksum covers the fields of
the frame alone, so the thaw can be made, and its mark recorded, before it is in the journal. A
start that finds the journal without it makes it again with the same checksum.

Every reader of a journal takes what the revision records of its zone as one `ZoneRecord`: its
marks, whether it lists the zone, and the thaw of the zone that it commits. The flip of a thaw comes
before its append, so the check of the generation of the thaw reads a journal that does not hold the
thaw yet. `replay_one` reads that journal as the zone thawed at its files, with nothing replayed,
where every part says that the thaw is the next transaction: the marks are the thaw as both base and
head, the last whole transaction is its freeze, at the sequence before it and from its serial, the
thaw made again has the checksum of the marks, and the ledger knows nothing past the freeze. It
reads it so before the marks and the lost reading of ADR-079, which would read the mark of the thaw
as a transaction that the journal lost. A journal that differs in any part is read by its marks, and
stops the zone. The start appends a missing thaw before it replays, so a start that still finds the
thaw missing could not append it, and stops the zone with `the thaw of its generation is not in its
journal`. Where a command without a revision waits, the recovery appends the thaw before it scans
the journals for it, once the commands with a revision settled which generation runs. The scan
counts the marks of the running generation, and the head of a thaw generation is the thaw, so a
scan before the append read the journal as lost, and the command waited one more start. The
recovery tries the thaws again after its loop, whatever it did before the scan. A thaw in the
journal is left alone, so the second try changes nothing, and a read of the generation that failed
for a moment before the scan does not leave the thaw out of that start.

`Payload::Thaw` carries the changes of the files of the zone and the `ThawRecord`. The applier holds
every thaw to its zone, its journal and its files in the staging of its generation, whoever sends it
(`ConfigManager::check_thaw`). The zone is not stopped or unsettled, and no unfinished command but
its own comes first. The journal ends in the freeze that the thaw follows, and the files make a zone
that reads, has a `zone.toml` and a `records.zone`, is not turned off, and is at the serial that the
thaw records. Where its records differ from the zone at the freeze, that serial is ahead of the
serial of the freeze by RFC 1982. The records compare as the checkpoint compares them
(`zones::same_records`): the records served, the records turned off and the ANAME sets, each apart,
so a record turned on or off is a change, and so is an ANAME alone. Review found an ANAME-only edit
thawed at the serial of the freeze, because the compare left the ANAME sets out. A thaw is no member
of a batch. The staging makes the mark of
the thaw the base and the head of the zone, takes the zone out of `unmarked`, and records the thaw.

After the flip and before the publish, the applier reads the journal again and holds it to the whole
rule of a thaw that waits, the one that the reading of the check holds it to: the journal is the one
that the marks name, it ends in the freeze of the thaw, from the serial of the thaw, and the ledger
knows nothing past the freeze. Only then does it append the thaw, synced, record its place in the
ledger, and set the head of the zone. Where the append fails, the generation is committed all the
same, and the zone is stopped with `the thaw could not be appended, and the next start appends it`.

While the running generation commits a thaw that the journal of its zone does not hold, no change of
the configuration comes after it (`ConfigManager::waiting_thaw`): the record that the start appends
the thaw from stays the one that runs. The hold is read from the record of the running generation
and the journal, not from the memory of a process, and the ledger resolves it. The wait ends where
the ledger records the journal of the file as the current journal of the zone, which no recorded
journal replaces, and records either a path of cuts and remakes to it from the journal of the thaw,
or the journal as a cut or a remake made since the thaw. So a cut that keeps the thaw ends the wait,
and so does an explicit remake or cut of the zone. A replacement that only the header of the file
claims, a journal that the ledger does not record, and a journal that a later one replaces keep the
wait. A remake or a cut takes a journal that ends in a freeze only where the running generation
thaws the zone and the freeze is the one that the thaw follows, at its sequence and serial. So the
process that made the thaw, a command line that opens the roots again, and a start whose append
failed all refuse every new generation, with a message that says to restart the server. A freeze and
a thaw of the zone are refused too: `a thaw of the zone waits for the start to append it`.

The recovery of the start (`ConfigManager::recover`) finishes a thaw whose generation is active and
whose transaction is missing. After it finishes the commands that the last run left, and before the
projection, the watcher pass and the replay read the journal, it appends each thaw that the running
generation commits and the journal of its zone lacks, and records its place. A torn frame after the
freeze is the torn append of the thaw, and is cut first. A journal that holds the thaw is left
alone. A journal that is not the one that the marks name, that does not end in the freeze of the
thaw, or past whose freeze the ledger knows a transaction, is left to the replay, which stops the
zone for its reason. `Recovered::thawed` names each zone whose thaw the start appended.

`ConfigManager::thaw` (`crates/config/src/command/thaw.rs`) runs under the lock of the applier.
Before it writes anything, it refuses what the freeze refuses: a zone held stopped or unsettled, an
unfinished command that a start settles first, an id that the ledger holds already, a live snapshot
of another revision, and a zone that the revision does not hold. It refuses a zone that its journal,
read as the next start reads it, does not hold frozen. It then reads every file of the directory of
the zone in the config root, as the watcher reads them. Each file that differs from the revision
becomes a whole file of the payload, each file that is gone a deletion, and a file that is not text
is refused. The zone is checked as the applier checks it, so a refusal of the serial rule names both
serials, a file that does not read names its line, and the zone stays frozen. The thaw answers
`Thaw::Made` where the journal holds the thaw, and `Thaw::Unfinished` with the error of the append
where the revision commits it and the append failed, so a caller does not report a thaw that the
start still has to finish.

A thaw whose directory is gone from the configuration root is refused before it reads the files
(`ConfigManager::check_not_moved`), and the message names each new zone directory there, which the
revision does not hold, as where it can have moved. Only a directory that is not there is gone: a
directory without its `zone.toml` keeps the refusal of a zone that makes no zone, and a directory
that cannot be looked at, or a listing that fails, refuses with the reason. The way out is to move it back, thaw, and rename it after the
thaw. The thaw moves no zone. A move by the thaw would write a new zone id and close the old
journal in one step, which the maintainer did not take on 2026-10-18. After the thaw, a rename is a
deletion and a creation that the hand edit takes, and the old journal, which ends in the thaw, stays.

`ConfigManager::thaw` takes `ThawSerial::Bump` for `tadoru zone thaw --serial-bump`. Where the
records changed and the serial of the file is not ahead of the freeze, the thaw moves it: the serial
after the serial of the freeze, by the `serial` scheme of the zone, or else of `[zones]` of the
running revision, at the time of the thaw (`08-zone-defaults.md`). Only the SOA line of
`records.zone` changes, through `Document::apply`, so the layout and the comments of the file stay,
and the payload carries that text. The generation holds it, and its projection writes it into the
config root, so the file there shows the new serial and the watcher reads no edit back. A serial
ahead already, and a change of no record, keep the serial as written. A `records.zone` whose text
`Document::apply` cannot rewrite, such as one that `$INCLUDE` splits, is refused, and the zone
stays frozen. The scheme of `[zones]` comes from the live snapshot where it serves the running
revision, and else from the revision itself, because a live set that has published nothing holds
the defaults. Where the process holds the serial witness of phase 12, the thaw also judges the
zone that the edited files make against the row of its apex before its record, and stays one frame
from the serial of the freeze (`12-zone-replication/01-serial-witness.md`, task 10, ADR-304). A
serial behind the row, at it with other records, or past the bound needs a move. The bump then
writes the serial past the row, with no change of a record too, and a plain thaw is refused with
the bump and the serial that it writes. Where the history of the apex has no serial left inside the
bound, the thaw is refused with a reset of the witness. Where serials have room and none lies one
step ahead of the freeze and past the row, the thaw is refused and names no command: a cut or a
remake does not drop a standing freeze, and a reset keeps the row, so none of them is a way out.
Task 13 of that file owns its way out. A thaw to an apex that a stop of the witness holds is
refused with its reason. The thaw binds the text that the bump replaced to its generation:
`ThawRecord::bumped_from` is the SHA-256 digest of that `records.zone` as the thaw read it from the
config root, and it commits with the generation in the row of the command. The applier holds it to
what the thaw read, whoever sends the thaw (`check_thaw`): the `records.zone` of the root has that
digest, and the staged text is that text with only the serial moved. A digest of another text, or a
staged text that changes more, is refused.

The binding is one-shot (`bound_by_thaws`). It holds while the record of what this server wrote
does not hold the bumped text of the generation for that path. While it holds, the readers take a
`records.zone` in the root with that digest as the unfinished write of this server, not as an edit:

- The projection of the generation writes the bumped text over it with no copy, under both of its
  modes. So a projection after the thaw keeps no copy in `overwritten`.
- A start after a crash past the flip, or after a crash before the flip whose staged generation the
  recovery finishes, writes the bumped text too, before the first pass of the watcher.
- Where the record of what this server wrote is missing or does not read, the start writes that
  file alone and leaves every other path, as it leaves them all without a record.
- The pass of the watcher takes the text as stale, so a projection that failed, as on a full disk,
  is put back and never imported at the old serial.

Once the record holds the bumped text, the old text that comes back is an edit again, and a later
projection keeps a copy of it. Any other text in the root, such as a new edit after the thaw, is an
edit too. Only the thaws of the generation that is projected or running are read, so a later
generation binds no text. One window stays: a command of the command line with the server stopped,
after a crash before the projection and before any start. Its generation names no thaw, so its
projection keeps a copy of the edit in `overwritten` and logs that it overwrote an edit. The root
still ends at the bumped serial, and nothing is imported. A start before it closes the window.

The field is no schema change of `control.sqlite`. An older build ignores it, and this build reads a
record of a thaw from before it as one with no binding. Both fall back to the way this worked before
the binding: a projection after the thaw keeps a copy, and a crash before it can import the edit at
the old serial. That is no worse than before, and a downgrade is not supported.

`tadoru zone freeze <zone-id>` and `tadoru zone thaw <zone-id>` freeze and thaw a zone with the
server stopped. While the server runs, each is refused with the way out of the journal commands: a
freeze or a thaw of a running server comes with the routes `POST /api/zones/{id}/freeze` and `POST
/api/zones/{id}/thaw`, and the drain of the queue with them, in the task of the routes.

### The refusal of a hand edit, as built

`ConfigManager::check_hand_edit` (`crates/config/src/command/hand_edit.rs`) runs in the staging of
every command, after the check of the new file set and before the replay, against the record of the
running generation. It reads each zone that has a file in a `ReplaceFile`, `CreateFile`,
`DeleteFile` or `Set`, alone or in a `Batch`. A zone that the running generation does not hold is
made, and passes. A zone that the new file set does not hold is deleted whole, and passes, and its
journal stays. For any other zone, an edit of the records is a `*.zone` file in the payload, or a new
apex in `zone.toml`. A change of the rest of `zone.toml`, such as the update policy, passes. A
thaw, a checkpoint and a rollback are no edit of this kind. A zone of the running generation whose
files do not read refuses the edit, with the reason, because nothing says what it changes.

An edit is refused where the zone of the running generation has an update policy, and the message
holds `freeze the zone first: tadoru zone freeze <zone-id>`. It is refused where the journal holds a
change transaction past the point that the files hold, read as the freeze reads it
(`ConfigManager::changes_in`). That message names the five minutes of the quiet checkpoint and the
freeze. A journal that does not read refuses the edit, with its reason. A missing journal holds no
change. A zone that the running generation lists in `unmarked`, and to which the ledger gives no
anchor (`chain_of_zone`, ADR-079), takes the edit, because no replay crosses its files. A listed
zone that a remake or a cut anchored replays from its anchor, so it is read as any other zone:
review found a hand edit of such a zone after an update dropping the update. A zone that this
process stops, and a zone whose journal does not read, take no freeze. So they are refused before
the update policy is read, with the reason and `tadoru zone journal cut` or `tadoru zone journal
remake` in the message, rather than the freeze. A stopped zone whose journal ends in a freeze, as
after a damaged tail past the freeze, takes no remake and no thaw, so its message names the cut back
to the freeze, which keeps it. It names the cut only where every check of the cut passes
(`ConfigManager::cut_of`), on a reading that writes nothing (`read_journal_command`, the reading of a
generation), because the server can run here. Review found the cut named over a header base that the
ledger does not keep, which the cut refuses. Where a check fails, the message names a known dead end
and a backup, and no journal command. The message of any other stopped zone names the journal
commands, and says that a frozen zone whose freeze frame is damaged, or whose journal is gone, is a known dead end
whose way out is a backup. The tests of the marks of a journal across a hand edit of a dynamic zone keep
that path with `hand_edit::uncheck_hand_edits`, because a rollback, a restore and a static zone
still reach it.

`ConfigManager::check_frozen` runs before all of that, before the check of the new file set, so a
broken edit of a frozen zone meets the freeze rather than a parse error. A zone of the running
generation that has a file in the payload and is frozen is refused, whatever the file: `zone
<zone-id> is frozen: edit the files in the configuration root, then tadoru zone thaw <zone-id>`. A
command that deletes a frozen zone whole is refused with `thaw it first`. The frozen state comes
from `ConfigManager::files_held`, so before the first replay of a process the journal says. A
journal that does not say there refuses a command that keeps the zone, with the reason and the
journal commands. A rollback that changes a file of a frozen zone is refused too, because the
projection would leave the file and the zone would serve files that its directory does not show.
Where the record of the running revision cannot be read, or names another revision, nothing proves
which files a rollback changes, so a frozen zone of the running or the target revision refuses
it, and so does one whose journal does not say. The zones of the running revision come from its
directory, and a directory that does not list refuses the rollback. A frozen journal of a zone that
neither revision holds refuses nothing. Review found such a rollback passing
every check. The tests of a generation
that changes a frozen zone, which a restore still makes, keep that path with the same switch.

A change of the settings of a stub zone, the `Set` and `Unset` of its `zone.toml` that
`PATCH /api/zones/{id}` makes, passes the check of a hand edit where the stub runs and no journal
left a trace under its id (decisions 14 and 130). A stub holds no records of this server and takes
no update, so such a change repeats or undoes none, and its new files meet every check of a revision
all the same. No replay reads a journal under the id of a stub, so nothing says what such a journal
holds. So a stub with any trace of a journal takes no change of its settings, a change equal to the
files that run included (review R-SN-001): a freeze state that is not free, a journal file in the
state root, whatever it holds, a row of the ledger of a journal that names the zone, or a statement of
its freeze state, read from its own table, so a statement whose command row is gone counts too
(R-SN-002). History of a journal that the ledger holds with no row of `journals` that names a zone
counts where it is tied to the stub, or tied to no zone and is no row from before migration 5
(ADR-332 point 2, `ControlStore::unmatched_journals`): a statement that binds it, the zones of the
commands of its places, the link of the journal that replaced it and the header of a
journal file each tie it, the header before the rule of a legacy row (review SR-004). A journal
with more than 64 places is read whole, so a place past them ties it too (SR-003, SR-R2-002). So a
restore that keeps a journal with an older ledger, and a statement over that journal after it,
refuse no other stub. The writer of a zone records the row of such a journal with its zone at its
first write (`bound`, `ControlStore::record_found_journal`, decision 190), so the prune of the
ledger and a restore onto another machine leave its history tied (review SR-A-001). One look serves every writer
(`command/stub_trace.rs`). A look that fails counts as a trace. The refusal says `this stub holds the journal of a
primary zone; delete the stub first, then make the zone again`, with what it found, and that a stub
made again under the id holds the same journal: it takes its settings when it is made and no change
of them after, until a deletion of the journal lands (decision 137, the task of
`10-dynamic-updates-later.md`). A command that deletes a stub whole passes, as
`DELETE /api/zones/{id}` and `tadoru zone delete` make it, and keeps the journal. The zone made again
over it is published frozen where the journal ends in a freeze. A deletion by hand meets the watcher,
which holds the files of a zone over a frozen journal before the replay (`Waiting`), as before.
Every other change of a stub's files by a command, a hand edit through the watcher above all, is
refused before the freeze state is read (`no_hand_edit_of_a_stub`, ADR-332 point 4), so the
refusal is one before the replay and after it, and names no thaw, which takes no stub. A stub with
a trace gets the words of decision 14, and one with none the ways that a stub changes: `PATCH`,
`tadoru zone enable` and `disable`, or a deletion and a new make. Before, such an edit met the
freeze of a frozen journal before the replay and the refusal of a revision that does not read
after it, which named a thaw, a rollback or a restore, none of which takes such a stub.

A rollback meets the rule of a stub before the freeze state of a zone (`check_rollback`, ADR-332).
Where the running generation holds the zone as a stub, a rollback that drops it passes and keeps
its journal, and one that changes it, or turns it into a primary, is refused with 422 where a
journal left a trace under its id, over a frozen journal too, which named a thaw before. Review
r-stb4 found such a rollback landing (R-STB4-001): it turned the stub into a primary over the
journal with none of the checks of a new zone. The way out is the deletion, after which the
rollback makes the zone, through `owned_or_absent` and `check_no_vanished`. The kind of a zone is
read from its `zone.toml` alone (`kind_in`), so a stub whose `records.zone` does not read is still
one, and a zone whose `zone.toml` does not read refuses a rollback that changes it where a trace
stands (review SR-002). With no readable record of the running revision, the zones of the running
directory are read one at a time (`kind_in_directory`), so one that does not read hides no other
(SR-A-002). Before the replay, the reconciler holds an edit of a stub over a frozen journal, and
its line names the start, not a thaw (`STUB_WAITS`, SR-A-004). A
rollback staged by a build from before the rule, and finished by the start after a crash in the
upgrade, is not checked again (ADR-332 point 6).

A restore meets the stub zones of the running revision before the preflight of the serial witness,
whose refusals name journal commands that take no stub (`ConfigManager::stubs_at_restore`,
ADR-332). Each stub of the running record is `Dropped` where the restored revision holds no
`zone.toml` of its id, `Equal` where its files are the same bytes, and `Changed` where they differ
and a journal left a trace under its id: `tadoru restore --yes` refuses that before its mark, and
the dry run says so over its scratch copy of the ledger. Review r-stb4 found a restore changing such
a stub, because the check of a restore read frozen journals alone (R-STB4-002). A stub over a whole
journal that ends in a freeze is `FrozenAtRestore::HeldStub`, not `Held`, whose refusal named a thaw
that takes no stub (R-STB4-005). It refuses nothing of its own: the adoption of the restored
revision settles the generation before it projects it, and a stub adds no zone to that replay, so
nothing holds its files (SR-P-002). The kind of a zone is read from its `zone.toml` alone, and
where the record of the running revision does not read, the zones of its directory are read one at
a time; a first run that still cannot judge them is refused (review SR-001, SR-002). A run that
finds the mark of the same archive turns these refusals into warnings (ADR-332 point 8), so a stop
after the mark never leaves a restore that cannot finish.

The refusals of the serial witness at a restore (`FrozenPastRestore`) name a way out that the
running kind of their zone allows (`FrozenPastRestore::line_for`, `ConfigManager::running_kind`,
SR-P-003). A thaw, a cut, a remake and a statement take a primary zone of the running revision
alone, so for a zone that runs as a stub, or that the running revision does not hold, the words
name a restore of an archive that does not hold the zone, or a primary made at the id first with
the server running, which takes the journal back, after the deletion of the stub. They promise no
more: the restore run again names the way out of a primary (review SR-A-005). The kind comes from
the `zone.toml` alone. Where it or the record of the running revision does not read, or no manager
opens, the words of a primary stay.

A restore carries no journal, so a zone frozen on the machine stays frozen over it: the projection
of the adopted revision would leave its files in the configuration root while the revision serves
the files of the archive, and a zone that the archive lacks would come back frozen, with no files in
the configuration root, at the next command that makes it. So `tadoru restore --yes` refuses
before it replaces any file of the installation, where the running revision holds the zone, the
manager opens and the whole frames of its journal end in a freeze that stands, with no thaw
waiting (`ConfigManager::frozen_at_restore`). The refusal names the zone and the thaw. That check
opens the state root beside its owner (`ConfigManager::open_beside`), so it sweeps no staging
directory and records no first boot. The dry run shows its plan, then names each frozen journal from
the journal files alone. It opens no database, so it writes nothing past the roots and the lock.
Review found the preview opening the state root as its owner, which can sweep a staging directory,
migrate `control.sqlite` and record a first boot. Which journal refuses the run with `--yes` takes
the ledger, so the dry run says the condition rather than the verdict. With `--yes`, every other
frozen journal gives a warning that names its state, and the restore goes on: a journal of a zone that the running revision does not
hold, a journal with a damaged frame after the freeze, a thaw that waits for the start, and a state
root whose manager does not open. No thaw takes such a zone, so a refusal would leave the operator
no way forward. A restore does not repair a damaged journal: the journal stays as it is, and the
start stops the zone as before. A journal that does not read or holds another zone says nothing.

A known limit, which the maintainer accepted on 2026-10-19. A build from before the refusal of hand
edits can stage a hand edit of a dynamic or a frozen zone, and then crash before the flip. The start
of a newer build finishes that generation, because the staged row holds no payload to check. Only a
crash in the upgrade from such a build leaves such a row, and no release holds such a build. A rule
that failed each such staged row was built and dropped (reviews SR1 and SRN1). It also failed the
checkpoints and rollbacks of the current build after any crash, and a failed row blocked its own
resend under the same command id.

### The warning of a serial that stays, as built

A command that changes files as a person does, a file, a setting or a batch of them, warns of each
zone with no update policy whose records changed while its serial did not move forward
(`ConfigManager::unmoved_serials`): `the records of the zone changed and its serial did not move
forward, so a secondary keeps the old records`, at `warn`, with the zone, the serial and the serial
before. Not forward is RFC 1982: the same serial, a lower one, and a step of 2^31 or more all warn,
because a secondary reads none of them as newer. The records compare as the checkpoint compares
them, the records turned off and the ANAME sets included, so a change of the layout or the comments
alone gives no warning. Only a zone whose files changed is compared, and its files alone are read
from the running generation (`ConfigManager::zone_files_in`), so a large configuration costs no
second read of the whole set. The edit is taken. The warning is logged after the flip of the generation,
so an edit that a later check refuses, such as the preflight, logs none. A zone new to the revision,
a change of `zone.toml` alone, and a zone with an update policy give no warning. A checkpoint, a
thaw, a rollback and an adoption are no hand edit.

Phase 12 replaces the warning wherever the serial witness judges the zone
(`12-zone-replication/01-serial-witness.md`, task 9): the generation moves the serial past the
serial that the apex served, in the text that it stages, and the projection writes the moved text
back into the configuration root. The warning stays only where no witness is held, as in a
command of the command line with the server stopped, and the next start then moves the serial. A
zone that waits for the witness to move its serial gets no warning either (R-W9A-006).

### What the operator sees

- `tadoru zone list` and `GET /api/zones` show the state of each zone: `dynamic`, `frozen` or
  `static`. `GET /api/zones` gives the time of a freeze as `frozen_since`, and `tadoru zone list`
  prints it in UTC.
- The health report lists each frozen zone of an operator in its `zones` list, with the state
  `frozen`. A zone frozen for more than a day carries a `note`, because a forgotten freeze refuses
  the updates of a DHCP server without any other sign. A zone that the list names in another state,
  such as `at_files`, and that is frozen too, keeps that one entry and carries the note there. A
  freeze whose time is before the floor of the clock gate was written under a clock that was wrong,
  so it carries no note. The health route needs no credential, so the entry names no serial and no
  time. `GET /api/zones` gives the time of the freeze as `frozen_since`. The list is read from the
  live snapshot. `tadoru health` counts the frozen zones, and those frozen for more than a day.

`POST /api/zones/{id}/freeze` and `POST /api/zones/{id}/thaw` submit the freeze and the thaw. The
socket proves an operator on both (ADR-087). A freeze of a frozen zone and a thaw of a zone that is
not frozen are a `409`. The manager answers a thaw of a zone that is not frozen with
`Thaw::NotFrozen`, so a thaw that loses a race gets the same `409`.

Both routes take `Idempotency-Key`. A repeat of a key gets the first answer from the ledger: a
freeze from its row, a thaw from its revision, a thaw whose journal did not take it as the 500
`thaw-unfinished` while it waits for the start, and a refusal as 409 already-refused. A refusal by
the view of the zones is recorded under the key by the route. A refusal by the manager, a freeze
that stands, and a thaw of a zone that is not frozen are recorded by `freeze_keyed` and
`thaw_keyed`, under the lock that decided them. So a key never applies after a refusal. Two tries of
one key at the same time both find no row. The second meets the first in the manager, and it answers
with the first answer where the first landed.

Without a key, each request is a command of its own. Its id is the time to the nanosecond and a
number that each id of the process takes once. The id is not derived from the request, because a
freeze makes no revision. A derived id would bind each later freeze of the zone at that revision to
the first answer. An example is a freeze refused for a stopped zone, which a cut later brings back.

Neither route takes `If-Match`, because a freeze changes the journal and not the configuration, so a
revision says nothing about it.

The freeze first runs the refusals that need no journal, under the lock of the applier. Then it
closes the queue of updates of the zone, so the query path refuses a new update of the zone with
code 18. Outside the lock, it waits until the queue is empty, at most until the latest deadline of
an update in the queue, as its query took it, and an allowance for the applier. A reload that
shortens the deadline does not cut the wait. Then it takes the lock again and freezes. An update
that the query path let in before the close applies before the freeze. The queue opens again
whatever the freeze came to. With no server, as for the command line offline, there is no queue and
nothing to wait for.

`tadoru zone freeze` and `tadoru zone thaw` use the routes over the socket while the server runs,
and take the roots themselves while it is stopped.

### A cluster

Phase 14 replicates the journal through the command log (ADR-007), so every node sees the freeze. The
edit and the thaw happen on the node where the operator works, and the generation of the thaw
replicates like any other. Phase 14 owns the barrier that keeps the other nodes from accepting an
update between the two.

## Tasks

- [x] The freeze and thaw kinds of the journal transaction, with the serial in the freeze.
- [x] The frozen state, read from the journal at the start and published to the query path. The
      quiet checkpoint of `05-dynamic-updates.md` and every trigger skip a frozen zone, with a test.
- [x] The freeze in `config` (`ConfigManager::freeze`): checkpoint, append, publish. A frozen
      zone refuses an update and a checkpoint by hand, and a remake and a cut refuse a journal that
      ends in a freeze.
- [x] `tadoru zone freeze` and `tadoru zone thaw` on the command line, with the server stopped. It
      lands after the start finishes a thaw, so no operator can freeze a zone with no way back.
- [x] The query path answers an update of a frozen zone with REFUSED and Extended DNS Error 18.
- [x] An update that waits in the queue while its zone is frozen gets REFUSED with code 18 and the
      text `zone frozen` over a connection: the applier refuses it with `UpdateFailed::Frozen`, and
      `UpdateAnswer::extended` carries the code.
- [x] The watcher leaves every file of a frozen zone alone, and logs it once.
- [x] The projection and the start check leave every file of a frozen zone alone.
- [x] A frozen zone whose directory is renamed, with a new apex and every file edited, is paired
      with its new directory, rather than read as a new zone beside it.
- [x] `tadoru zone thaw`: read, check, compare, the serial rule, the generation with the thaw in its
      manifest, append. The thaw sets the marks of its generation and clears the zone's entry in
      `unmarked`, where `journal::marks` lists the zone because its records changed.
- [x] The start finishes a thaw whose generation is active and whose transaction is missing.
- [x] `--serial-bump`, through `Document::apply`.
- [x] A crash past the flip of a `--serial-bump` thaw, and before its projection, no longer keeps
      the edit at the old serial, and a projection after the thaw keeps no copy of it.
      `ThawRecord::bumped_from` binds the digest of the text that the bump replaced to the
      generation of the thaw, and the projection of that generation writes over that text alone,
      with no copy. Tested with a crash before the record, before the flip and after the flip
      (review FZ1-002, FZ2-001 to FZ2-003).
- [x] The refusal of a hand edit of a dynamic zone that is not frozen, in the command applier, for
      `ReplaceFile`, `CreateFile` and `DeleteFile` of a `*.zone` file. A `Batch` that deletes a zone
      and makes it again under the same id, and a change of `name` in `zone.toml`, are hand edits
      too, because `journal::marks` moves the marks of the journal forward over them. On a frozen
      zone, a command that changes a file of the zone is refused, and so is a rollback that changes
      one. The operator edits the configuration root, and the thaw imports it.
- [x] A journal cut whose kept journal still ends in the same freeze, so a frozen zone stopped
      for a damaged tail after its freeze has a way back. Test: freeze, a damaged tail, a
      restart that stops the zone, a cut at the freeze, a restart that finds the zone frozen,
      then a thaw (review HE2-003).
- [x] The refusal of a freeze of a zone whose journal is missing, while it serves its files, names
      `tadoru zone journal remake`, which refuses such a zone (`remake.rs`): name the first update,
      which makes the journal again, and then the freeze (C-004 of the review of task 15 of
      `12-zone-replication/01-serial-witness.md`).
      - What it built. `OneReplay::at_files` holds a typed reason, `AtFilesReason`, in place of
        its text, and the refusal of a freeze names the way out of each (`at_files_refusal`,
        review A-FW2-001 and A-FW2-002, which found one way named for two reasons each):
        - a journal that is missing and not lost: make one update of the zone first, a change of
          its records through `POST /api/zones/{id}/records` or an RFC 2136 update that its update
          policy allows, which makes its journal again as a remake, then freeze the zone;
        - a journal that is missing where the revision lists the zone as unmarked and it has no
          anchor, and a journal that the ledger does not say was made while the revision was
          served: `tadoru zone journal remake`, since no update makes the journal again there and
          the checkpoint refuses a zone with no journal;
        - a listed zone with its journal: `tadoru zone checkpoint`, as before;
        - a ledger that does not read: freeze again once `control.sqlite` reads;
        - a journal that ends in a freeze that stands, whatever the reason: `tadoru zone thaw`,
          then the freeze, since the checkpoint and the remake refuse a frozen journal (review
          R-FW-001, older than this change).
        The text of each reason is the one it had. Tests: the words of each reason, the way out
        with an update, with a change of records, and with a remake for both remake reasons, a
        remake that refuses a zone whose journal the next update makes again, a checkpoint that
        refuses a listed zone with no journal, and a frozen listed zone and a frozen journal not
        made while served, each through its thaw to a freeze that lands.
- [ ] A typed witness of each freeze and thaw, so that no cut, remake or restore drops a freeze
      that the journal no longer shows. A table of `control.sqlite` holds each freeze and thaw place
      per zone journal: the zone, the journal id, the sequence, the serial and the kind. The freeze
      and the thaw write their row with their frame, and a finish that fails still leaves it
      (review CR1-003). The cut, the remake and the restore read it. A cut or a remake that would
      drop a freeze with no later thaw row is refused where the journal file is missing or holds
      another id (CR1-001, CRN1-001), and where frames follow the freeze, a change or a second
      freeze (CR1-002). Only a thaw row after the freeze clears it (CRN1-002). A restore reads the
      witness before it replaces `control.sqlite`, which holds it, and a standing freeze refuses
      the restore or needs an explicit flag (CR1-004). A damaged frozen journal that survives the
      restore is named and kept as a freeze (CRN1-003). Until then, a frozen zone whose freeze frame
      is damaged or whose journal is gone is a known dead end that only a backup ends. It changes a
      durable format of `control.sqlite`, so it needs an ADR addition. (Parked on 2026-10-22 at the
      maintainer's call. A second design answered the findings of the first one, but its plan pass
      found a Blocker: a restore into an empty state root would replace the witness rows of the
      archive with the empty local set, so a frozen zone comes back free. The core gap is that no
      lasting identity names one life of a zone, so a copied freeze frame, or a zone made again
      under the same name, can end the wrong freeze. That identity fits with the design of phase
      12. The open decisions are the identity of a zone, how a restore joins the rows of the
      archive and of this node, a state for freezes from before the witness, what an abandon of a
      freeze means, and whether a downgrade is supported.)
- [x] A restore (`Payload::Adopt`) over a frozen zone: refuse it, or record the thaw it needs, so
      the files that it puts back do not differ from a configuration root that the projection
      leaves alone. A restore that deletes a frozen zone, with its journal kept, also lets a later
      command make the zone again, which then publishes frozen with no files in the configuration
      root, so its thaw finds none. The refusal of the hand edit left both out.
- [x] Every store of `state` opens its database with no link followed at its name
      (`SQLITE_OPEN_NOFOLLOW`), and narrows its mode through a descriptor opened with no link
      followed. So a link put at the name of a database after a check of that name is refused at
      the open. The directory of the database is resolved first, so a state root under a
      directory that is a link still opens (ADR-030). Tests of a link to a database elsewhere and
      of a dangling link, for each way that a store opens: the target is not made, written or
      narrowed; and of each way through a linked directory.
- [x] A restore follows no link at the ledger of the state root, for every archive: the check of
      the frozen zones opens that ledger through `ConfigManager::open_beside`, so
      `control.sqlite`, its `-wal` and its `-shm` must each be a regular file of one name, or not
      there, before that open and before the mark. Each kind has its message, and the preview
      prints it. Tests of a link to a ledger elsewhere and of a dangling link, with a frozen
      journal here and with none, of a link at the `-wal` and at the `-shm`, of a second name, of a
      directory at the name, and of the line of the preview: nothing outside the state root
      changes.
- [ ] The checks and the opens of a restore before its mark go by the path of the state root, not
      by the root that it pinned: the check of the ledger here, the check of the frozen zones and
      the kept ledger. A state root moved and replaced by a link after the pin is found only by
      the first `still_at_its_path` of `put_in_place`. No store should open by the path until the
      path is shown to name the pinned root, with a test that moves the root after the pin. This
      is older than the check of the ledger here (RLN-002). (Parked on 2026-10-23, while the
      maintainer was away. The plan pass found five Blockers. A check of the path before and after
      a step does not bind SQLite to the pinned root. SQLite opens its `-wal`, `-shm` and journal
      files by the path, at other times. The claim takes its owner lock by the path, so a restore
      can hold the lock of another root. The reads of the frozen zones decide what a restore can
      overwrite, so they must go through the pinned root. An open before the mark can migrate the
      ledger with no mark. The opens after the mark go by the path too. The first open decision is
      the threat that this guards against, because a person who can move the state root can
      already change it. The others are a way to open SQLite bound to a directory, checks before
      the mark that change nothing, and the order of the pin and the claim.)
- [ ] The opens of a restore after its mark go by the path of the state root. They are the era,
      the sessions, the manager, the adoption and the reconcile of the challenges. The mark can be
      cleared in the pinned root while the work went to another one. (Parked with RLN-002, for the
      same decisions.)
- [x] The warning for a static zone whose records changed without its serial.
- [x] The two routes, the state in `tadoru zone list` and `GET /api/zones`, and the health list.
      The route of the freeze first waits until the queue of updates is empty, at most for the
      deadline of an update, and the command line uses the routes while the server runs. The zone
      editor of the console waits for these routes (#349).
- [x] `manual/zones.md` gains a section on editing a dynamic zone, and `manual/cli.md` the two
      commands. `manual/troubleshooting.md` gains the refusals.

## Testing

- **A freeze writes the journal into the file.** A zone with ten updates in its journal freezes, and
  `records.zone` holds the ten records.
- **A frozen zone refuses an update** with Extended DNS Error 18, and answers queries.
- **A frozen zone survives a restart** as frozen.
- **Another command during a freeze keeps the edit.** Edit the file of a frozen zone, change
  `server.toml`, and the thaw still reads the edit.
- **A save while frozen does not go live.** A query after the save still gets the old record.
- **A thaw with a new record and a larger serial** serves the record, and updates are accepted again.
- **A thaw with a new record and the same serial is refused**, names both serials, and leaves the zone
  frozen.
- **`--serial-bump` thaws the same edit** and keeps the comments of the file.
- **A thaw of a file that does not read is refused** and names the line.
- **A thaw with no change** needs no new serial.
- **A zone with an update policy can be deleted** through `DELETE /api/zones/{id}`, and created again
  over its kept journal.
- **No writer gets past the freeze.** On a frozen zone, `tadoru config edit` of `records.zone`,
  `config apply`, and `zone import --replace` are each refused, and the old records serve until the
  thaw. An edit in the configuration root goes live at the thaw. `DELETE /api/zones/{id}` is a `409`.
- **A static zone with `$INCLUDE` freezes and thaws**, and stays static, and unrelated commands during
  the freeze pass.
- **A new apex of a dynamic zone is refused** without a freeze, and goes live at the thaw with the
  records.
- **Each mark rebuilds one state.** Freeze, edit, thaw, checkpoint and roll back to the generation
  of the freeze: the zone holds the records before the edit. Roll back to the generation of the thaw:
  it holds the records after it.
- **A crash between the generation and the thaw transaction** starts with the zone thawed and the
  transaction appended. A crash before the generation starts with the zone frozen.
- **A hand edit of a dynamic zone that is not frozen is refused** with the freeze command in the
  message.
- **A static zone takes a hand edit at once**, and a change without a serial logs a warning.

## References

- `05-dynamic-updates.md` - the journal, the checkpoint and the dynamic zone.
- `04-zone-files.md` - `Document::apply`.
- `docs/00-project/05-storage-layout.md` - the failure mode this design answers.
- `03-config-store-and-api/05-file-watcher.md` - the watcher that leaves a frozen zone alone.
- [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) - serial arithmetic.
- [RFC 1996](https://datatracker.ietf.org/doc/html/rfc1996) - NOTIFY, which reads the serial.
- BIND 9 `rndc freeze` and `rndc thaw` - the model.
