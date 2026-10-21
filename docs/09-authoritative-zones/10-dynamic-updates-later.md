# Dynamic Updates, Later Work

## What

The open tasks of `05-dynamic-updates.md` that go past the exit criterion of phase 09. Dynamic
updates work with their policies without them. The maintainer moved them here on 2026-10-16, so
that feature 05 could close on its core. Each task keeps its text, its order and its notes, and
the design of each stays in `05-dynamic-updates.md`.

## Tasks

- [x] A check that every writer of a journal shares, so an accepted update cannot make a
      checkpoint of 16 MiB or, against the files of the running revision, a generation of 256 MiB
      that can no longer be written. Review of the record change of the API found the gap (AD4-002,
      2026-10-19). ADR-094 decides the room of a zone and of the set, and the design is in
      `05-dynamic-updates.md`.
- [x] The check of a generation counts the room of the set (ADR-094, ADR-096): every file of the
      new generation, plus the room past its file of each zone with a transaction past its base.
      An edit by the operator and a thaw are refused where they raise that room past the whole
      configuration. A rollback, a restore, an adoption and the recovery of a staged revision warn
      and activate. So they can still leave the set past the whole until the operator makes room,
      and each update that grows a zone is refused until then. A checkpoint is not counted.
- [x] A replay in `zone` that folds every change of a journal and builds the zone once
      (`Zone::replay_all`), so a start, a generation, a checkpoint and a cut cost the records plus
      the changes, not the records times the changes. `replay_one`, the cut and `first_bad` call it.
      The rules of a zone run on the zone at the head, with the replay one by one as the fallback on
      any error, so every error is the same at the same transaction (option (a), the maintainer's
      choice of 2026-10-20). `05-dynamic-updates.md` says the difference for a journal that this
      build did not write, for a start and for a cut. An update is one transaction, so
      `Zone::update` and `Zones::with_zone` stay as they are. ADR-097 keeps the trigger of ADR-081
      with the reasons that remain.
- [x] `tadoru zone checkpoint <zone>` with the server stopped, and its entry in `manual/cli.md`. It
      serves the running revision as a start would, with no write, so the room of the set is counted
      as the server counts it. It binds a listed zone with no anchor to its files, records the
      person who asked, and refuses an unfinished command, an unfinished restore, a config root that
      holds an edit and a revision that does not verify.
- [x] `tadoru zone checkpoint <zone>` through the socket, `POST /api/zones/{id}/checkpoint` (ADR-098).
      The kernel's word on the socket proves an operator for it, and an account on a TCP door. A
      key replays the first answer, so a slow checkpoint and its retry make one revision.
- [ ] `bound` refuses an update onto an empty journal that the revision served does not mark and
      that the ledger does not hold as made under that revision, so the applier answers no update
      onto such a journal that the start would leave at the files (ADR-078). It reverses the rule
      that an empty journal needs no first revision. (Needs an ADR of its own first.)
- [ ] The rollback: the six rows of the table, the base transaction, the generation as the commit,
      the transaction appended at the start where it is missing, and the refusal where the journal
      no longer reaches. The rows will keep the serial that the rollback already moves forward from
      the served serials (`08-zone-defaults.md`): the base transaction of a row, and a zone that a
      row writes out, will carry that serial rather than G's. The current journal must hold the
      marks of the generation (ADR-079).
      Otherwise the rollback is refused, and the refusal names the cut or the remake that dropped
      the mark, where one replaced the journal. The rollback records the marks of its generation.
      Until then, `journal::marks` lists as `unmarked` each zone that the parent marked or listed,
      each zone that the parent does not hold and whose journal exists, each other zone whose
      journal holds history, and each zone whose journal it finds where the running record cannot be
      read. It also lists each zone whose current journal is lost (ADR-079).
- [ ] The journal of a deleted zone kept while a kept generation holds the zone. A zone made again
      over a kept journal has history that no parent marked, which `journal::marks` lists as
      `unmarked`.
- [x] A rollback of a frozen zone refused, and the freeze state never changed by a rollback. A
      rollback that changes any file of a frozen zone, its deletion included, is refused with the
      way out of a thaw (`ConfigManager::check_rollback`). The freeze is a transaction of the
      journal, and a rollback appends none, so a rollback that passes leaves the zone frozen. The
      test `a_rollback_leaves_a_frozen_zone_frozen` holds both: the zone stays frozen and its
      journal keeps its bytes after a refused rollback and after one that passes. When the rows of
      a rollback land, that test holds them to this rule.
- [x] The prune of the journal behind the kept revisions (ADR-151), 1 of 4: the ledger and the
      lock, in `crates/state`. `ControlStore::record_pruned_base` raises the base and the checksum
      of a journal in place, and refuses a lower base, a journal not in place and a journal that
      another replaces. The caller proves the pair by reading the header of the current file
      again under the lock of the applier. `ControlStore::record_replacement` takes, for a cut, a
      file base at or above the base of the row, where that row was in place, and raises the row
      to it in the same transaction. The server makes `prune.lock` at its start with mode 0644,
      opened with no link followed and in no archive. A live backup holds it shared from before
      its copy of `control.sqlite` to after its last copy into staging, and refuses where it is
      missing. No archive is written into the state root, and a restore refuses an archive that
      names a lock of the node. `05-storage-layout.md`, `manual/backup.md` and
      `manual/troubleshooting.md` say so. The archive carries no journal yet, so the hold serves
      the backup task below.
- [x] The prune, 2 of 4: the choice of the new base and the skip rules (ADR-151 points 1 to 3). B'
      is the lowest floor of the chain of the journal under each kept revision, as `chain()` gives
      it, and the lowest base mark that counts. The kept revisions are the directories on the disk
      but for those of revisions that never ran, and a record that does not read stops the tick.
      The gates of point 2, the due rule of 1,000 frames or 4 MiB, the yield of ADR-081, and the
      fair order, where a zone that gave up goes behind the others. With a test of the first
      journal of a zone, whose floor is below every mark. `config::journal::prune` holds it as a
      function that reads no file, with a walk of random chains as its property test. The timer
      reads the inputs and acts on the plan in 3 of 4.
- [x] The prune, 3 of 4: the rewrite (ADR-151 points 4 and 5). The copy to `updates.jnl.prune`
      outside the lock of the applier, up to a whole end, with the bounded rounds. The last append,
      the rename, the sync, the ledger and the move of the head and of the cached bound under one
      hold of the lock. The base rule of the start, the recovery and `cut_of`: a file base at or
      above the ledger base, where the file holds the floor and the marks that count. Crash tests
      after each step: a cut and the recovery of a command at `received` work after a crash
      between the rename and the ledger, and an update is refused after a failed sync of the
      directory, though the new file reads. The move of the head keeps the base of the new header
      in `Head::At`. A prune changes no record, but it moves the version of the records of the
      zone once, because the version names the history of the journal (ADR-095 Decision 7). A
      client then gets one `409` and reads again. A test holds both. `config::journal::rewrite`
      writes the file, and `ConfigManager::run_one_due_prune` holds the order, after the
      checkpoint of each tick. The start deletes a stray `updates.jnl.prune`. The copy reads the
      journal whole, which `05-dynamic-updates.md` notes against the ADR.
- [ ] The copy of a prune reads the journal a frame at a time, as ADR-151 point 4 says, rather
      than whole, as every reader of a journal does today. (Needs a reader of frames from an
      offset in `zone::journal`.)
- [x] The prune, 4 of 4: the restore takes `prune.lock` exclusive after the lock of the state root,
      and holds it until `mark_finished`. Where a backup holds it, the restore says so and waits.
      The restore keeps the file in place, and puts back nothing over it. `tadoru restore --yes`
      takes it after its checks and before its mark, with `PruneLock::take_waiting`, whose
      callback writes the line on standard error. A preview takes none, and a state root with no
      lock file needs none, because no backup holds it.
- [ ] The deletion of the journal of a deleted zone, once no kept revision holds the zone. It needs
      a terminal state of the ledger for a journal that is gone, whose meaning each reader and
      writer of ADR-079 knows: `journals_of`, `successor`, `replacement`, `zones_with_journals`,
      `record_in_place`, `record_replacement`, the recovery and `chain()`. Such a journal is never
      an anchor, a current journal or a target to append to. It also needs one hold of the lock of
      the applier for the check of the kept set and the gates, the record of that state, and the
      deletion, so that no rollback or new zone takes the journal in between. The maintainer split
      it from ADR-151 on 2026-10-20, so that the prune lands first.
- [ ] Aging: the refresh time, `refresh_after`, the hourly sweep, and `;refreshed=` in the file. The
      sweep goes through `submit_update`, or moves the head of the applier, because a head of the
      live revision reads any other append as a lost journal. The sweep passes over a frozen zone
      until its thaw (`06-freeze-thaw.md`).
- [ ] The ledger keeps a row of origin `DynamicUpdate` or `Acme` while the journal holds its
      transaction, and the highest sequence of each journal id, which the start reads. Older rows
      go. `docs/00-project/05-storage-layout.md` and `manual/backup.md` say so. Without the rule,
      every DHCP renewal adds two rows to `control.sqlite` for ever. The recovery finds a command by
      the digest of its id alone, so once the ledger drops old rows and an id can come back, this
      task decides how a stale frame in a journal that no prune reaches is told from the new
      command: the time of the transaction against the time of the row, or places kept for pruned
      rows. The rows of record changes have the prefix `records:` in their id. They keep the bound
      of ADR-095 Decision 10 until this prune lands, and this prune then takes them as it takes
      `DynamicUpdate`.
- [ ] The restore replaces and removes journals, with the note in
      `03-config-store-and-api/14-backup-restore.md`. The restore records the marks of its
      generation, which clears the zones it lists. Until then, a journal from after the backup
      stays, and `journal::marks` lists its zone as `unmarked`, because a restore puts back files
      and takes no first marking.
      (Needs a design of its own: three drafts of an ADR were refused in review. A backup beside a
      running server has no point where the ledger, the generations and the journals hold still.
      A backup with the server stopped has one, but its restore needs a trial run that holds off
      every writer of the state root and keeps a way out after the replace.)
- [ ] The records of a name age as one group, and a delete and an add of the same record is a
      refresh.
- [x] The gauge `dns_journal_transactions` per zone: the transactions after the base, as the next
      start replays them and the limits of a checkpoint count them. `ConfigManager::journal_transactions`
      reads the journal of a zone through one handle and keeps the read under the device, the inode,
      the length and the times of change of that handle. It reads the file again only where one of
      them moved, or where the file changed less than two seconds before the read, because two
      writes in one tick of the clock of the file system leave the same times. A new revision works
      out only the base again. So every writer of a journal is
      counted with no hook of its own, and an idle server reads none. A zone with no journal reads
      0. A count that cannot be known keeps its last value: a journal that does not read, one damaged
      before its end or of another zone, a journal missing where the ledger or the record knows of
      one, and a zone that the revision lists with no anchor. A torn append counts the whole transactions before it. A
      zone that a revision deletes reads 0 until the process ends (option (a) of the audit, chosen on
      2026-10-20).
- [ ] The series of `dns_journal_transactions` of a deleted zone removed, rather than set to 0: an
      idle timeout of the exporter for gauges, with every gauge set again at each sample, because the
      timeout is by kind of metric and would drop the gauges that are set only when they change, such
      as `dns_config_running_revision` (option (b) of the audit).
- [ ] The backup copies `control.sqlite`, then the generation, then the journals, and a start sends a
      journal that ends short of its marks to the path of a lost journal. A note in
      `03-config-store-and-api/14-backup-restore.md`. The backup already holds `prune.lock`
      shared while it copies (ADR-151), so the copies of the journals go inside that hold.
      (Needs a design of its own: three drafts of an ADR were refused in review. A backup beside a
      running server has no point where the ledger, the generations and the journals hold still.
      A backup with the server stopped has one, but its restore needs a trial run that holds off
      every writer of the state root and keeps a way out after the replace.)
- [x] Profile `Zones::with_zone` on the set of one million records, and find which check takes the
      second of an update. It was the check of the alias targets, about 1.0 s of 1.04 s: it sorted
      every owner of each zone and looked up the zone that answers every record, though only the NS
      of each apex names a target that the check reads (`docs/99-reference/benchmarks.md`, "The
      checks of `Zones::with_zone`"). A persistent map for `Zone::update` stays a later choice.
- [x] The check of the alias targets sorts and looks up only the owners that hold an NS, PTR, SRV
      or MX record, and takes the target of a record of those types before it looks up its owner.
      `with_zone/1m` went from 1,079 ms to 65.7 ms. `with_zone/1m-ptr`, whose last zone
      is a reverse zone with a PTR record at every owner, went from 1,180 ms to 235 ms.
      Tests: among the owners, the refusal names the first by its key where owners with none of
      those records sort between; the owners come before the cuts; and on random zones, owners
      with none of those records, added or taken away, change no refusal.
- [x] The recovery appends a thaw that the last run committed and did not append before it scans
      the journals for the commands without a revision. The scan counts the head mark of the
      running generation, which is the thaw, so it read the journal of the zone as lost and kept a
      command of that zone at `received` for one more start
      (`the_recovery_appends_a_waiting_thaw_before_it_scans`).
- [ ] `STATE_ROOT/zones/<zone-id>/pending.jnl` for the change transaction of a rollback, row 2 of
      the table of `05-dynamic-updates.md`: the applier writes and syncs it before it activates
      the generation, the start appends it before the scan of the waiting commands and deletes
      it, and the remake takes and deletes it. A thaw carries its transaction in its `ThawRecord`,
      and the base transaction of a rollback is to carry its own in the generation the same way,
      so neither needs the file. (Needs the rollback rows above, and an ADR of its own, which is
      to supersede the refusal of the remake while the file exists in ADR-079 and to decide the
      cut and the form of the base. The plan is in `/tmp/tadoru-review/pending-jnl/report.txt`.)
- [ ] The check of a restore reads no journal while the archive carries none. The restore lists
      each zone that has one, and the start serves its files (ADR-079). The backup task that
      copies the journals replays them here.
      (Needs a design of its own: three drafts of an ADR were refused in review. A backup beside a
      running server has no point where the ledger, the generations and the journals hold still.
      A backup with the server stopped has one, but its restore needs a trial run that holds off
      every writer of the state root and keeps a way out after the replace.)
- [x] Each command that an ACME record makes gets an id with a random 128-bit part, as an update
      does: `acme_id()` is `acme:` and 32 hex digits, `submit_acme_record` refuses any other form
      before it reads anything, and the run takes a new id for each add and each removal. The
      journal digest of the transaction binds the id and the record (`journal_digest`), so two of
      them never share it. The test `each_acme_id_is_another` holds that two calls give two ids.
- [ ] Each command that the sweep of aging makes gets an id with a random 128-bit part, as an update
      does, so two of them never share the digest in the journal. (Needs the sweep of aging.)
- [x] The `query_from` half: NOTAUTH and code 18 only for a sender that the zone also answers, and
      the same REFUSED for a frozen zone. Built with `query_from` (f86ea29c). The question path and
      the update path read the list through one helper with the address canonical, and a frozen
      zone is held to it by a test of its own.
- [ ] An API route runs `zone journal remake` and `zone journal cut` beside a running server, as
      ADR-079 plans. It holds the lock of the applier across the decision and the making, and
      `check_after` reads the zones held stopped and the unsettled ones as `replay_for_generation`
      does. Tests: a remake beside an update of another zone, and beside a zone held stopped.
- [x] A zone noted due because the room of the set is full is checkpointed by the tick whatever its
      limits say (`Why::Room`), and still gives way to waiting updates (review of ADR-098, ARN1-01).
