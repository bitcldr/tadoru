# Dynamic Updates, Later Work

Tracked in [#452](https://github.com/TadoruDNS/tadoru/issues/452).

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
- [ ] The rollback rows (parked). A rollback to generation G would write each zone with a journal
      back to the zone at the head of G, with a transaction in its journal that binds the new files
      to it, so the zone takes updates at once. A zone whose journal no longer reaches G would keep
      today's path. The table of `05-dynamic-updates.md` and the transaction that the start writes
      again (`pending.jnl`) belong to this task. The maintainer parked it on 2026-10-21. Three
      drafts of a decision went to review, and each review found a new layer: the restore of a
      backup taken during the rollback, a record of the running revision that does not read, a
      replacement of the journal that a crash left half done, a zone whose kind changed between the
      revisions, and a stored answer that names the zones that fell back. Today a rolled-back zone
      with a journal serves the files of G and refuses updates until a checkpoint, a thaw or a
      remake binds its journal to them (ADR-079). `tadoru zone checkpoint` binds it, through the
      route or with the server stopped. `journal::marks` lists as `unmarked` each zone that the
      parent marked or listed, each zone that the parent does not hold and whose journal exists,
      each other zone whose journal holds history, and each zone whose journal it finds where the
      running record cannot be read. It also lists each zone whose current journal is lost.
- [ ] The journal of a deleted zone kept while a kept generation holds the zone. A zone made again
      over a kept journal has history that no parent marked, which `journal::marks` lists as
      `unmarked`. (Parked with the rollback rows: a zone made again over a kept journal takes a base
      transaction of those rows.)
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
      checkpoint of each tick. The start deletes a stray `updates.jnl.prune`. The copy read the
      journal whole until the frames below.
- [x] The frames, 1 of 9: the largest frame of the writer, `zone::journal::MAX_FRAME` of 512 MiB
      with its length and check (ADR-168). The writer refuses a longer transaction as it encodes
      it. The reader takes any length, as before. `journal::read` reads each frame with the two
      steps that the reader of a source shares. Tests of the writer at the cap and one octet past
      it, of a length past the cap that reads as before, of the ratio of wire to text of each type,
      and of a frame of sequence 0 behind a header base of `u64::MAX`.
- [x] The frames, 2 of 9: `zone::journal::Frames`, which reads the frames of a source from an offset
      after a sequence, one frame in memory, with a ceiling that it reads no octet past.
      `Header::read_from` reads a header from a source, with the errors of `Header::read`. Tests of
      a cut at every octet, reads of one or three octets, interrupted reads, a ceiling, damage and a
      source that fails. Its buffer grows to the frame and no further.
- [x] The frames, 3 of 9: the fuzz target `journal_read` drives `Frames` over reads of sizes that
      the input picks, with interrupted reads, from any whole frame, with a ceiling or a failure of
      the source at any offset, against its own second reading of the layout.
- [x] The frames, 4 of 9: the copy of a prune reads the journal with `Frames` and writes each frame
      as the file holds it. It keeps the history of the new journal as it writes, and no list of
      its frames, so the head moves to that history. A damaged frame is
      `JournalFileError::Damaged`. The steps of the history move to `config::journal`.
- [x] The frames, 5 of 9: the copy stops at the end that the zone served at the plan: the place of
      its head and the history up to it, which the first hold takes. A file that ends before it, or
      holds another history there, changed. A zone whose head is not at the journal of its plan is
      left alone as unsettled.
- [x] The frames, 6 of 9: a delta measures the length of the file first and reads the frames up to
      it alone, so a frame that lands meanwhile is the next round's. Its append reads that range
      again, and the range must end at the same frame. The delta keeps no octets and no list.
- [x] The frames, 7 of 9: a damaged journal is `Pruned::Damaged`. The zone goes behind every due
      zone with no damage, its journal is read again after an hour or once the file shrinks or is
      replaced, and each read that finds the damage warns (`manual/troubleshooting.md`). The count
      of the octets of a plan reads a frame at a time too.
- [x] The frames, 8 of 9: a journal of the same id that ends before the served end, or holds another
      history there, lasts as damage does (`Lasting`), and so does not starve the other zones.
- [x] The frames, 9 of 9: the prune reads its copy again before the head moves: whole outside the
      lock, and the frames of the last append under it. After the rename it checks that
      `updates.jnl` is that file, with its length and its header, and only then moves the head
      (ADR-151 point 4 step 6).
- [x] The decoded size, 1 of 5: the reader checks the form of a frame record by record (ADR-171).
      It reads each record from its own octets and writes it again into a small buffer of its own.
      Then it compares the two, so no reader writes a whole frame again. Every frame reads, or is
      damage of the same kind, as before. Tests of each kind of damage behind two faults, and of a
      name that points into the record before it. A test of a buffer that holds one record of a
      frame of about 215 KB. The reader of a frame held the frame, its records and the frame
      written again (review JFF-002 of the frames).
- [x] The decoded size, 2 of 5: the check held to the check that wrote the whole frame again. The
      tests run over every seed of `journal_read`. They also run over each octet of a frame that
      holds every type of record that `dns-proto` reads, flipped and sealed again. Each runs after
      the right sequence and after a wrong one. A test of the names in the data of each type, compressed.
      Seeds of a change of a thousand short records.
- [x] The decoded size, 3 of 5: `Frames` keeps no record. A frame gives its sequence, its checksum,
      its offset and its octets, so the reader of frames holds one frame and one record. The lists
      of `journal::read` grow as records decode, and take no size from a count of the frame. Tests
      of the memory of both readers, each with its control, on records of the worst shape too. The
      harness of those tests lives in `zone`, and a test holds every source of `zone` inside it.
- [x] The decoded size, 4 of 5: the fuzz target `journal_read` reads the form of each frame a second
      time. The kind of damage of each frame must be the one that reading gives. Mode 2 builds
      records of every type that `dns-proto` reads.
- [x] The decoded size, 5 of 5: the benchmark of the readers of a journal, before and after, with
      their peaks of memory, in `docs/99-reference/benchmarks.md`.
- [x] A cut that keeps a frame past `MAX_FRAME`, 1 of 7: a test of another crate runs a closure
      under a smaller bound of the writer of a journal (`zone::journal::with_writer_bound`, feature
      `test-support` in a build with debug assertions). The bound only goes down, and the bound before comes back when the closure
      returns or panics. A crate names the feature in its `[dev-dependencies]` alone. Before this
      task, a cut whose point keeps a frame past `MAX_FRAME` failed at each run:
      `Journal::write_new` wrote each kept frame again with the writer, whose bound refuses it.
      That matters where the frame is at or below the floor of the running revision, which a cut
      must keep, so only a remake was left (review JFFP-008 of the decoded size). Tests: a frame
      one octet past the bound is refused and one at it is written, and the bound comes back after
      the closure, nested or after a panic. A bound past `MAX_FRAME` gives `MAX_FRAME` (plan pass
      CBP-006).
- [x] A cut that keeps a frame past `MAX_FRAME`, 2 of 7: the cut refuses a point past `i64::MAX`,
      the highest sequence that the ledger records, before it says anything. The copy of 3 of 7
      drops the check of `Journal::append`, so the ledger would refuse such a cut at each run (plan
      pass CBP-002). The base needs no check of its own: the file holds the floor, and the ledger
      or the record of a revision holds the floor as an `i64`. Test: a journal at base
      `i64::MAX - 1` with whole frames up to `i64::MAX + 1` is refused at its last good frame, and
      is cut at `i64::MAX`.
- [x] A cut that keeps a frame past `MAX_FRAME`, 3 of 7: the cut copies each kept frame as the file
      holds it (`Journal::copy_new`), as the prune does, and writes none again. It reads each frame
      up to its point with `Frames` and its checks, and keeps none. Then it writes the header and
      the octets of those frames, syncs once, reads the new file back, and holds it to those octets.
      A header that is not a cut of the file, a frame that stops before the point, and a read that
      differs make nothing. So a frame that an older build wrote past `MAX_FRAME` no longer stops a
      cut, below, at or past the floor. The decision stops at the first bad frame, and the octets
      after it stay in `updates.jnl.replaced` alone (plan pass CBP-007). Tests: a cut that keeps a
      frame past the bound of the writer below the floor, at it and past it, then a start and an
      update, with the refusal of the writer as the control. The copy of such a frame holds its
      octets, where the writer refuses it.
- [x] A cut that keeps a frame past `MAX_FRAME`, 4 of 7: `Journal::write_new` writes a new journal
      with no frame, and `JournalFileError::Copied` goes, so no caller writes the frames of a file
      again through the writer (plan pass CBP-004). A test that wrote frames to a new journal
      copies them with `Journal::copy_new`.
- [x] A cut that keeps a frame past `MAX_FRAME`, 5 of 7: `finish_journal` reads the header alone of
      an `updates.jnl.new` that no row names, before it moves it aside. A copy that a crash cut
      short can be as long as the journal it copies, each frame up to 4 GiB, and the read took it
      whole (plan pass CBP-001, review RCB-004). Tests: a sparse
      `.new` of 1 TiB goes aside, and a copy cut short inside a frame goes aside at the next run,
      which cuts again with one audit row.
- [x] A cut that keeps a frame past `MAX_FRAME`, 6 of 7: a cut or a remake whose new journal fails
      before the ledger records anything says that nothing was recorded, and that a run again
      decides afresh. A record of the ledger that fails says that the ledger may hold it or not, so
      a run again finishes it or decides afresh. A move of a journal after it that fails says that
      the next run finishes it. A record in place that fails says that the new journal is in
      place, and that a run again or a start records it where the ledger did not (review
      RCBC-001). Each command says what it drops once the new journal is made. The error of a run
      that fails at its record or after it says that too, with the commands that wait, because the
      run that finishes the work names only the new journal and the point (plan pass CBP-003,
      review RCB-001, RCB-002, RCBC-003). Tests: with the hooks
      `config::fail_next_new_journal_for_tests` and `config::fail_journal_step_for_tests`, the cut
      and the remake fail at the write of the new journal, at the record, at the move aside with a
      command that waits, and after the record in place landed. Each says its words. A run again
      finishes the work or decides afresh, with one audit row, and after the record in place it is
      refused and changes nothing.
- [x] A cut that keeps a frame past `MAX_FRAME`, 7 of 7: tests of a copy that makes nothing: each
      header that is not the cut, a source of another zone, a point past the whole frames, a
      damaged or short frame before it, and a read that differs (plan pass CBP-005). Tests over
      drawn journals, with a raised base, a damaged or short frame, junk after the frames, and a
      smaller bound of the writer: `Journal::copy_new` writes the header of the cut and the octets
      of the journal up to its point, or makes nothing.
- [x] The outline, 1 of 7: `journal::outline` reads a journal as `journal::read` does, and keeps
      no record. It gives the header, the end, and a summary of each whole frame. Each summary
      holds the kind, the sequence, the two serials, the time, the command and the checksum. It
      also holds the length of the frame and the count of records of each flag. One loop reads
      both, so each refuses what the other refuses, with the same damage at the same offset. Today
      each caller of `journal::read` holds every record of the journal at once, and most take none
      (review JFFP-007 of the decoded size). Hand tests of each field, and of the marks.
- [x] The outline, 2 of 7: `journal::extent` gives the header, the last sequence and the end
      alone. `journal::decode` gives the outline and the records in one pass, by the same loop, and
      pairs each record with its summary. The three are held to the reading that keeps every
      record. The tests hold them at each end and each refusal of a header, and over every seed of
      `journal_read`. They hold them over each octet of a frame of every type, flipped and sealed
      again, and over frames past the bound of the writer. The fuzz target `journal_read` holds
      them to the reading. The bounds of each frame come from the journal, not from the writer
      (review RAU-001). A memory test of the outline of a frame of short records, with its control.
- [x] The outline, 3 of 7: the readers that write nothing read no record: the frozen journals of
      a restore, the chain and the marks of a generation, the header and the freeze of a journal
      command, the export, the serial of a rollback, and the gauge. A memory test of the frozen
      journals, with its control.
- [x] The outline, 4 of 7: the tests that take the records of a journal read them with the
      full reading. They read it through `Journal::open_reading`, a helper of the tests, or
      through `journal::read`. So the move of the next task leaves those tests as they are. The
      tests of the triggers write their journal and read it, in place of a reading built by hand.
      A test holds a journal put in place with frames to its last frame. Another holds the wait of
      a thaw to the checksum of its frame, which no test held before (review RAVA-006).
- [x] The outline, 5 of 7: the open and the replay, and every reader that shares their helpers.
      The writers open a journal with its outline, and the place of a new journal reads its
      extent. Each update, the append and the wait of a thaw, and the lost reading of a replay
      read no record. So do the scans of the start, the recovery of the changes of records, the
      triggers of a checkpoint and the check of a hand edit. The triggers keep counting no octet
      for a frame past `MAX_FRAME` (changed later, by the task of the
      trigger below), with a test of a summary past it. The replay of a start, of a
      generation and of a checkpoint reads every record with its outline in one pass. So does
      the checkpoint, which keeps its full reading. The helpers take the outline. These readers
      share them, so they move in one commit.
- [x] The outline, 6 of 7: the check of a thaw, the freeze and the mark of a thaw read the outline
      of the journal, where they read the full reading of the checkpoint. So do the head of a
      checkpoint and its check of a freeze, with the same refusals (review RAVA-005). The build of
      the files of a checkpoint keeps the full reading. The free `journal::state` goes, and its
      tests move to `Outline::state`.
- [x] The outline, 7 of 7: a memory test of an update over a journal with a frame of many short
      records, with its control. The peak and the time of a start, and the time of an update
      over a long journal, before and after, in `docs/99-reference/benchmarks.md`.
- [x] The trigger of a checkpoint counts the octets of a frame past `MAX_FRAME` as the file holds
      them. The maintainer chose this on 2026-10-25. Only a journal of an older build or one made
      by hand holds such a frame. Before, `counted_length` counted none past `MAX_FRAME`, as the
      triggers did when they wrote each frame again and the writer refused it. Now `AfterBase::of`
      counts `Summary::length`, `counted_length` is gone, and such a frame makes its zone due, as
      ADR-070 and ADR-081 say ("more than 4 MiB of them"). The test
      `a_frame_past_the_largest_counts_its_real_octets_in_the_triggers` holds it. Not part of the
      outline.
- [ ] The outline read from the open file, and not from a copy of its octets in memory. Each
      reader of a journal holds the file once while it reads it: an update over a journal of
      9.0 MB held 9.0 MB (`benchmarks.md`). A read error can then come in the middle of a
      reading, and a reader outside the lock reads over a longer time (plan Q2 B of the outline).
      Not part of the outline. (Parked on 2026-10-25 at the maintainer's call: the gain is a few
      megabytes at a start.)
- [ ] The replay decodes only the frames past the point that it replays from. Today it decodes
      every record, those below its floor too, which a journal keeps until a prune. That is one
      decoded reading at a start: 9.5 MB for 50,000 short records (`benchmarks.md`). The replay
      chooses which frames it replays, so this needs a plan of its own (plan Q3 B of the
      outline). Not part of the outline. (Parked on 2026-10-25 at the maintainer's call: the gain
      is about 9.5 MB at a start of 50,000 records.)
- [x] The check of a pruned journal, 1 of 4: a reading under the lock takes a new head of a zone
      only where the journal holds what this process wrote: where this process holds a head `At` of
      the journal of the file, the file ends at its place and holds its history. Otherwise it
      answers `Stop::Differs`, and the first reading that finds it stops the zone in this process,
      with its head unsettled: a generation, also one refused because it changes the zone, a
      checkpoint, a freeze and a thaw. Each refusal says that this process stops the zone until a
      start reads the journal again (ADR-172). The check after the rename reads no frame. Each
      update reads the journal whole and refuses one whose history differs, and a change of
      `zones/` by another process is outside what the server guarantees. A gate of the zone for a
      read after the rename was weighed and not taken: it refused every writer of the zone at each
      prune, and closed no window against such a process (review JFG-002 of the frames, plan pass
      JFGP-001 and JFGP-006, review RJG-002, RJG-004, RJGA-002, RJGA-004 and RJGA-005). Tests:
      after a prune, frame 6 written again with a valid checksum and the same length, in place and
      as a file swapped in under the name, and a whole frame 7 appended, are refused as lost by the
      next update, and stop the zone at the next generation, which serves none of it. A file of the
      same octets swapped in, and no change, let the generation take its head. A checkpoint, a
      freeze and a thaw that find the difference are refused with true words and stop the zone
      (review RJGC-001), and after the checkpoint a start with the journal kept serves both
      updates.
- [x] The check of a pruned journal, 2 of 4: the cause stays beside the stop
      (`ConfigManager::differing`), so each later generation that changes and marks a zone stopped
      for a journal that differs is refused with the reason of the stop, and a published deletion
      takes the cause with the stop (ADR-172 point 3, review RJGA-003 and RJG-003). Tests: after
      the stop by a generation, or by the first generation that changes the zone, each edit of
      `records.zone` is refused with true words, the zone stays stopped, and a start with the
      journal kept serves the file. A zone made again after a deletion is another zone.
- [x] The check of a pruned journal, 3 of 4: a check after the rename that fails stops the zone in
      this process under the same hold, with its head unsettled, where a head left unsettled alone
      let the next generation serve the file (ADR-172 point 1, review RJGA-001). Tests: a renamed
      journal that is another file of the same octets or with frame 6 written again, cut to its
      header, or with another header stops the zone, and the next generation serves none of it.
- [x] The check of a pruned journal, 4 of 4: the check after the rename also reads the name with
      no link followed, and the name must give the file that the check opened, on a Unix target
      (ADR-172 point 1, review RJG-001). A check that fails stops the zone. Tests: a swap of the
      name after its open, to a file of the same octets or to frame 6 written again, and a link in
      place of the name, stop the zone, and the next generation serves none of the file.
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
      it from ADR-151 on 2026-10-20, so that the prune lands first. (Parked on 2026-10-22 at the
      maintainer's call. Until then, the journal of a deleted zone stays on disk, as ADR-151 says,
      which costs only disk space. A plan pass of a first design left six decisions open. A gone
      state must also cover a journal that a link names with no row of its own. A zone can be made
      again while a cleanup is unfinished. An older archive can still need the journal, which is
      easier to decide once backups carry journals. The work under the lock of the applier needs
      a bound. The ADR must supersede the parts of ADR-079 and ADR-151 that it changes. And a
      stopped cut or remake needs a rule for a gone journal.)
      - It must also end the trace that a journal leaves in the ledger: the rows of
        `journals` that name the zone, the statements of its freeze state, and the history that
        the ledger holds of the journal with no row of `journals` (ADR-332 point 2). A stub zone made
        over the journal of a primary takes no change of its settings while any trace stands
        (decisions 14 and 137, `12-zone-replication/02-axfr.md`), and only this deletion lets
        such a stub take one. Its tests: a stub over a deleted journal takes `PATCH`.
- [x] Aging, A1a1 of ADR-156: the frames of aging, as this build replays them, pinned by tests whose
      frames come from today's writer where it writes them, and made by hand where it never does.
      A1a was one line here, and it is split into A1a1 to A1a5, each one commit, with A1a3 in two
      parts, because the plan pass found it about 1,400 lines.
- [x] Aging, A1a2: the time of a record in the zone, from the marks of its files, each turned into
      the identity of its record before the compile moves records into cuts and glue. Every change
      of the zone that keeps its records keeps the times, a stop clears them, and a removal and a
      turn off drop the time of their record. A zone keeps only the times of records it serves.
      `Zone::times` gives them in canonical DNS order: the owner by RFC 4034 section 6.1, then the
      type number, then the canonical data. No writer writes a time yet, so until A1a4 a
      replacement of a marked record drops its time, in the zone and in the replay alike.
- [x] Aging, A1a3a: the replay and the fold of the times of a frame. An `Addition::New` is a new
      record, a set or a clear of the time of a record that the zone serves as written after the
      removals, and the SOA is never a time. A time on `TurnedOn`, on `AddedOff`, on a record held
      off, or on a record that the same frame adds or turns on is refused, and so is a time outside
      the range of a mark. A serial stays only for a change of times alone. The pins of A1a1 take
      these results. Tests: a removal hidden in a frame with an equal serial, a time on a turn on, a
      record added twice or turned on and given a time in one frame, an add off at an equal serial, a
      lifetime change over a restart, and frames of a build of today. Fuzz: `journal_read` and
      `replay_fold`.
- [x] Aging, A1a3b: the oracle of the replay of times, each row with its times written out: the last
      time that a mark holds and one second past it, the SOA, a record held off, the other kinds of
      add at an equal serial, and a fold that runs on frames of times. Seeds of `replay_fold` and
      `journal_read`.
- [x] Aging, A1a4: the time carried through a replacement with the same identity: a new lifetime, or
      another case of the owner or of a name in the data. `Change.times` carries it into the zone
      after and into the frame, the only place where A1a writes a time. A replacement with another
      identity carries none. Tests: a crash after the append and after the publication, a frame of
      a build before A1a that replays as static, a CNAME with another target, a checkpoint after a
      carry, whose kept layout keeps the mark and whose whole export writes none, and a kept
      checkpoint that keeps a mark whose time the zone dropped, until A2b. `manual/configuration.md`
      says to checkpoint each zone with a mark before an older build. Fuzz: `zone_update`,
      `zone_edit` and `replay_fold`.
- [x] Aging, A1a5: tests in `config` of the times over a cut, a cut of the cut chain, restarts, the
      crash boundaries of a cut, a rollback and a restore. The journal holds five frames, each with
      an effect on the times, and a carry that takes a time that the journal set.
- [x] Aging, A1b1 of ADR-156: the time of a record as a type, `zone::Refreshed`, from
      1970-01-01T00:00:01Z to 9999-12-31T23:59:59Z, in `Zone` and `Change.times`. The journal reads
      a time as a number, and the replay turns it into a `Refreshed` or refuses the frame. Every
      constructor of a zone keeps only the times of records that it serves and that are no SOA. A1b
      was one line here, and the plan pass split it into A1b1 to A1b6, each one commit (A1BP-003,
      A1BP-011). Tests: the bounds of the range, and a zone built with a time on the SOA and on a
      record that it does not serve.
- [x] Aging, A1b2: 32 octets of text for each timed record in the bound of ADR-094:
      `Zone::text_bound`, `Zone::record_text_bound` with the time of the record, and
      `Change::text_bound_after` from the zone before, which judges the adds after the removals and
      counts a time change by its mark alone. Tests: a zone whose bound is counted by hand, and the
      delta of each kind of change written out. `manual/troubleshooting.md` says what a mark counts.
- [x] Aging, A1b3: the bound after a change equals the bound of the zone after, in the fuzz targets
      `zone_update`, `zone_edit` and `replay_fold`, and in the edit property test.
- [x] Aging, A1b3a: the check of the bound in `replay_fold` takes a frame that deletes a line
      while off and adds its record again as new with a time. The replay serves the record with
      its time, and the bound of the zone counts its mark (ADR-156 point 2). A change reads that
      line and that add as a turn on, which has no time, so no change writes that add, and the
      bound that the target read from the change was 32 octets short. A fuzz run found it. The
      check now keeps that add out of the change and counts its line and its mark by hand. It
      moved to `tests/support/replay_rules.rs`, so `cargo test` runs it on every regression of
      `replay_fold`. The replay and the bound do not change. Test: the regression
      `off-line-added-again-timed`, with its named test.
- [x] Aging, A1b4: `Change.times` as `zone::Times`, sorted in canonical DNS order (the order of
      `Zone::times`), with one entry per record, and checked against the records that the change
      adds as new (A1BP-004).
- [x] Aging, A1b5: `Zone::time_change`, the change of times alone and the zone after it, built with
      no replay of records, and its frame at an equal serial. Tests: two orders of one change that
      write the same bytes, and the replay of the frame as the oracle.
- [x] Aging, A1b6: a transaction of time changes alone passes the room of ADR-094 where it does not
      grow the export, and its export after still fits. Tests: a zone at the bound.
- [x] Aging, A2a1: the parser and the writer of a moment in `civil.rs`, which the learned stub
      shares. Tests: every date of a span of years reads where it exists, and reads back as its one
      text.
- [x] Aging, A2a2: the span of the comment on the last line of an entry in the document, and the
      byte where the blanks before it start.
- [x] Aging, A2a3: the reader of `;refreshed=`, its range and its refusals. It refuses another form,
      a second mark, a mark where no record ends, and a mark on an `;off` line, on the SOA or on an
      ANAME. Rule 9 of `apply` drops the mark of a record turned off. `manual/zones.md` and
      `manual/troubleshooting.md`. Fuzz: `zone_read` and `zone_rewrite`.
- [x] Aging, A2b-1a (plan 2 of A2b): rule 5 of `apply` for the add alone of a held record, a change
      of its time, before rule 3. The mark is set right after the `;` of a comment or after the last
      word of the line, changed in place, or taken away for a clear, the rest of the comment byte
      for byte. `Canonical` for a time that no line can hold, and for a comment with no mark that
      has a later word of a mark, by the one rule of words that the reader uses. A time of a record
      removed and added again, or of rule 3, 6 or 9, gives `Canonical` until A2b-1b. Tests of each
      edit by its exact text, of the lifetime kept, of the later words (a CR included, beside a
      clean record, and inside quotes), of the times that no line can hold, and of every change of
      a time over the texts of the property.
- [x] Aging, A2b-1b: a removal and an add again of the same record as rule 5, a set or a clear;
      rule 6, rule 9 and rule 3 with the time of their added record, and rule 6 and rule 9 keeping
      the mark of the line where the change gives no time, until A2b-4. The setter of a time in a
      zone refused a time past 9999-12-31T23:59:59Z, and the replay onto the sets refuses one with
      `TimeRange` on its own. Since A1b1 the range is the type's, `Refreshed`: no change or zone
      can hold such a time, and only a raw frame can. Tests of the pair, a clear included, of the
      rules that carry a time, of rule 3 at the end of the text, of the last step of an update, and
      of the replay.
- [x] Aging, A2b-2: the fuzz of rule 5: `zone_rewrite` with a format of its own for steps of time,
      an add alone that sets or clears the time of a record, a model of the times of its own that
      the replayed zone and the text both give, a branch of times that no line can hold, and new
      seeds. Since A2b-4, a new lifetime with no time takes the mark away, and the text holds the
      times of the replayed zone exactly. A `Canonical` for a later word of a mark passes only
      where the change times the record of that line, as the reader cuts its comment. The input that the target found refused is a regression, which
      `tests/regressions.rs` replays. The old inputs kept in the repository keep their meaning.
- [x] Aging, A2b-3 (needs A1b): the marks in `Zone::export`, each line with the time of its own
      record (`time_of`). Tests of the order of the export against the order of the times, and of
      the bound of A1b against the export with marks.
- [x] Aging, A2b-4 (needs A2b-3): the checkpoint: `change_between` in `config` writes the add alone
      of each time that the zone at the head changed against the zone of the files, and the times of
      rule 6, rule 3 and a turn on, and rule 6 and rule 9 of `apply` then take a mark away where
      the change gives no time; a comparison of the checkpoint alone,
      `same_checkpoint_state`, compares the times, and `same_records` stays as it is for the thaw,
      the rollback and the warning of a serial. The test
      `a_kept_checkpoint_keeps_a_mark_whose_time_the_zone_dropped_until_a2b` flips, as
      `a_kept_checkpoint_takes_away_a_mark_whose_time_the_zone_dropped`. 05, 04 and
      `manual/zones.md`.
- [x] Aging, A3a1: the trace of the adds of an update, and the time of a new record. `Working::add`
      keeps the identity of each add past its rules: one that takes effect, and a repeat add that
      changes nothing. An add of a record held off never reaches it. `AgingNow` is one reading of
      the clock of aging: `Running`, `Held` or `Unavailable`. `Zone::update_aged` gives each record
      that a client update adds new, in a zone with `[update.aging]`, the time of a running or a
      held reading, and none for `Unavailable`. `Zone::update`, which ACME calls, and `Zone::edit`,
      which the API calls, give none (ADR-165 for `Unavailable`). `Zone::applied` takes an add of a
      record that it serves as written as a time change where the change gives it a time, as the
      replay does, and refuses it otherwise. A3 was one line here. The plan pass split it into A3a1
      to A3a4, the side of the zone, and A3b, which wires the clock after A6a. A3 lands after A2b,
      as the maintainer ordered on 2026-10-22. Tests: the trace of a repeat add, of the rules of an
      alias, of a SOA and of a record held off, a new record of each kind by each reading, the
      writers that give no time, `Zone::edit` on an aged zone, a carried time with a held clock and
      with none, a replacement and an add deleted again, the replay of each frame, an add as written
      with no time, and the count of keys for 1,000 adds at a name of 50,000 records.
- [x] Aging, A3a2: the no-refresh gate of one record. A repeat add, a delete and an add, or an add
      at a new lifetime of a timed record past the no-refresh interval moves its time to a running
      reading, with checked arithmetic, and a change of times alone keeps the serial. Each record
      is a group of its own until A3a3. Tests: the gate one second before the interval and at it,
      a delete and an add, a new lifetime, a repeat add in another case, a repeat add and then a
      delete of the record, two TXT records at one owner with different times, a time in the
      future at the last moment of the clock, a static record, a held clock, `Unavailable`, a
      refresh beside a change of records, and the count of keys for 1,000 refreshes at a name of
      50,000 records. A newest time plus an interval
      cannot overflow a u64 within the range of a mark, so no test reaches that check.
- [x] Aging, A3a3: the groups of RFC 4703 at one name (A, AAAA, PTR and DHCID), which a refresh or a
      new member moves together, through `group_of` of the sweep. The gate reads one snapshot of the
      group, after the removals and before the adds, and a static member is a trigger. A refresh
      moves only the members that a rule of the sender covers at that name, by type (ADR-167), so
      `Zone::update_aged` takes the sender and the transport. Tests: two clients at one name, an old
      A and a DHCID beside a fresh A that the update deletes, a delete and an add of a fresh member
      beside old members, a member with a time in the future, a static A beside an old DHCID by a
      repeat add and by a delete and an add, an add deleted again, a new member joining an old group
      in both orders and inside the interval, a PTR alone and beside a DHCID, a rule for A alone and
      for DHCID alone with the sweep after, two senders and two transports, the count of the rules
      that a refresh of 50,000 records reads, the DHCP renewal of RFC 4703 day by day over eight
      days, another type at the name, and the count of keys of a refresh of a group of 50,000. The
      plan named "the scenarios of aging in 05" as one test. They are these tests, each by its name,
      and the review of A3a3 asked for the delete and add inside the interval and the time in the
      future, which the first text of this line had dropped (A3N2-002).
- [x] Aging, A3a4: the fuzz of `zone_update` with aging, with a model of its own of the times after
      each update for each reading. A line `;aging` of the text chooses the reading, the no-refresh
      interval and the time, so the seeds and regressions of before keep their meaning. The branch
      runs under a policy of every type and under one that leaves DHCID and PTR out, over TCP and
      over UDP, and for a sender that no rule names, and holds every moved time to the rules of
      the sender (ADR-167). Seeds: a renewal past the interval and
      inside it, a held clock, a clock with no time, a new member, a static trigger, two TXT
      records, a repeat add and then a delete, a repeat add in another case, a fresh member that
      the update deletes, and a PTR beside a DHCID.
- [x] Aging, A4a: the stale groups of a zone and their protection, judged on the zone before the
      sweep. A group of RFC 4703 (A, AAAA, PTR and DHCID at one name), or a record of another type
      alone, is stale at the deadline of its newest timed member, protected members included, with
      checked arithmetic. A sweep never removes the NS records of the apex and the addresses of the
      servers that they name inside the zone, nor the NS records of a cut and the addresses of their
      servers inside the zone, glue or not. A DS record can age (ADR-164). The machinery is
      private to the crate until A4b2. A4 was one line here. The plan pass split it into A4a to A4c,
      and the bound of about 400 lines to a commit split A4b and A4c in two each. Tests: in-zone
      targets, glue, A and AAAA servers, cuts in a cycle, a group with a protected member, a PTR in
      a group, the deadline at its edge and past a u64.
- [x] Aging, A4b1: `Zone::expire`, one sweep before its bound, private to the crate: the zones
      that no sweep takes, every stale group whole, the SOA as the zone holds it, with its serial
      moved once by the scheme, and the records in the order of the zone. A rule that the zone after
      breaks refuses the whole sweep, with the change that it meant to make and the counts of what
      it kept. A removal that does not take is `NotSwept::Unreplayable`. Tests: the SOA of TTL 300
      with a minimum of 30, the serial by the time of the serial, the order of the zone, a refused
      rule, and each zone that no sweep takes.
- [x] Aging, A4b2: the bound of a sweep, and `Zone::expire` public: the groups oldest first, then
      by the least record of the whole group in canonical order, up to 1,000 removed records and
      1 MiB of the frame, both taken in. A group that the journal format cannot hold alone is kept
      as `bound`, and the sweep goes on. A larger first group goes alone. Tests: a group of 1,001
      records, a group past 1 MiB, the order where the bound takes part of the list, groups of one
      age that a protected member orders, a frame of 1 MiB exactly and one octet more, the limit of
      the format, and two zones read apart from one text past the bound.
- [x] Aging, A4c1: the fuzz target `zone_expire`, with a model of its own for the exact selection
      and the kept counts, the change, its frame, its replay and the bound of its text. A refusal is
      right only where the replay of the change of the model breaks a rule, with the same error.
      Its seeds.
- [x] Aging, A4c2: generated lines in the inputs of `zone_expire`, of one age or of many and with
      large TXT records, so a sweep passes both bounds, a second sweep of the zone after, and one
      outcome for two reads of an input and for the other order of the lines. No input has failed
      the target, so it has no regressions.
- [x] Aging, the oracle of the second mark in `zone_read`: the target applied the rule of a second
      mark at every `;refreshed=` of a comment. That includes one inside a later word that holds
      it twice, such as a URL. ADR-156 and the reader count a second mark only inside the word of
      the time or at the start of a later word. So the target failed on a correct read. The oracle
      follows that rule now, in `tests/support/mark_rules.rs`, and the reader is as it was. The
      refusal check at a line is exact where nothing hides the first `;`. The input is in
      `fuzz/regressions/zone_read/`, with the tests `a_mark_inside_a_later_word_is_comment` and
      `the_oracle_of_a_second_mark_follows_the_reader`.
- [x] Aging, A5: `[update.aging]` with `no_refresh_interval` and `refresh_interval`, 7 days each,
      from 1 hour to 365 days, the typed `Aging` of the policy, the refusal of any mark in a stub,
      and `manual/configuration.md` with the way back to an older build. `aging_since` moved to
      A6a, because no clock of aging exists before it, and a stamp from the wall clock is unsafe.
- [ ] Aging, A6a: the graces of aging, on the zone clock. Tasks 16 to 18 of
      [Zone Editing](../11-console-parity/01-zone-editing.md) build the clock half of this task
      first, under the name of the zone clock, and A6a needs them. They build the clock on the
      boot-time clock, the step of 5 minutes that holds it, the quiet hour with the gate
      `Synchronized`, `STATE_ROOT/aging.clock` at its first version with its writes, the running
      mark and its failing closed, and the resume `POST /api/zone-clock/resume` and
      `tadoru zone clock resume`. The name `aging resume` of ADR-156 point 15 is not built, and
      ADR-334 replaces it. The clock fails closed there only for a zone with `record_expiry`, so
      A6a adds the other branch of ADR-156 point 10: where a kept generation records `aging_since`
      for any zone, a missing, unreadable or other-version file holds the clock until the resume.
      A6a also names the start rule of ADR-156 point 10: where the wall clock is more than the
      shortest refresh interval past the last time of the file, the clock is held until the
      resume. A smaller gap is an outage of the stopped server.
      `aging_since` in the record of each generation, stamped from the clock of aging at the
      activation, never from the time of the command. A generation staged and not activated gets
      its stamp again at the recovery, or a full grace. A time that is negative or that the record
      cannot hold stamps nothing. The entries come from the policy of the checked zones, not from
      the bytes of `zone.toml`. A read or a reopen of a record holds aging unless it has one entry
      for each primary zone with `[update.aging]`, none for any other zone, each id once, and the
      intervals of the checked configuration. The recovery carries the entries of the record.
      Tests: an activation during a hold, a late lock of the applier, a change of
      `no_refresh_interval` alone, and a damaged record with a duplicate, a missing entry, a wrong
      interval and an unsafe time.
      `STATE_ROOT/aging.clock` gains a new version for the per-zone fields: for each zone an open
      outage, the end of its grace and a mark of a full grace. The hold, its start and the sum of
      its steps, and the running mark, are in the first version of tasks 16 to 18. The new version
      reads the first one, keeps its hold state, and gives each aging zone a full grace. So the
      version of the file alone holds no node: a hold that the first version carries stays, and the
      checks of a start still apply. The graces come from durable starts.
      An outage gives up to one refresh interval. A rollback, a restore, a remake or a cut gives a
      full one. An activation during a hold gets a local grace at the end of the hold.
      The resume is the one of task 18, and it gives every aging zone a full grace over a lost
      file. `manual/troubleshooting.md` and `manual/backup.md`. The tests of the clock itself moved
      to tasks 16 to 18: a backward step of the wall clock, a crash during a hold, a crash after
      each step of a write, a write that fails, and a suspend. Tests of A6a: a crash during a hold,
      with a step over 5 minutes and under the shortest refresh interval, stays held. A start with
      a gap over the shortest refresh interval holds until the resume, and a smaller gap is an
      outage. Each crash of a hold start holds the clock with a full grace at the next start. Each
      exit of each grace holds over a restart inside it. A tick that waits on the lock between the
      mark of a full grace and its commit takes the mark only after the commit, and a crash right
      after the commit keeps the mark. Also a crash between the mark and its operation, a restore
      with no readable file, a lost or damaged file with the full grace of its resume, and a lost
      file on a node with aging and no zone of `record_expiry`, held until the resume. Also a
      failed write of the per-zone fields and a suspend during a grace, and the upgrade from the
      first version of the file.
      The reading of A3, `AgingNow`, comes from `AgingClock::now(&self)`, a concrete type. The
      applier reads it once, under its lock, for a client update of a zone with `[update.aging]`,
      before `Zone::update_aged`. It is `Running` only where the clock is not held. It is `Held`,
      with the aging time of the clock, after a step, at a start with the running mark set, and
      until the quiet hour or the resume. It is `Unavailable` where the clock has no time that it
      may stamp: the file is missing, unreadable or of another version with no time to start from,
      or the time is negative or past the range of a mark. The clock never makes a time up. A3 has
      no fallback before A6a. Outages and graces end only on the durable transitions of ADR-156
      point 11, which A6a writes under the lock of the applier before any sweep. A frame of a
      refresh changes no state of the clock.
      (Parked on 2026-10-23 at the maintainer's call, until after the console work of phase 10. No
      exit criterion of phase 09 needs it. Plan 3 and its two plan checks are in the notes of the
      swarm. Its two open choices are an ADR that counts the time of a zone turned off as an outage,
      and a file of the activation in each directory of a generation. Until the sweep exists, a
      record that a client added stays until somebody deletes it.)
- [ ] Aging, A3b (needs A6a): `apply_update` reads `AgingClock::now` for a client update of a zone
      with `[update.aging]`, and calls `Zone::update_aged`. ACME and the API never age a record.
      `manual/configuration.md` and `manual/zones.md` together say what a client update does with
      a running, a held and an unavailable clock, that a new record added through the API or ACME
      takes no time, and that no record is removed yet. Before an older build is installed, run
      `tadoru zone checkpoint` for each zone that has or had `[update.aging]`, and for each zone
      whose files hold a mark (ADR-156 point 4). Tests on one aged zone: a client add is timed, and
      an ACME add and a record change of the API are not. Also a refresh alone that a restart
      replays, a crash after its append, a held clock, `Unavailable`, and a zone at its cap that
      takes a refresh.
      A change of times alone keeps its serial, and its digest leaves out the time of aging
      (ADR-156), so the serial witness judges it `Same` and writes no row (task 11 of
      [The Serial Witness](../12-zone-replication/01-serial-witness.md), W11-001).
      (Parked with A6a.)
- [ ] Aging, A6b: the sweep as a writer of the journal, of origin `aging`, its change computed
      before its row, no row for an empty sweep, all or nothing with the checks across files, and an
      id of 128 random bits. Tests: each crash point and each injected failure. The sweep counts
      from the serial witness, and writes its row before its append, through `judge_writer` and
      `write_writer_row` of task 11 of
      [The Serial Witness](../12-zone-replication/01-serial-witness.md). Its publish decides the
      list of differences of its zone on the journal path, with `ConfigManager::with_lists`
      (task 9a of [Incremental Zone Transfer](../12-zone-replication/03-ixfr.md)), and a test holds
      that a sweep adds one difference.
      (Parked with A6a. Open for the maintainer when it comes back: a timed wildcard A that answers
      for the NS target of the apex, where the target has no records of its own, is not protected
      from the sweep, because ADR-156 point 8 protects only the records at the owner of a target.)
- [ ] Aging, A6c: the scheduler of the sweeps: the sweep, then the checkpoint, then the prune, one
      sweep a tick in fair order, each zone hourly and an hour after a pass or a failure, staggered
      at a start, and giving way to updates. `dns_aging_removed_total`, `dns_aging_kept`,
      `dns_zone_clock_held`, which task 18 of
      [Zone Editing](../11-console-parity/01-zone-editing.md) builds in place of
      `dns_aging_clock_held`, and `manual/zones.md`.
      (Parked with A6a.)
- [x] The prune of the ledger, L1a1 of ADR-157: `ControlStore::prune_journal_commands` deletes
      the rows of origin `dynamic-update`, `acme` and `aging` with no revision, `activated` or
      `failed`, that finished before now less 7 days and are no held ACME add, at most 1,000 a
      batch in the order of `finished_at` and the id. The row of `acme_records` goes first, and
      the cascades take the zones and the places. The index is migration 13, not 12 as ADR-157
      says: migration 12 went to the audit of record changes, which landed first. One constant,
      `LEDGER_PRUNE_IDS`, is the query and the text that the plan test reads, and `INDEXED BY`
      makes a plan without the index an error. The row of `control.sqlite` in
      `05-storage-layout.md`, and the doc comments of `submit_update`, `submit_update_while` and
      `submit_acme_record`. Tests: the keep matrix of every origin, state, revision, age and ACME
      role, with each child row; the order and the limit of a batch; a cutoff that does not fit;
      the plan of the query; the prune with its index dropped; the migration, with every table
      equal after it. Breaks: the cutoff taken as closed, a held add taken, a row at `received`
      taken, the `aging` origin left out, the order by id alone, and no cap.
- [x] The prune of the ledger, L1a2: the time of migration 13 on a large ledger. The runner of
      migrations gives the connection a page cache of 128 MiB and a wait of 10 minutes for the
      lock while its steps run, and gives the old size and wait back after them. The check of
      every foreign key after a step took about 10 s on 1,000,000 commands with the default
      cache, and a second opener waits for the step of the first rather than fail. It logs
      `migrating` before each step. An ignored test measures the open on 100,000 and 1,000,000
      commands, with the time, the peak of the files with the temporary files that SQLite
      unlinks, and the peak memory, in `docs/99-reference/benchmarks.md`: 3.41 s to 4.47 s for
      1,000,000, against 12.76 s with the default cache. `manual/install.md` (the slow first
      start, slow storage, the memory) and `manual/troubleshooting.md` (`migration to version 13
      failed`, and about twice the index in free disk). `08-state-stores.md` says what the runner
      does. Tests: the cache and the wait during a step, and the ones the connection had after
      steps that ran, that failed and that were not due; a second opener that waits for the lock
      and then migrates. Breaks: no larger cache or wait, and a cache or a wait left as it was.
- [x] The prune of the ledger, L1b: the ACME matrix and the readers of `removes` at the store (a
      held add, an add that a removal released, a removal while its add is held, a removal whose
      add went, an add of `fail_releasing` and of `fail_unwritten`); `acme_records` deleted
      before its command; a failure at each statement, and at the commit through a deferred
      foreign key, with every table as it was; two stores of one file at once, and a batch that
      waits for another writer and reads its ids after that commit. A removal whose
      add went still decodes through `acme_entry` and `acme_row` and answers its repeat, and a
      later removal of that add changes no row of `acme_records`. Breaks: the row of ACME
      deleted after its command, a commit whose failure answers success, and a deferred
      transaction.
- [x] The prune of the ledger, L2a1a: the anchor of the ledger arm in config, `LedgerAnchor`, with
      `ClockHold` and `LEDGER_STEP_SECONDS`. The anchor is the wall time and the instant of the
      first batch that the gate lets through. A wall clock more than 300 s ahead of the anchor
      plus the time since holds it for good (`ClockHold::Stepped`), and below that the time it
      gives is the earlier of the two. Tests: a seeded random walk of both clocks, where the time
      is never past the wall clock or past real time, and a hold stays; 300 s ahead is no step
      and 301 s is one. Breaks: `max` in place of `min`, a hold that clears, `>=` in place of
      `>`, and a bound of another size.
- [x] The prune of the ledger, L2a1b: the batch of the ledger arm in config,
      `ConfigManager::ledger_batch`, which takes the lock of the applier, reads the clock and the
      instant of the rounds right after it, and prunes only where the clock gate says
      `Synchronized`. At `Wrong`, `Unconfirmed` and `Assumed`, and with no gate, it deletes
      nothing, and its event is `PruneFailure::Clock` with the state. Below a hold, the anchor of
      L2a1a gives the time of the cutoff. A batch of every arm now takes the instant of the rounds
      too. `batch_of` gave none for the ledger until L2b2. Tests: the gate states; a step forward
      of 8 days held until a restart; a step of 4 minutes and a step back of a day; a batch at
      `Unconfirmed`, then the witness and a batch 8 days later by the wall clock and 60 s by the
      instant, which is no step; the lock held at the clock, before the store and after the slot;
      a panic after the commit keeps the count. Breaks: `Assumed` let through, the cutoff of the
      wall clock alone or of the anchor alone, the anchor read before the gate, a lock dropped
      before the store, and the slot filled after the hook.
- [x] The prune of the ledger, L2a2: the ledger arm against the journals and ACME, with real
      updates and real ACME records, through `ConfigManager::ledger_batch`. The lost rule after a
      prune of two updates: the commands and their places go and `journal_highest` keeps the
      second sequence, a new update takes the next sequence and no freed one, a restart with the
      journal whole claims no command and makes none, and a journal cut short below the highest
      sequence reads as lost ("does not reach sequence 2"). An ACME add retried with its id
      answers from its row across a prune and a restart: a held add 8 days later, an add refused
      while the zone was frozen 6 days later, and the same after a step of the wall clock of 8
      days in a minute, which holds the arm. A removal that finished 3 days after its add answers
      its repeat from its row after the prune took the add. Breaks: a prune that deletes
      `journal_highest`, a held add taken, and an arm that trusts a step. (History: L2d4b of
      ADR-166 runs these cases past the start hold, with a frame in place of the step rule.)
- [x] The prune of the ledger, L2b1: the ledger arm in the rounds of the prunes with real rows of
      every arm, through the real batches that a test gives the rounds. Tests: with 600 rows of
      the window, 200 commands of the audit and 4,500 updates, a tick runs window, audit, ledger,
      then window and ledger in turn for ten batches, and the ledger takes four of 1,000; once
      the window and the audit are out, the ledger takes the batches left until a short one; the
      start deletes exactly 1,000 of 4,500; a row 604,801 s old goes at a tick and one 604,800 s
      old stays. Breaks: a batch of the ledger past 1,000 rows, and the cutoff taken as closed.
      (History: L2d4b of ADR-166 makes the batch delete 100 rows by stamp, and the start stamp
      and delete nothing.)
- [x] The prune of the ledger, L2d1 of ADR-166: migration 14 adds `commands.kept_from`, null on
      every row, with the partial index `commands_ledger_kept` by `(kept_from, id)` for the rows
      of the prune that have a stamp and `commands_ledger_unstamped` by `id` for those that have
      none, and two triggers: a write of `state` that keeps a stamp is refused, and so is a new row
      with a stamp. Migration 15 of L2d4 drops the index of 13 once nothing reads it. ADR-166,
      `05-storage-layout.md` and three entries of the glossary. Tests: the used ledger taken back
      to 13 has the schema of migrations 1 to 13, and after 14 every table reads the same, each
      command with a null `kept_from`, and `sqlite_schema` gains the two indexes with their
      literal SQL and the two triggers; a build that knows 13 refuses a ledger at 14. Breaks: a
      column with a default, an index with another condition, a migration that stamps rows.
- [x] The prune of the ledger, L2d2a: `ControlStore::ledger_batch(frame, now)` in one IMMEDIATE
      transaction that reads the instant once the writer lock is held: the frame time F of
      `LedgerFrame` with saturating arithmetic, the start hold by a duration (`LEDGER_HOLD`, 7 days
      and 1 hour), the cutoff of F less 7 days and 1 hour by checked arithmetic, then the cap, the
      stamp and the delete with one allowance of 1,000 rows, of which the delete takes at most 100
      (`LEDGER_DELETES`), and `LedgerCounts` with `full`. The three statement constants
      `LEDGER_CAP_IDS`, `LEDGER_UNSTAMPED_IDS` and `LEDGER_KEPT_IDS`.
      `prune_journal_commands` and the index of 13 stay until L2d4 moves config to the new batch,
      with migration 15. The time of migration 14 on large ledgers in
      `docs/99-reference/benchmarks.md`, `manual/install.md` and `manual/troubleshooting.md`.
      Tests: the cap sets F exactly; the hold caps and stamps and deletes nothing, to the second.
      Breaks: B2 and B3 of plan 3.
- [x] The prune of the ledger, L2d2b: the ledger batch by its rows and at its limits: each kind of
      row by its stamp, whatever its `finished_at`; the margin to the second; unstamped rows of
      the three origins stamped alike, across the edge of the allowance; the allowance shared by
      the three steps, the cap of 100 deletes, and `full` where either is reached; the bounds of an
      i64 at both ends; the plans of the three queries on a dense and a mixed ledger. Breaks: B1
      and B10 of plan 3, a cutoff of 7 days alone, the query of rows with no stamp that asks one
      origin, an allowance for each step, deletes up to 1,000, a `full` that misses the cap of the
      deletes, and the hold as a time of the wall clock.
- [x] The prune of the ledger, L2d3: every write of a state in the store (`set_state`,
      `finish_in_journals` and `fail_letting_go`) sets `kept_from` to null, so a terminal state
      written again is stamped again after its commit. The store holds each writer to its origin:
      `record_without_revision` refuses the origin of ACME, `record_acme` takes it alone, and a
      journal command takes neither it nor that of an update. Tests: terminal to terminal,
      terminal to `received` to terminal, the finish in the journals, and the failures of ACME,
      while a release of a held add keeps its stamp; a raw write of `state` that keeps a stamp,
      here and from another connection, and a new row with a stamp, refused; each writer refused
      a wrong origin with nothing written; an abort at the cap, the stamp and the delete, and a
      failure at the commit by a deferred key, each with every table as it was and the next batch
      doing all three; another connection that holds the writer lock and commits a terminal row
      while a batch waits, with a clock that says when it is read, read once, after the lock. The
      time and the WAL of one batch on large ledgers in `docs/99-reference/benchmarks.md`: 1,000
      stamps in 0.09 s, 100 deletes in 0.04 to 0.06 s, and 1,000 deletes, before the cap, in about
      a second. Breaks: each writer that keeps the stamp, each trigger left out, each origin check
      left out, a commit between the steps, and B4 of plan 3.
- [x] The prune of the ledger, L2d4a: the rounds of the prunes take `Batch.more` in place of the
      size of a batch, so an arm stays in a tick while its batch says that more rows may wait, and
      `PruneEvent` carries the marks of the ledger (`Marked`, stamped and capped), zero for the
      window and the audit. The window and the audit say more where a batch is full, as before.
      Tests: an arm that deletes nothing stays while its batch says more, with its marks in each
      event. Breaks: the window that never says more, an arm kept by its deleted rows, and the
      marks dropped.
- [x] The prune of the ledger, L2d4b: config: the frame of the process, set at its first ledger
      batch from the wall clock and the instant, whatever the clock gate says; the batch through
      `ControlStore::ledger_batch`, which reads the instant again after the writer lock, with its
      deletes, its marks and `full` as `more`. The gate stays in the code, read by nothing, until
      L2d4c. The tests of L2a1b to L2b1 rewritten for stamps and the hold: the first batch sets
      the frame and stamps, the hold keeps every row to the second, the gate plays no part, a
      failure of the store has no marks, the share of a tick with deletes of 100, the start stamps
      and deletes nothing, and the cutoff by the stamp. Tests of review r4: the timer handed to the
      store and read once there (L2SN-002); a panic in the wall clock, the instant or the timer of
      the store, after which one frame stands (L2S-003); several batches of the ledger in one tick
      over 2,500 rows with no stamp and 2,500 stamps ahead (L2S-001). Breaks: a frame set at each
      batch, a batch that still asks the gate, a ledger batch that never says more, a failed batch
      with marks, more by the deletes alone, the instant read before the store, and a poisoned
      frame that panics.
- [x] The prune of the ledger, L2d4c: the gate and the step rule go, which nothing reads since
      L2d4b: `ClockHold`, `LedgerAnchor`, `LEDGER_STEP_SECONDS`, `PruneFailure::Clock`, the anchor
      field and its tests.
- [x] The prune of the ledger, L2d4d: the tests of L1b move to `ledger_batch`: the rows of ACME,
      an abort at each delete, two stores of one file, and the batch without each index of 14. The
      cases of the matrix of L1a1 that the batch had not taken: `staged`, the origins
      `filesystem` and `cluster`, a held add that failed, a removal that goes with its zone and
      place, and `journal_highest` and the count of the audit as they were. 100 held adds with
      the oldest stamps hold back no delete, and the delete takes the rows by stamp and then by
      id, past 100 (reviews L2S-002, L2SN-003). The batch trusts the owner lock of the state root:
      one process runs batches (L2SN-007). Breaks: the held check after the limit, the order by
      id alone, and a held add of `failed` taken.
- [x] The prune of the ledger, L2d4e: `prune_journal_commands`, `LEDGER_PRUNE_IDS` and the rest of
      their tests of L1a1 and L1b go.
- [x] The prune of the ledger, L2d4f: migration 15 drops `commands_ledger_prune`. Tests:
      migration 15 drops that index alone, with every table as it was, and a build that knows 13
      refuses a ledger at 15. The open on 1,000,000 commands from 14, 13 and 12 in
      `docs/99-reference/benchmarks.md`, `manual/install.md` and `manual/troubleshooting.md`:
      from 12 it takes 10.45 s, past the bound of 10 s of L1a2 by the check of every key after
      migration 15. Breaks: a migration 15 that drops another index, one that keeps the index of
      13, and the cap with no `INDEXED BY`.
- [x] The prune of the ledger, L2d4g: the regressions of the reviews, each for rows of the three
      origins: L2-001 (a wall clock 8 days behind, a failed ACME add, the wall clock back a minute
      later), L2N-001 (a clock of 1970 and one 10 days behind, then a sync), L2D-001 (a recovery of
      hours with a wall clock that does not move), a restart with a clock 30 days ahead, and a
      frame ahead and then a restart with a right clock, which caps. The ACME add of L2-001 is
      refused under the clock that is behind and answers its repeat past the start hold, a minute
      before 7 days, and goes after them (L2S-004, L2SN-001). Breaks: B5 and B7 of plan 3, the
      cutoff by the time of finish, the cutoff by the wall clock, and the cap left out.
- [x] The prune of the ledger, L2d5a: the property suites against the real store and the real
      batch of config, with a real time of the test as the oracle: a monotonic clock within 500
      ppm of it that stops for suspends, processes that stop or crash and hosts that boot again,
      wall clocks of each error of the reviews with steps, rows of the three origins that commit
      through another connection, written again, and held adds let go. After each batch: safety
      (no row goes before 7 days after its last terminal commit, nor while held), progress (a
      batch that says no more leaves no row with no stamp), convergence (and no stamp past its
      frame time), eventual deletion (and, past the hold, no row that can go), and at the end
      every row goes within a bounded count of batches. A batch that says more spent its
      allowance or its 100 deletes. Over the 8 runs each hard case comes up a least number of
      times: batches past the hold, held adds below the cutoff, rows written again and adds let go
      after a stamp, reboots, and batches that say more (review L2T-003). Two runs at 1.0005 hold
      the margin of the cutoff and the margin of the start hold (L2T-002). Breaks: B6 and B9 (the
      cap left out), B8 (the stamp left out), the start hold left out, the margin left out of the
      cutoff, and the hold of 7 days alone.
- [x] The prune of the ledger, L2d5b: the cases of a restore of section 3 of plan 3, with the real
      backup and restore of the command line and the batch of the store: archives whose ledger an
      older build wrote at 13 and at 14, checked at that version once staged by a read that migrates
      nothing, which the restore migrates to 15 before it puts the file in place, seen by a stop
      right after it, with no stamps and with stamps 100 days ahead (reviews L2T-001, L2TF-001,
      L2TF-002); one with stamps of another frame far past and 100 days ahead, held and capped; one
      with no ledger, which keeps the stamps here; and a restore that stops before and after
      `put_in_place` of `control.sqlite`, whose mark stands, with the stamps here or the archive's
      in place, and whose rerun leaves the archive's stamps for the cap. In each, the first process
      deletes nothing until a second past its hold and then every row. Breaks: the cap left out, the
      start hold left out, a migration 14 that stamps the rows of an old archive, and a restore that
      puts the staged ledger in place without migrating it.
- [x] The prune of the ledger, L2b2a: what the binary of task 9b makes of the events of the ledger,
      with the arm still off. `LedgerFrame::holds_at` says whether the start hold is in force at an
      instant, and `LedgerCounts.held` says it for the instant of a batch. Every event of the
      ledger, committed, failed or panicked, carries the phase of the hold at the end of its batch
      by one rule, `ConfigManager::ledger_phase`: the frame at the instant of the timer, and `Held`
      where no frame is set yet (`Marked.hold`, `HoldPhase::Held` or `Open`, none for the window and
      the audit; reviews L2B-001, L2BA-006, L2BF-001, L2BF-002). A batch that commits counts the
      rows it deleted (`dns_ledger_rows_pruned_total`), stamped (`dns_ledger_rows_stamped_total`)
      and capped (`dns_ledger_rows_capped_total`). A batch that fails counts in
      `dns_ledger_prune_failures_total`. Each sets the gauge `dns_ledger_prune_start_hold` to 1 in
      the hold and to 0 after it, from its phase (ADR-166). The ledger warns at most once an hour,
      with a time of its own that a commit of the ledger clears, one of no rows too. The lines of a
      tick that ran no batch and of a batch that panicked say "the prunes of a tick" (review
      L2N-004a). The rows of `manual/observability.md`. Tests: the counters by kind, read as whole
      samples, with a failed batch of the ledger (reviews L2-005, L2BA-005); the gauge by the phase
      of commits and failures, and of a commit past the hold that deleted nothing (L2BA-002); a
      failed batch of config with its phase inside and past the hold; a batch that panics before its
      store, past the hold and before any frame; the warning of the ledger. Breaks: the stamps
      counted as deletes, the ledger counted with the record changes, a failure that leaves the
      gauge, a gauge set from the deletes, a gauge set by an event with no phase, a failed batch
      with no phase, a panic event with no phase, no frame read as past the hold, the ledger left
      out of the warnings, one time of warning shared with another kind, and counts of the store
      that say no hold.
- [x] The prune of the ledger, L2b2b: `batch_of` gives the ledger batch, so the arm takes part in
      the rounds of the prunes and shares the budget of a tick, 10 batches and 50 ms, with the
      window and the audit of the record changes (ADR-163, which supersedes ADR-157 point 6), and
      runs once at the start. The start hold is not a failure (ADR-166), and the start sets
      `dns_ledger_prune_start_hold` to 1 before its first batch (review L2B-001). The line of a
      panic of the rounds says "the prunes of a tick" (review L2N-004a). `manual/observability.md`
      (how the prune of the ledger runs), `manual/troubleshooting.md` (a ledger that keeps growing:
      a node that starts again more often than every 7 days and 1 hour never prunes its ledger, the
      stamps after an upgrade, 1,000 a batch, and each error of a failed batch; reviews L2B-003,
      L2B-004), `manual/install.md`, `manual/backup.md` and `05-storage-layout.md`. Tests with the
      real rounds of the binary over a real store, which a trigger of the test makes fail at the
      stamp: the counters after a commit alone and none after the rollback; the gauge in the hold,
      after a failure, past the hold and at a tick past it that deletes nothing (review L2BA-002); a
      start whose batch fails reads 1 and a failure past the hold reads 0; the first batch of the
      start finds the gauge at 1 when it reads its clock, and a start whose applier is closed reads
      1 (review L2BF-003); one warning an hour, and again at once after a commit of no rows; every
      arm built, at a tick and at the start. Breaks: the ledger left with no batch, a stamp that
      fails and counts, a failure that leaves the gauge, a gauge set from the deletes, a start that
      does not set the gauge first, a start that sets it after its batches, a commit of no rows that
      clears no warning, and a warning at each failure. (Reworked by plan 3 of L2d: the clock gate
      no longer holds the ledger.)
- [x] The prune of the ledger, L2b2c: the start runs its batch of the prunes. A test of the built
      binary starts a server, puts a finished row with no stamp in its ledger, and starts it again
      with a directory where it writes the setup token. That start stops after its prunes and before
      the timer of the ticks, and the row has its stamp (review L2B-002). Break: a start without its
      batch of the prunes.
- [x] The prune of the ledger, L2c: a restore of an archive whose ledger is at migration 12, with
      old updates, a held add, an add let go with its removal, a sweep of aging with a revision, and
      the commands of an adoption. The start batch stamps the first 1,000 and deletes none, and the
      next ticks stamp the rest. Nothing goes during the hold, and each batch until its end is in
      the hold. After it the old rows go, and the held add and the revisions stay. Thirty days of
      renewals keep the rows of the last 7 days and 1 hour of frame time: the rows of day 23 stay
      half an hour into the hour of the margin and go a second past it. The start step `recovered`
      comes after the recovery and names what it finished, and the test of the start order reads it.
      An archive at 12 is also seen in place, by a stop of the restore, at 15. Breaks: a batch past
      1,000 rows, a held add taken, a hold that is never in force, a prune that takes a command with
      a revision, the cutoff of 7 days alone, a margin of 2 hours, and the step of the recovery
      after the prunes of the start. (Review L2c r1: L2CA-001 to L2CA-005, L2CA-S01.)
- [ ] The restore replaces and removes journals, with the note in
      `03-config-store-and-api/14-backup-restore.md`. The restore records the marks of its
      generation, which clears the zones it lists. Until then, a journal from after the backup
      stays, and `journal::marks` lists its zone as `unmarked`, because a restore puts back files
      and takes no first marking.
      (Needs a design of its own: three drafts of an ADR were refused in review. A backup beside a
      running server has no point where the ledger, the generations and the journals hold still.
      A backup with the server stopped has one, but its restore needs a trial run that holds off
      every writer of the state root and keeps a way out after the replace.)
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
      as `dns_config_running_revision` (option (b) of the audit). (Parked on 2026-10-21, at the
      maintainer's call: the idle timeout of the exporter is set for each kind of metric, so every
      gauge must be set again at each sample. That is about 30 gauges in five crates, and four
      gauges that count up and down must move onto counters. Until then, the series of a deleted
      zone reads 0 until the server restarts.)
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
- [x] The `query_from` half: NOTAUTH and code 18 only for a sender that the zone also answers, and
      the same REFUSED for a frozen zone. Built with `query_from` (f86ea29c). The question path and
      the update path read the list through one helper with the address canonical, and a frozen
      zone is held to it by a test of its own.
- [ ] An API route runs `zone journal remake` and `zone journal cut` beside a running server, as
      ADR-079 plans. It holds the lock of the applier across the decision and the making, and
      `check_after` reads the zones held stopped and the unsettled ones as `replay_for_generation`
      does. Tests: a remake beside an update of another zone, and beside a zone held stopped.
      (Parked on 2026-10-23 at the maintainer's call. Three plans and a review of the text of its
      ADR found many Majors. Some crash points have no named recovery. A stop that a failed
      request leaves is cleared by no later request. A late repeat of finished work answers 500.
      An owed result left by a start blocks the route for good on a lost journal. The text departs
      from ADR-079, ADR-087 and ADR-098 without naming them. The offline commands work with the
      server stopped. ADR-155 stays set aside for the routes.)
- [x] A zone noted due because the room of the set is full is checkpointed by the tick whatever its
      limits say (`Why::Room`), and still gives way to waiting updates (review of ADR-098, ARN1-01).
