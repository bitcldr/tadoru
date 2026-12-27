//! The second step of a save: whether a set is one that this server can run, with every refusal
//! of the set, and the snapshot that it serves.

use crate::command::{
    ChangeOrigin, Command, CommandError, ConfigManager, Judged, NextSet, Payload, Run,
    UnverifiedParent, escapes, is_hand_edit, signing, validate, zone_files,
};
use settings::error::ConfigError;
use tadoru_core::Revision;

impl ConfigManager {
    /// Whether `parent` holds zone `id` turned on, or with the `zone.toml` of `files`, which then
    /// turns nothing on. A `zone.toml` that does not read says nothing, and counts as turned off.
    fn was_on(
        &self,
        parent: Option<&crate::generation::ConfigGeneration>,
        files: &crate::generation::FileSet,
        id: &zone::ZoneId,
    ) -> bool {
        let meta = std::path::Path::new(crate::ZONES_DIR)
            .join(id.as_str())
            .join(settings::zones::META);
        let held = parent.and_then(|parent| {
            let entry = parent.manifest.iter().find(|entry| entry.path == meta)?;
            Some((parent.revision, entry))
        });
        let Some((revision, entry)) = held else {
            return false;
        };
        if let Some((staged, _)) = files.get(&meta)
            && crate::generation::digest_of(staged) == entry.digest
        {
            return true;
        }
        crate::command::read_recorded(&self.generations.directory(revision), entry)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|text| toml::from_str::<settings::raw::Zone>(&text).ok())
            .is_some_and(|raw| raw.enabled.unwrap_or(true))
    }
}

impl crate::command::Locked<'_> {
    /// [`Locked::judge`](crate::command::Locked::judge) of a dry run for a test, which has all of its
    /// work done under the lock.
    #[cfg(test)]
    pub(in crate::command) fn judge_dry(
        &self,
        command: &Command,
        revision: Revision,
        current: Option<Revision>,
        next: &mut NextSet,
        now: i64,
    ) -> Result<Judged<'_>, CommandError> {
        let mut hands = signing::turn::Hands::whole();
        let turn = signing::turn::Turn::new(&mut hands);
        self.judge(command, revision, current, next, now, (Run::Dry, &turn))
    }

    /// The second step of a save: whether the set `next`, made from revision `current`, is one
    /// that this server can run as revision `revision`, and the snapshot that it serves. It runs
    /// every refusal of the set: the freeze of a zone, `validate`, the rule of a new negative
    /// trust anchor, the rule of a hand edit, the replay of the journals and the room of the set.
    /// It writes nothing, and reads the journals as the next start does.
    ///
    /// For a save it keeps what the save keeps in memory: the room check notes each zone due for
    /// room where it refuses or warns, and keeps the bound of each text that it counts. The look of a
    /// save keeps the bounds alone, and says where the save has more to do. A dry run
    /// keeps neither. The preflight is the save's, after this. A dry run runs
    /// [`ConfigManager::check_judged`](crate::command::ConfigManager::check_judged) in its place.
    pub(in crate::command) fn judge(
        &self,
        command: &Command,
        revision: Revision,
        current: Option<Revision>,
        next: &mut NextSet,
        now: i64,
        (run, turn): (Run, &signing::turn::Turn<'_>),
    ) -> Result<Judged<'_>, CommandError> {
        let NextSet {
            files,
            deletions,
            checkpoint,
            put_back_stops,
            base_node,
            ..
        } = next;
        super::hooks::dry_judge_refuses(&self.hooks, run)?;
        turn.judges();
        // Validating **is** building what the server will run. A generation that
        // validated can therefore always be published, because the value was
        // already made here. Building it after activation instead left the
        // generation current with the previous snapshot serving, so the running
        // revision and the reported one disagreed.
        // A command that changes a file of a frozen zone, and a rollback over one, are refused
        // before the files are checked, so a broken edit of a frozen zone meets the freeze first.
        self.check_frozen(&command.payload, current, files)?;
        // A backslash right before a line end, a CRLF or an LF, or at the very end, of a new text
        // of a `.zone` file. Before the reader, which takes a CRLF case of an earlier line with a
        // warning and refuses an LF case of a later one, so the first such line is the one named.
        escapes::refuse_escapes(&command.payload, &self.roots.config.path)?;
        // The count of a new set, before the checks that read it: lower than the count that a
        // recorded set holds, which `validate` applies.
        self.admit_files(&command.payload, current, files)?;
        // An adoption over a generation that already runs takes that generation as it is: the
        // record of a restore, which reads it as the generation that runs. Every
        // other command, and the adoption of a first start, makes a new generation.
        let judged = match (&command.payload, current) {
            (Payload::Adopt, Some(_)) => settings::cross_file::Judged::Running,
            _ => settings::cross_file::Judged::New,
        };
        // Of a rollback too, which the check of the new names passes over.
        if judged == settings::cross_file::Judged::New && !super::hooks::older_build(&self.hooks) {
            super::check_sign_in_alone(&self.roots.config.path, files, || {
                let running = current.and_then(|current| self.recorded_generation(current).ok()?);
                let entries = running.into_iter().flat_map(|record| record.manifest);
                entries.map(|entry| entry.path).collect()
            })?;
        }
        let mut checked = validate(files, &self.roots, revision, judged, &self.rows())?;
        // The secondary zones of the set, with the bounds of their timers beside `[zones]`, and
        // the refusals of a secondary and of a catalog zone over a journal.
        let secondaries = settings::zones::secondaries_in_set(
            &self.roots.config.path,
            files,
            checked.server.zone_defaults(),
        )?;
        self.refuse_secondaries_over_journals(&secondaries)?;
        self.refuse_catalogs(files)?;
        if let Some((storage, room)) = super::hooks::place_of_node(&self.hooks, files) {
            checked.node = checked.node.with_telemetry(storage, room);
        }
        // The refusals that read the clock. `Adopt`
        // takes what a start or a restore finds, and a start that refused it takes DNS down. A
        // rollback is the way out of a bad revision. The NTA task publishes no entry while the
        // gate does not trust the clock. An entry this test took ends at most a week after its
        // write, which is less than a week after now.
        if !matches!(command.payload, Payload::Adopt | Payload::Rollback { .. }) {
            // A time past what `SystemTime` holds reads as 1970, which refuses every new entry.
            let wall = std::time::UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(
                    u64::try_from(now).unwrap_or(0),
                ))
                .unwrap_or(std::time::UNIX_EPOCH);
            let clock = self
                .clock
                .as_ref()
                .map(|gate| gate.clock(wall, std::time::Instant::now()));
            settings::server::check_written_anchors(
                &self.running_anchors(current),
                checked.server.negative_anchors(),
                wall,
                clock,
                &self.roots.config.path.join(settings::server::FILE),
            )
            .map_err(|refused| CommandError::Invalid(refused.from_its_file()))?;
        }
        // The least room of a store in memory, judged on the node where the command changes the
        // place that `node.toml` asks for. Not for `Adopt` and a rollback, for the reasons of the
        // anchors above: the start will judge the place of such a revision, and turn the query log
        // off where the room is too small. A rollback builds no set on the running one
        // (`BaseNode::NotBuilt`), so `running_place` passes it.
        if !matches!(command.payload, Payload::Adopt)
            && let Some(running) = self.running_place(base_node, files)
        {
            settings::cross_file::telemetry_memory_holds_log(
                &self.roots.config.path,
                running,
                &checked.node,
            )
            .map_err(CommandError::Invalid)?;
        }
        // The zones of an operator, whose journals the generation marks. A secondary keeps no
        // journal, so the generation marks none for it, and keeps no mark of its parent: a journal
        // of a primary under its id never becomes its own, and a later change of the secondary
        // meets no marks that it does not hold.
        let zone_ids: Vec<zone::ZoneId> = checked
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
            .map(|zone| zone.id().clone())
            .filter(|id| !secondaries.iter().any(|secondary| secondary.id() == id))
            .collect();

        // Where the journal of each zone stands, with the base of the parent generation where the
        // journal is the same one.
        // The marks of the parent, read through the guard that the record names its revision.
        let parent = match current {
            Some(current) => {
                let parent = self.recorded_generation(current)?;
                if parent.is_none() {
                    tracing::warn!(
                        revision = current.value(),
                        "the record of the running generation cannot be read, so the new one \
                         marks no journal"
                    );
                }
                parent
            }
            None => None,
        };
        // Only a decision changes a zone that this server signs. An adoption takes what a start or a
        // restore finds, because a refusal there ends the start: the stop of the names that the
        // store protects holds such a zone.
        let signed = match command.payload {
            Payload::Adopt => signing::guard::Policied::default(),
            _ => {
                let before = signing::guard::Parent::of(current.is_some(), parent.as_ref());
                let thaws = match &command.payload {
                    Payload::Thaw { thaw, .. } => std::slice::from_ref(thaw),
                    _ => &[],
                };
                self.guard_signing(before, &checked.zones, files, (thaws, Some(&command.id)))?
            }
        };
        // A hand edit of a dynamic zone is refused.
        self.check_hand_edit(&command.payload, parent.as_ref(), files)?;
        // Such a backslash in a file that the command makes its zone read for the first time;
        // the files that it writes met the check before the reader. A file that
        // runs keeps loading.
        self.check_newly_read(&command.payload, &checked, parent.as_ref())?;
        // The zones whose `record_expiry` the command turns on or off, judged at their heads once
        // the journals replay below.
        let expiry_turns = self.expiry_turns(&command.payload, &checked, parent.as_ref(), files)?;
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        // A rollback and a restore put back the files of another generation, so neither lets a
        // journal with history be marked, the parent's lists still hold, and a zone whose journal
        // is lost under the parent is listed too. A restore submits `Payload::Adopt`
        // over the generation it put back. Review found both taking the marks of the files, and
        // then both dropping the parent's lists.
        let put_back = matches!(command.payload, Payload::Rollback { .. } | Payload::Adopt);
        // Asked for each zone before the marks. Where the marks follow the parent, they read the
        // answer, and a zone counted as changed loses its marks. So a parent that cannot answer
        // refuses there. A rollback and a restore mark nothing from it. Their one reader refuses a
        // marked zone that changes and whose journal stops, so a changed zone is the cautious
        // side, and a rollback off a damaged generation still works.
        let unchanged_zones = zone_ids
            .iter()
            .map(|zone| {
                let unchanged = match self.zone_unchanged(parent.as_ref(), files, zone) {
                    Ok(unchanged) => unchanged,
                    Err(UnverifiedParent(error)) if !put_back => return Err(error),
                    Err(UnverifiedParent(error)) => {
                        tracing::warn!(
                            zone = %zone,
                            error = %error.logged(),
                            "the zone.toml of the running generation does not verify, so the \
                             zone counts as changed"
                        );
                        false
                    }
                };
                Ok((zone.clone(), unchanged))
            })
            .collect::<Result<std::collections::BTreeMap<zone::ZoneId, bool>, CommandError>>()?;
        let unchanged = |zone: &zone::ZoneId| unchanged_zones.get(zone).copied().unwrap_or(false);
        // A hand edit of a static zone whose records changed and whose serial is not ahead is
        // taken, with a warning once the generation is active: a secondary keeps the old records.
        let unmoved = if is_hand_edit(&command.payload) {
            self.unmoved_serials(&checked, parent.as_ref(), &unchanged)
        } else {
            Vec::new()
        };
        // A first revision that cannot be read is not known, so the journal is not marked.
        let first_revision = |journal: [u8; 16]| {
            self.control
                .first_revision(journal)
                .inspect_err(|error| {
                    let journal: String =
                        journal.iter().map(|octet| format!("{octet:02x}")).collect();
                    tracing::warn!(
                        %error,
                        journal,
                        "the first revision of a journal cannot be read"
                    );
                })
                .ok()
                .flatten()
        };
        // The chain of a zone under the parent, for `generation::marks::marks`: `None`
        // where the zone has no anchor, and the reason where the ledger cannot answer.
        let parent_revision = parent.as_ref().map(|parent| parent.revision);
        let chain_of = |zone: &zone::ZoneId,
                        marks: Option<&crate::generation::ZoneMarks>,
                        listed: bool,
                        header: Option<&zone::journal::Header>| {
            use crate::generation::marks::ChainError;
            let revision = parent_revision.ok_or(ChainError::NoGeneration)?;
            let Some((chain, journals)) = self
                .chain_of_zone(zone, revision, marks, listed, header)
                .map_err(ChainError::Chain)?
            else {
                return Ok(None);
            };
            let pairs = self
                .known_pairs(zone, &chain, &journals, marks)
                .map_err(ChainError::Ends)?;
            let in_place = journals
                .iter()
                .any(|journal| journal.journal == chain.current() && journal.row.in_place);
            Ok(Some(crate::generation::marks::ChainReading {
                chain,
                pairs,
                known: zone_store::journal::lost::Known {
                    in_place,
                    waiting: self.waiting_names(zone),
                },
            }))
        };
        let lineage = match &parent {
            // No generation runs, or its record cannot be read. The second reaches here only
            // through a rollback, because the check of the base refuses every other command first.
            None => crate::generation::marks::Lineage::Unknown,
            Some(parent) if put_back => crate::generation::marks::Lineage::PutBack {
                parent,
                chain_of: &chain_of,
            },
            Some(parent) => crate::generation::marks::Lineage::Follow {
                parent,
                unchanged: &unchanged,
                first_revision: &first_revision,
                chain_of: &chain_of,
            },
        };
        let behind = |journal: [u8; 16], last: u64| self.knows_past(journal, last);
        let mut marks = crate::generation::marks::marks(&zones_dir, &zone_ids, lineage, &behind);
        // The file of a checkpoint holds the zone at its head, so the head is its base too, and
        // the zone is no longer listed.
        if let Some((zone, head)) = checkpoint {
            marks.unmarked.retain(|listed| listed != zone.as_str());
            let checkpointed = crate::generation::ZoneMarks {
                zone: zone.as_str().to_string(),
                base: *head,
                head: *head,
            };
            match marks
                .zones
                .iter_mut()
                .find(|marks| marks.zone == zone.as_str())
            {
                Some(marks) => *marks = checkpointed,
                None => marks.zones.push(checkpointed),
            }
        }
        // The thaw makes its own mark the base and the head of its zone, the zone is no longer
        // listed, and the generation commits the thaw.
        if let Payload::Thaw { zone, thaw, .. } = &command.payload {
            self.check_thaw(
                zone,
                thaw,
                files,
                (current.map(Revision::value), &command.id),
            )?;
            let journal = self.journal_outline(zone)?.header.id.octets();
            let mark = thaw.mark(journal).map_err(|error| {
                CommandError::Invalid(ConfigError::invalid(
                    &self.roots.config.path,
                    "payload",
                    format!("the thaw of zone {zone} does not write: {error}"),
                ))
            })?;
            marks.unmarked.retain(|listed| listed != zone.as_str());
            marks.zones.retain(|marks| marks.zone != zone.as_str());
            marks.zones.push(crate::generation::ZoneMarks {
                zone: zone.as_str().to_string(),
                base: mark,
                head: mark,
            });
            marks.thaws = vec![thaw.clone()];
        }
        // Each zone as its file with its journal replayed to the head that this generation
        // records, checked as a set, before anything is staged. A check of the files alone lets
        // through a `[[forward]]` at a cut that an update already removed.
        // The rules of a set run here alone, on the set that this generation serves: a rule that
        // the files break and a journal mends refuses nothing.
        // A copy for the log of the save, and the snapshot keeps its own for its readers.
        let salted = checked.salted.clone();
        let (mut snapshot, replay) =
            self.replay_for_generation(checked, &marks, &|zone| !unchanged(zone), run)?;
        if let Some(zones) = self.carry_signed(&snapshot.zones, &signed.carried)? {
            snapshot.zones = std::sync::Arc::new(zones);
        }
        let is_sync = matches!(command.origin, ChangeOrigin::Catalog { .. });
        if !is_sync && !matches!(command.payload, Payload::Adopt) {
            let from = (current, parent.as_ref(), &*files);
            let signed = (&*snapshot.zones, &*signed.protected, &*signed.leaves);
            self.refuse_below_signed(signed, from)?;
        }
        let changing = self.transitions(&mut snapshot, signed, (files, &replay), turn)?;
        // The verdict of the clock gate, for a turn on that judges a time against `now`, as the
        // check of the negative trust anchors above reads it.
        let clock = self.clock.as_ref().map(|gate| {
            let wall = std::time::UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(
                    u64::try_from(now).unwrap_or(0),
                ))
                .unwrap_or(std::time::UNIX_EPOCH);
            gate.clock(wall, std::time::Instant::now())
        });
        let expiring = self.judge_expiry_turns(
            expiry_turns,
            (&snapshot, &marks),
            revision.value(),
            (now, clock),
        )?;
        // A zone that this generation lists as unmarked, and that no command judged at these files:
        // the parent did not list it at them, or held it turned off, as a rollback can leave it.
        let listed: Vec<zone::ZoneId> = (marks.unmarked.iter())
            .filter_map(|id| zone::ZoneId::new(id).ok())
            .filter(|id| {
                let before = parent.as_ref().is_some_and(|parent| {
                    parent.unmarked.iter().any(|listed| listed == id.as_str())
                });
                !(before && unchanged(id) && self.was_on(parent.as_ref(), files, id))
            })
            .collect();
        let listed_anew = |id: &zone::ZoneId| listed.contains(id);
        // The serve gate of the generation: each zone that it brings to serving with new content,
        // judged against the row of its apex, before anything is staged.
        let gate = self.judge_generation(
            &command.payload,
            (&mut snapshot, &replay),
            (files, &unchanged),
            (put_back_stops, (&command.id, &changing.unsigned_zones())),
            &listed_anew,
            now,
        )?;
        // Each text that it moved goes with the record, so the projection writes over the edit that
        // the move replaced (`MoveRecord`). So does each move of the running generation that no
        // projection has landed yet, where this one stages the same text for it: a projection that
        // failed leaves the edit in the root, and an unrelated generation must not drop the binding
        // of it.
        marks.moves = gate.moves.clone();
        marks
            .moves
            .extend(self.unprojected_moves(parent.as_ref(), files, &gate.moves));
        // The catalog record goes with the marks, so the bound below counts it as the stage writes
        // it, and a dry run refuses what the save refuses.
        marks.catalogs = self.catalogs_for(
            command,
            current.map(Revision::value),
            parent.as_ref(),
            files,
        )?;
        // The witness says what a judged zone serves, and moves a zone that waits for it, so the
        // warning of a serial that stays is for a zone that it neither judged nor holds a wait of.
        let unmoved: Vec<_> = unmoved
            .into_iter()
            .filter(|(zone, ..)| {
                !changing.has(zone)
                    && !gate.judged.contains(zone)
                    && !gate.waits.iter().any(|(waiting, _)| waiting == zone)
                    && self.witness_wait_of(zone).is_none()
            })
            .collect();
        // The record that the stage writes, at its bound, with the marks it records: a dry run
        // refuses what the save refuses, before anything is written.
        let bound = crate::generation::record_bound(
            revision,
            current,
            crate::generation::manifest_of(files),
            deletions,
            &marks,
        )?;
        crate::generation::admit_record(
            &self.roots.state.path.join(crate::generation::DIRECTORY),
            bound,
        )?;
        // The room of the set once each zone with updates is checkpointed, on the files and the
        // zones that this generation serves.
        let room = match run {
            Run::Save => zone_files::room::Check::Write(&command.payload),
            Run::Look => zone_files::room::Check::Look(&command.payload),
            Run::Dry => zone_files::room::Check::Dry(&command.payload),
        };
        let is_quiet = self.check_generation_room(
            room,
            (files, &marks),
            (&snapshot, &replay),
            (parent.as_ref(), &unchanged),
        )?;

        let says_less = run != Run::Save && (!is_quiet || replay.stops_a_zone());
        Ok(Judged {
            snapshot,
            replay,
            marks,
            unmoved,
            expiring,
            gate,
            salted,
            changing,
            says_less,
        })
    }
}
