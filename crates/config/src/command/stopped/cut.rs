//! `tadoru zone journal cut` runs with the server stopped. This module decides whether a
//! zone takes a cut of its current journal. It also decides the point, and what the cut names.

use tadoru_core::CommandId;
use tadoru_core::Revision;

use super::remake::{JournalCommandError, Prepared, Read, Work, hex};
use crate::command::StoppedHandle;
use crate::command::journal::updates::ReadFor;
use crate::command::{CommandError, ConfigManager};
use crate::generation::ZoneMarks;
use zone::journal::{Header, JournalId, Replacement};
use zone_store::journal::Journal;
use zone_store::journal::chain::Chain;

/// A cut of the current journal of a zone, decided before any of its steps.
///
/// Only [`StoppedHandle::decide_cut`] makes one, and its fields are read through its methods.
/// So [`StoppedHandle::make_cut`] keeps exactly what was decided.
#[derive(Debug, PartialEq, Eq)]
pub struct Cut {
    zone: zone::ZoneId,
    revision: u64,
    from: [u8; 16],
    at: u64,
    base: u64,
    base_checksum: [u8; 32],
    waiting: Vec<CommandId>,
    gone: u64,
    /// The `blake3` digest of the octets of `updates.jnl` that the decision read.
    /// [`StoppedHandle::make_cut`] makes nothing where the file holds other octets.
    digest: [u8; 32],
    /// What the cut read of the journal that it cuts, which the ledger keeps.
    freeze_read: state::FreezeRead,
}

impl Cut {
    /// The zone.
    pub fn zone(&self) -> &zone::ZoneId {
        &self.zone
    }

    /// The running revision, which the cut records as its first.
    pub fn revision(&self) -> tadoru_core::Revision {
        Revision::new(self.revision)
    }

    /// The current journal, which the cut replaces. Its link goes out of this journal.
    pub fn from(&self) -> [u8; 16] {
        self.from
    }

    /// The point. The cut keeps the frames of [`Cut::from`] up to this sequence.
    pub fn at(&self) -> u64 {
        self.at
    }

    /// The header base of [`Cut::from`], which the cut keeps, so it keeps its numbering.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// The checksum of the header base of [`Cut::from`].
    pub fn base_checksum(&self) -> [u8; 32] {
        self.base_checksum
    }

    /// The commands at `received` with no revision that name the zone or name none. The cut
    /// decides none of them.
    pub fn waiting(&self) -> &[CommandId] {
        &self.waiting
    }

    /// The count of known transactions past the point, which the cut drops.
    pub fn gone(&self) -> u64 {
        self.gone
    }

    /// What the cut read of the journal that it cuts: `read` where it read that journal whole, that
    /// journal was certain, and the frames that it drops hold no freeze and no thaw.
    pub fn freeze_read(&self) -> state::FreezeRead {
        self.freeze_read
    }

    /// The line that `tadoru zone journal cut` prints where the cut records `unread`: the freeze
    /// state of the zone is not certain, and the statement to make before the next start. `None`
    /// where it records `read`.
    pub fn freeze_line(&self) -> Option<String> {
        super::remake::unread_line(&self.zone, "cut", self.freeze_read)
    }
}

/// What [`StoppedHandle::decide_cut`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum CutDecision {
    /// A cut that an earlier run left was finished, `journal` is in place with the point `at`,
    /// and nothing is left.
    Finished { journal: [u8; 16], at: u64 },
    /// The cut to make.
    Cut(Cut),
}

impl StoppedHandle<'_> {
    /// Decide a cut of the current journal of zone `id` at the point `at`, with the server stopped
    /// and its root claimed.
    ///
    /// Where `at` is `None`, the point is the last good frame of the file. A good frame is a whole
    /// frame before the first bad one. The frames before the first mark that differs replay
    /// together onto the files ([`zone::Zone::replay_all`]), and the first bad frame is the one
    /// whose transaction that replay refuses. A frame with the sequence of a mark that counts and
    /// another checksum is bad too. So is a mark that counts below the header base, which the file
    /// does not hold. Where no frame is bad, the point is the last whole frame. That is the frame
    /// before the damage, or the last frame of a journal that ends short.
    ///
    /// So a run that breaks a rule and mends it is good where the whole prefix before the first
    /// mark that differs folds. Its history is kept only then. A point given with `at` replays the
    /// prefix up to it on its own, so a point inside a repair, after the break and before the mend,
    /// is refused.
    ///
    /// It reads the zone through [`ConfigManager::prepare_journal_command`]. That finishes what an
    /// earlier writer left, and refuses what every journal command refuses. The finish can put in
    /// place a cut that the start does not stop. Then this answers [`CutDecision::Finished`] with
    /// the point of that cut.
    ///
    /// These refusals name the remake:
    ///
    /// - a zone with no anchor, a missing file, and a file whose header does not read
    /// - a file that holds a journal other than the current one
    /// - a header base or checksum that the ledger does not keep, because the ledger refuses such
    ///   a cut
    /// - a file that does not hold the floor, a bad frame at or below the floor, and a point below
    ///   the floor, which the files hold already
    /// - a point past `i64::MAX`, which the ledger cannot record
    ///
    /// It refuses a point past the last good frame, and names the frame that ends the good ones. A
    /// journal that the ledger records with no zone takes the zone of the header of its file. Where
    /// that zone is another, the cut is refused, and the file of the zone must be put back.
    ///
    /// It refuses a zone that the start does not stop for its journal or for a change of records
    /// ([`ConfigManager::records_stop_of`]), as the remake does. The cut
    /// takes a damaged journal or one that ends short. So it drops no answered
    /// transaction of a journal that replays. That refusal does not name the remake, because the
    /// remake refuses the zone too.
    ///
    /// Last, for a cut to make, it refuses one whose result the next start would not serve whole:
    /// the zone with its kept frames replayed, with each other zone as the start reads it
    /// ([`ConfigManager::check_after`]). A cut that an earlier run left is finished before it.
    ///
    /// The count of transactions gone is the highest known pair that counts for the current
    /// journal, less the point. The pairs are those of the lost rule, with the last whole frame of
    /// the file.
    ///
    /// A read of the ledger that fails inside the reading of the start answers
    /// [`JournalCommandError::Unreadable`]. So does a write of that reading that fails. Where the
    /// start does not stop the zone, that reading writes what the start writes before the refusal.
    /// It cuts a torn append, and moves a header cut short of a journal not in place aside. A
    /// reading that stops the zone writes nothing to the file. The decision then reads the file
    /// again, and a file that cannot be read then is unreadable too.
    pub fn decide_cut(
        self,
        id: &zone::ZoneId,
        at: Option<u64>,
    ) -> Result<CutDecision, JournalCommandError> {
        let read = match self.manager.prepare_journal_command(id, Work::Cut)? {
            Prepared::Finished(journal) => {
                let Some(state::Replacement::Cut { at, .. }) =
                    self.manager.control.replacement(journal)?
                else {
                    return Err(JournalCommandError::Unfinished(format!(
                        "journal {} that was put in place is no cut",
                        hex(&journal)
                    )));
                };
                return Ok(CutDecision::Finished { journal, at });
            }
            Prepared::Read(read) => read,
        };
        self.manager
            .cut_of(id, &read, at, ReadFor::Start)
            .map(CutDecision::Cut)
    }
}

impl ConfigManager {
    /// The cut of zone `id` at the point `at` that `read` takes, or why it takes none: every
    /// check of [`StoppedHandle::decide_cut`] after the reading of the zone. `reader` says how the
    /// zone is read, as the start reads it, which can write what the start writes, or as the check
    /// of a generation reads it, which writes nothing. The rest writes nothing. So a message beside
    /// a running server can name the cut only where the cut works, from
    /// [`ConfigManager::read_journal_command`] and [`ReadFor::Generation`].
    pub(in crate::command) fn cut_of(
        &self,
        id: &zone::ZoneId,
        read: &Read,
        at: Option<u64>,
        reader: ReadFor,
    ) -> Result<Cut, JournalCommandError> {
        // The remake refuses a journal that ends in a freeze.
        let way = match self.standing_freeze(id, read.bytes.as_deref())? {
            Some(_) => self.out_of_place(id, read),
            None => format!(
                "`{}` makes the journal again",
                crate::command::witness::PrintedCommand::Remake { zone: id }
            ),
        };
        let refused =
            |problem: String| Err(JournalCommandError::Refused(format!("{problem}. {way}")));
        let Some((chain, journals)) = &read.anchored else {
            return refused(format!(
                "zone {id} has no anchor, so nothing says which frames its files hold"
            ));
        };
        // The cut takes a damaged journal, or one that ends short, so it drops no
        // answered transaction of a journal that replays. The remake refuses that zone too, so
        // this refusal does not name it.
        let reading = match reader {
            ReadFor::Start | ReadFor::Proof => self.read_of_start(read),
            ReadFor::Generation | ReadFor::Target => self.read_of_generation(read),
        };
        // Only a zone that the start does not stop for its journal can be read whole.
        let journal_read = reading.is_ok();
        match reading {
            Err(crate::command::journal::updates::Stop::Failed(reason)) => {
                return Err(JournalCommandError::Unreadable(reason));
            }
            // The recovery of the start stops the zone for a change of records, and a cut below its
            // place is the way out.
            Ok(_) if self.records_stop_of(id, &read.unfinished).is_some() => {}
            Ok(one) => {
                let reason = one.at_files.map_or_else(String::new, |reason| {
                    format!(". The start serves its files: {reason}")
                });
                return Err(JournalCommandError::Refused(format!(
                    "zone {id} has an anchor, and the start does not stop it for its \
                     journal{reason}. The journal stays in its place. If another cause stops the \
                     zone, clear that one, and start the server again"
                )));
            }
            Err(
                crate::command::journal::updates::Stop::Journal(_)
                | crate::command::journal::updates::Stop::Unread(_),
            ) => {}
            // Only a reading of a running server, which holds heads, gives it. The start has no
            // head, and reads such a journal by its own rules, so the cut does not take it.
            Err(crate::command::journal::updates::Stop::Differs(reason)) => {
                return Err(JournalCommandError::Refused(format!(
                    "zone {id} has an anchor, and the start does not stop it for its journal. \
                     This process stops it: {reason}"
                )));
            }
        }
        let bytes = match zone_store::journal::held::read_in(&read.zones_dir, id) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                return refused(format!(
                    "zone {id} has no journal file, so no frame is left"
                ));
            }
            Err(unread) => return Err(JournalCommandError::of_place(id, &unread)),
        };
        let digest = *blake3::hash(&bytes).as_bytes();
        let reading = match zone::journal::read(&bytes) {
            Ok(reading) => reading,
            Err(error) => {
                return refused(format!("the journal of zone {id} does not read: {error}"));
            }
        };
        let header = &reading.header;
        let current = chain.current();
        if header.zone != *id {
            // A row from before migration 5 names no zone, and the header of the file gives it.
            let no_zone = header.id.octets() == current
                && journals
                    .iter()
                    .any(|journal| journal.journal == current && journal.row.zone.is_none());
            if no_zone {
                // The remake refuses this state too, so this refusal does not name it.
                return Err(JournalCommandError::Refused(format!(
                    "the ledger records journal {} with no zone, and a file of zone {} stands in \
                     place of the journal of zone {id}. The journal file of zone {id} must be put \
                     back",
                    hex(&current),
                    header.zone
                )));
            }
            return refused(format!(
                "the file of zone {id} holds a journal of zone {}",
                header.zone
            ));
        }
        if header.id.octets() != current {
            return refused(format!(
                "the file of zone {id} holds journal {}, and the current journal is {}",
                hex(&header.id.octets()),
                hex(&current)
            ));
        }
        // The base of the file is at or above the base that the ledger records, and one sequence
        // has one checksum. A prune writes the file first and the ledger after it, so a crash
        // between the two leaves the file above the ledger, which the cut takes: the check of the
        // floor below holds the file to what its files start from, and the ledger raises the row of
        // the journal to the base of the cut. A base below, or the same base with another checksum,
        // is refused.
        if let Some(row) = journals.iter().find(|journal| journal.journal == current)
            && zone_store::journal::base_pair(
                (row.row.base, row.row.base_checksum),
                (header.base, header.base_checksum),
            ) == zone_store::journal::BasePair::Broken
        {
            let held = if row.row.base == header.base {
                format!("{} with another checksum", header.base)
            } else {
                header.base.to_string()
            };
            return refused(format!(
                "the ledger keeps base {} for journal {}, and its file holds base {held}",
                row.row.base,
                hex(&current)
            ));
        }
        let last = reading
            .transactions
            .last()
            .map_or(header.base, |(transaction, _)| transaction.sequence);
        // A cut that keeps the freeze that a thaw of the running generation follows would end the
        // wait for that thaw with no thaw, so it is refused, and the wait stays for the start to
        // append the thaw.
        if let Some((transaction, _)) = reading.transactions.last()
            && transaction.kind == zone::journal::Kind::Freeze
            && at.is_none_or(|at| at >= transaction.sequence)
            && self.thawed_by_waiting(id, transaction.sequence, transaction.serial_after)?
        {
            return Err(JournalCommandError::Refused(format!(
                "a thaw of zone {id} waits to be appended after its freeze at transaction {}, and a \
                 cut that keeps the freeze would end the wait with no thaw. Start the server, which \
                 appends the thaw first",
                transaction.sequence
            )));
        }
        let floor = chain.floor();
        let frame = |sequence: u64| {
            reading
                .transactions
                .iter()
                .find(|(transaction, _)| transaction.sequence == sequence)
                .map(|(_, checksum)| *checksum)
        };
        if !chain.holds(&floor, (header.base, header.base_checksum), frame) {
            return refused(format!(
                "the whole frames of zone {id} do not hold transaction {}, which its files start \
                 from",
                floor.sequence
            ));
        }
        // The cut reads the zone at its files, which no stop empties. A stopped zone here is a
        // defect of this build, and no frame is bad for it.
        if let Some(reason) = read.served.stopped() {
            return Err(JournalCommandError::Unreadable(format!(
                "zone {id} is read as stopped, which is a defect of this server: {reason}"
            )));
        }
        let bad = first_bad(
            chain,
            read.marks.as_ref(),
            &read.served,
            &reading,
            floor.sequence,
        );
        if let Some((sequence, why)) = &bad
            && *sequence <= floor.sequence
        {
            return refused(format!(
                "transaction {sequence} of zone {id} {why}, and its files start from \
                 transaction {}",
                floor.sequence
            ));
        }
        let good = bad
            .as_ref()
            .map_or(last, |(sequence, _)| sequence.saturating_sub(1));
        let at = at.unwrap_or(good);
        if at > good {
            let why = match &bad {
                Some((sequence, why)) => format!("transaction {sequence} {why}"),
                None if reading.transactions.is_empty() => {
                    format!("it holds no whole frame past its base {}", header.base)
                }
                None => format!("it holds whole frames up to transaction {last}"),
            };
            return Err(JournalCommandError::Refused(format!(
                "the journal of zone {id} takes no cut at {at}: {why}"
            )));
        }
        // The one cut of a journal that ends in a freeze that stands: the anchored current journal,
        // which `prepare_journal_command` and the checks above hold it to, whose whole frames read in
        // order and end in the freeze, cut at the freeze. It keeps the freeze, so the next start
        // finds the zone frozen and its thaw comes later: the way back for a frozen zone with a
        // damaged tail.
        if let Some(frozen) = self.standing_freeze(id, Some(&bytes))?
            && at != frozen.sequence
        {
            return Err(JournalCommandError::Refused(format!(
                "the journal of zone {id} ends in the freeze at transaction {}, and a cut at {at} \
                 would drop it. Cut at the freeze, or thaw the zone first",
                frozen.sequence
            )));
        }
        if at < floor.sequence {
            return refused(format!(
                "the point {at} is below the floor of zone {id}, transaction {}, which its files \
                 hold already",
                floor.sequence
            ));
        }
        // The ledger holds a sequence as an `i64`, so it records no cut at a point past it, as
        // `Journal::append` writes no frame past it. A cut at such a point would fail at the ledger
        // at each run, so it is refused here, before anything is said or made. The base needs no
        // check: the file holds the floor, and the ledger or the record of a revision holds the
        // floor as an `i64`.
        if i64::try_from(at).is_err() {
            return refused(format!(
                "the point {at} of zone {id} is past {}, the highest sequence that the ledger \
                 records. A point at or below it, given with `--at`, keeps the frames up to it",
                i64::MAX
            ));
        }
        // The pairs that the lost rule reads, and the last whole frame, which the cut drops too
        // where the point is below it.
        let known = self
            .known_pairs(id, chain, journals, read.marks.as_ref())
            .map_err(CommandError::from)?
            .into_iter()
            .chain(chain.cut_point())
            .chain([(current, last)])
            .filter(|(journal, sequence)| chain.counts(*journal, *sequence))
            .map(|(_, sequence)| sequence)
            .max()
            .unwrap_or(at);
        // The zone as the next start serves it after the cut: its files with each kept frame past
        // the floor replayed onto them, folded. `first_bad` replayed each of them already.
        let kept = reading
            .transactions
            .iter()
            .map(|(transaction, _)| transaction)
            .filter(|transaction| {
                transaction.sequence > floor.sequence && transaction.sequence <= at
            });
        let after = read.served.replay_all(kept.clone()).map_err(|error| {
            let first = kept
                .clone()
                .next()
                .map_or(at, |transaction| transaction.sequence);
            JournalCommandError::Refused(format!(
                "transaction {} of zone {id} does not replay: {error}",
                error.sequence().unwrap_or(first)
            ))
        })?;
        self.check_after(read, after, Work::Cut)?;
        // What the cut reads of the journal that it cuts: the whole journal, known to its
        // end, which was itself certain, and frames past the point that hold no freeze and no
        // thaw, so the freeze state of the zone carries over.
        let whole =
            journal_read && known == last && self.whole_state(id, current, Some(&bytes)).is_some();
        let kept = reading.transactions.iter().all(|(transaction, _)| {
            transaction.sequence <= at
                || !matches!(
                    transaction.kind,
                    zone::journal::Kind::Freeze | zone::journal::Kind::Thaw
                )
        });
        let certain = self.replacement_doubt(id, current).is_none();
        Ok(Cut {
            zone: id.clone(),
            revision: read.revision,
            from: current,
            at,
            base: header.base,
            base_checksum: header.base_checksum,
            waiting: self.waiting_for(id, read)?,
            gone: known.saturating_sub(at),
            digest,
            freeze_read: crate::command::witness::read_of(whole, certain, kept),
        })
    }
}

impl ConfigManager {
    /// Whether the cut of zone `id`, read as `read` with no write, passes every check and keeps
    /// `freeze`, the freeze in which its journal ends. The error is the refusal of the cut, which
    /// names the move of the journal only where the journal itself is the cause.
    pub(in crate::command) fn cut_at_freeze(
        &self,
        id: &zone::ZoneId,
        read: &Read,
        freeze: u64,
    ) -> Result<(), String> {
        match self.cut_of(id, read, None, ReadFor::Generation) {
            Ok(cut) if cut.at() == freeze => Ok(()),
            Ok(cut) => Err(format!("it cuts at transaction {}", cut.at())),
            Err(refused) => Err(refused.to_string()),
        }
    }

    /// The way out of zone `id`, read as `read`, whose journal ends in a freeze that no journal
    /// command takes: the move of that journal, only where the start stops the zone for it. A whole
    /// freeze stays, whatever else stops the zone.
    pub(in crate::command) fn out_of_place(&self, id: &zone::ZoneId, read: &Read) -> String {
        use crate::command::journal::updates::Stop;
        match self.read_of_generation(read) {
            Err(Stop::Journal(_)) => crate::command::witness::journal_aside(id),
            Ok(_) | Err(Stop::Unread(_) | Stop::Failed(_) | Stop::Differs(_)) => format!(
                "The start does not stop zone {id} for damage of its journal, so the journal stays \
                 in its place. Clear the cause of the stop, and start the server again"
            ),
        }
    }
}

impl StoppedHandle<'_> {
    /// Make the cut that [`StoppedHandle::decide_cut`] decided, with the audit row of `command`, in
    /// the order that follows. Gives the id of the new journal.
    ///
    /// It reads `updates.jnl` again first, and compares its `blake3` digest with that of the octets
    /// that the decision read. Where the file is missing or differs, it refuses and makes nothing,
    /// and the cut must be decided again. A file that cannot be read answers
    /// [`JournalCommandError::Unreadable`]. Then come the steps:
    ///
    /// 1. The new journal goes to `updates.jnl.new` ([`Journal::copy_new`]). Its header keeps the
    ///    header base of the journal it cuts, and names the point and that journal. The frames up
    ///    to the point follow as the file holds them, each read and checked again, and none
    ///    written again by the writer, so a frame past `zone::journal::MAX_FRAME` is kept too.
    /// 2. The ledger records the journal, its link and the audit row in one transaction.
    /// 3. The old file goes to `updates.jnl.replaced`.
    /// 4. The new journal goes into place.
    /// 5. The ledger records it in place.
    ///
    /// A step that fails leaves what the steps before it made. The next run finishes it in
    /// `decide_cut`, and writes no second row. It takes the decision, so one decision makes one
    /// cut at most.
    pub fn make_cut(
        self,
        cut: Cut,
        command: &state::JournalCommand<'_>,
    ) -> Result<[u8; 16], JournalCommandError> {
        self.manager.make_cut_through(&cut, command, 5)
    }
}

impl ConfigManager {
    /// The steps of [`StoppedHandle::make_cut`] up to step `last`, so a test can leave what a
    /// crash after that step leaves.
    pub(in crate::command) fn make_cut_through(
        &self,
        cut: &Cut,
        command: &state::JournalCommand<'_>,
        last: u8,
    ) -> Result<[u8; 16], JournalCommandError> {
        let zone = &cut.zone;
        let zones_dir = self.roots.state.path.join(crate::ZONES_DIR);
        // The file must be the octets that the decision read, so the cut copies only frames that
        // the decision checked.
        let changed = || {
            JournalCommandError::Refused(format!(
                "the journal of zone {zone} changed since the cut was decided, so the cut must be \
                 decided again"
            ))
        };
        let bytes = match zone_store::journal::held::read_in(&zones_dir, zone) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Err(changed()),
            Err(unread) => return Err(JournalCommandError::of_place(zone, &unread)),
        };
        if *blake3::hash(&bytes).as_bytes() != cut.digest {
            return Err(changed());
        }
        let header = Header {
            zone: zone.clone(),
            id: zone_store::journal::new_id(),
            base: cut.base,
            base_checksum: cut.base_checksum,
            replacement: Some(Replacement::Cut {
                at: cut.at,
                from: JournalId::new(cut.from),
            }),
        };
        let journal = header.id.octets();
        Journal::copy_new(&zones_dir, &header, &bytes)
            .map_err(|error| Work::Cut.unmade(zone, &error))?;
        if last < 2 {
            return Ok(journal);
        }
        self.control
            .record_journal_command(
                command,
                super::remake::recorded(journal),
                zone.as_str(),
                cut.base,
                cut.base_checksum,
                Revision::new(cut.revision),
                state::Replacement::Cut {
                    from: cut.from,
                    at: cut.at,
                },
                cut.freeze_read,
            )
            .map_err(|error| Work::Cut.uncertain(zone, &error))?;
        self.put_in_place(Work::Cut, zone, journal, last)?;
        Ok(journal)
    }
}

/// The first transaction of `reading` that a cut must not keep, and why, or `None` where every
/// whole frame is good. Each of these is bad:
///
/// - a mark of the revision that counts, below the header base, which the file does not hold
/// - a frame, or the header base, with the sequence of a mark that counts and another checksum
/// - a frame past `floor` whose transaction the replay of the frames past `floor` before the first
///   mark that differs refuses, onto `served`, the zone of the running revision, which is at the
///   floor. They replay together, so a break that a later frame of that run mends is no bad
///   frame, and a refusal of the run judges it one by one, which names the first break
fn first_bad(
    chain: &Chain,
    marks: Option<&ZoneMarks>,
    served: &zone::Zone,
    reading: &zone::journal::Reading,
    floor: u64,
) -> Option<(u64, String)> {
    let differs = |sequence: u64, checksum: [u8; 32]| {
        marks
            .into_iter()
            .flat_map(|marks| [&marks.base, &marks.head])
            .any(|mark| {
                mark.sequence == sequence
                    && mark.checksum != checksum
                    && chain.counts(mark.journal, mark.sequence)
            })
    };
    let other_mark = || "differs from a mark of the running revision".to_string();
    let header = &reading.header;
    let below = marks
        .into_iter()
        .flat_map(|marks| [&marks.base, &marks.head])
        .filter(|mark| mark.sequence < header.base && chain.counts(mark.journal, mark.sequence))
        .map(|mark| mark.sequence)
        .min();
    if let Some(sequence) = below {
        return Some((
            sequence,
            format!(
                "is a mark of the running revision below the base {} of the file",
                header.base
            ),
        ));
    }
    if differs(header.base, header.base_checksum) {
        return Some((header.base, other_mark()));
    }
    // The first frame that differs from a mark, and before it, the first that does not replay past
    // the floor, as a walk of the frames in order meets them. The frames before the mark replay
    // folded, with the zone built once, and the fold gives the error of the walk
    // (`Zone::replay_all`). A run that breaks a rule and mends it before the mark folds, so it is
    // good for a cut, as it is for a start.
    let marked = reading
        .transactions
        .iter()
        .position(|(transaction, checksum)| differs(transaction.sequence, *checksum))
        .unwrap_or(reading.transactions.len());
    let (before, from) = reading.transactions.split_at(marked);
    let replayed = before
        .iter()
        .map(|(transaction, _)| transaction)
        .filter(|transaction| transaction.sequence > floor);
    if let Err(error) = served.replay_all(replayed.clone()) {
        let first = replayed
            .clone()
            .next()
            .map_or(floor, |transaction| transaction.sequence);
        let sequence = error.sequence().unwrap_or(first);
        return Some((sequence, format!("does not replay: {error}")));
    }
    from.first()
        .map(|(transaction, _)| (transaction.sequence, other_mark()))
}
