//! The steps of `ConfigManager::replay_one`: the reading of the journal of one zone, the rules
//! that stop the zone or serve its files, and the replay. Every step is synchronous, takes no
//! lock across its end, and runs in the order of `replay_one`.

use std::path::Path;
use tadoru_core::Revision;
use zone_store::journal::held::Unread;

use zone::ZoneId;
use zone::journal::{Header, Outline, Transaction};
use zone_store::journal::chain::Chain;
use zone_store::journal::held::{self, Name};
use zone_store::journal::lost::{FileReading, Known, Lost, lost, lost_without_ledger};
use zone_store::journal::{BasePair, FILE, Journal, Tail, base_pair};

use super::{
    AtFilesReason, Head, OneReplay, ReadFor, Replayed, Stop, frame_in, frozen_of, history_of,
    move_aside, thaw_pending, unheld_by_file,
};
use crate::command::ConfigManager;
use state::JournalPlace;

/// The target of the events of these steps: the module of `replay_one`, as before the steps.
const TARGET: &str = "config::command::journal::updates";

impl OneReplay {
    /// The id of the journal that the reading read whole, where it read one.
    pub(in crate::command) fn read_journal(&self) -> Option<[u8; 16]> {
        self.journal
    }

    /// Whether the reading has the zone at its files, or leaves a repair of the journal to a start.
    pub(in crate::command) fn is_at_files(&self) -> bool {
        self.at_files.is_some() || self.gone || self.repair.is_some()
    }
}

impl Replayed {
    /// Keep each stop of `stops`, which the rule of the signed versions gives after the replay.
    pub(super) fn stops_for_signing(&mut self, stops: &[(ZoneId, String)]) {
        self.stopped.extend(stops.iter().cloned());
        self.by_signing = stops.iter().map(|(id, _)| id.clone()).collect();
    }

    /// Whether the replay proved `head`, the place of the stopped zone `id` in its journal: it gave
    /// this head itself, and the signing gave the only stop. The replay read the journal whole then,
    /// and each way back of such a zone reads it again.
    pub(super) fn proves(&self, id: &ZoneId, head: &Head) -> bool {
        self.by_signing.contains(id)
            && !self.stops_for_its_records(id)
            && self.head_of(id) == Some(*head)
    }

    /// Whether the start stopped the zone `id` for more than its signing. A zone that the signing alone
    /// stopped was replayed whole, and it can come back with no restart.
    pub(in crate::command) fn stops_for_its_records(&self, id: &ZoneId) -> bool {
        let stops = self.stopped.iter().filter(|(stopped, _)| stopped == id);
        stops.count() > usize::from(self.by_signing.contains(id))
    }
}

/// One zone of `replay_one`: what its steps read, borrowed from the call.
pub(super) struct OneZone<'a> {
    pub(super) manager: &'a ConfigManager,
    pub(super) zones_dir: &'a Path,
    pub(super) served: &'a zone::Zone,
    pub(super) id: &'a ZoneId,
    pub(super) directory: &'a Path,
    pub(super) path: &'a Path,
    pub(super) marks: Option<&'a crate::generation::ZoneMarks>,
    pub(super) listed: bool,
    pub(super) thaw: Option<&'a crate::generation::ThawRecord>,
    pub(super) revision: u64,
    pub(super) reader: ReadFor,
    /// The octets that are read in place of the file: the journal as a writer is to leave it.
    pub(super) octets: Option<&'a [u8]>,
}

/// What a step hands back: the value that the next step takes, or the end of the zone.
#[expect(
    clippy::large_enum_variant,
    reason = "`Done` carries the `OneReplay` that `replay_one` hands back at once, so a box would add \
              an allocation at each end, and the result of `replay_one` is as large"
)]
pub(super) enum Step<T> {
    Next(T),
    Done(OneReplay),
}

/// The ledger and the journals of a zone with an anchor, as `chain_of_zone` gives them.
pub(super) type Anchored = Option<(Chain, Vec<state::ZoneJournal>)>;

/// Without the chain, the rules read the journal without its anchor, and a stop they give is no
/// stop for the journal that the ledger would give.
pub(super) fn journal_stop(chain_unread: bool, reason: String) -> Stop {
    if chain_unread {
        Stop::Failed(reason)
    } else {
        Stop::Journal(reason)
    }
}

/// What the first reading says of the file: whether it holds a journal of the zone, is missing,
/// or holds a header cut short.
pub(super) fn file_reading(
    header: Option<&Outline>,
    missing: bool,
    short: bool,
) -> Option<FileReading<'_>> {
    match (header, missing, short) {
        (Some(reading), _, _) => Some(FileReading::Holds {
            header: &reading.header,
            end: reading.sequence(),
        }),
        (None, true, _) => Some(FileReading::Missing),
        (None, false, true) => Some(FileReading::HeaderCutShort),
        (None, false, false) => None,
    }
}

/// The base and the base checksum that the ledger records for the current journal, which the
/// file must agree with by the rule of the header base, and whether the ledger records that
/// journal in place.
pub(super) fn current_of(
    anchored: Option<&(Chain, Vec<state::ZoneJournal>)>,
) -> (Option<(u64, [u8; 32])>, bool) {
    let current_row = anchored.and_then(|(chain, journals)| {
        journals
            .iter()
            .find(|journal| journal.journal == chain.current())
            .map(|journal| (journal.row.base, journal.row.base_checksum))
    });
    let current_in_place = anchored.is_some_and(|(chain, journals)| {
        journals
            .iter()
            .any(|journal| journal.journal == chain.current() && journal.row.in_place)
    });
    (current_row, current_in_place)
}

/// A torn append, cut once the whole frames before it replayed.
pub(super) fn torn_cut(
    tail: Tail,
    journal: &mut Option<Journal>,
) -> Result<Option<&'static str>, Stop> {
    let cut = match (tail, journal) {
        (Tail::Short, Some(journal)) => {
            super::super::hooks::updates::start_cut_fails()?;
            journal
                .cut()
                .map_err(|error| Stop::Failed(error.to_string()))?;
            Some("a torn append, cut")
        }
        _ => None,
    };
    Ok(cut)
}

/// The stop of a zone whose journal stands at a place that is not read, such as a named pipe or a
/// link, in the words of the place and its way out, as [`journal_stop`] gives it where
/// `chain_unread` says whether the chain could not be read.
///
/// A read that did not work proves nothing of the journal, and a later one can work. What stands at
/// the place in its stead is proven. Each kind is named here, so a new one gets its side.
pub(super) fn place_stop(unread: &Unread, chain_unread: bool) -> Stop {
    let reason = format!("{unread}. {}", unread.way_out());
    match unread {
        Unread::Changed(_) | Unread::NoRoom { .. } | Unread::Io { .. } => {
            unread_stop(chain_unread, reason)
        }
        Unread::Link(_)
        | Unread::NotRegular(_)
        | Unread::DirectoryLink(_)
        | Unread::NotDirectory(_) => journal_stop(chain_unread, reason),
    }
}

/// The stop for a read of the journal that did not work. It proves nothing of the journal.
fn unread_stop(chain_unread: bool, reason: String) -> Stop {
    match chain_unread {
        true => Stop::Failed(reason),
        false => Stop::Unread(reason),
    }
}

impl<'a> OneZone<'a> {
    /// The octets of the journal, read through held directories with no link followed and only
    /// where it is a regular file, so nothing at its place makes the reading wait. `None` where
    /// nothing stands there.
    fn held_read(&self) -> Result<Option<Vec<u8>>, Unread> {
        if let Some(octets) = self.octets {
            return Ok(Some(octets.to_vec()));
        }
        super::super::hooks::updates::journal_read_fails(self.path)?;
        zone_store::journal::held::read_in(self.zones_dir, self.id)
    }

    /// Whether the file of the journal is not there.
    pub(super) fn missing(&self) -> bool {
        self.octets.is_none()
            && std::fs::symlink_metadata(self.path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    }

    /// A link to nothing in place of the zones or of the zone can come back with the journal on
    /// it, as the recovery reads it. Such a file does not read, and is no missing file.
    pub(super) fn no_link_to_nothing(&self, missing: bool) -> Result<(), Stop> {
        let &Self {
            zones_dir,
            directory,
            ..
        } = self;
        let dangling = |at: &std::path::Path| {
            std::fs::symlink_metadata(at).is_ok() && std::fs::metadata(at).is_err()
        };
        if missing && (dangling(zones_dir) || dangling(directory)) {
            return Err(Stop::Journal(
                "the journal is behind a link to nothing".to_string(),
            ));
        }
        Ok(())
    }

    /// The first reading of the file: its outline where it holds a journal of the zone that is
    /// not damaged, and whether its header is cut short. A thaw that the revision commits and
    /// the journal does not hold yet ends the zone here.
    pub(super) fn first_reading(
        &self,
        missing: bool,
    ) -> Result<Step<(Option<Outline>, bool)>, Stop> {
        let &Self {
            id,
            marks,
            thaw,
            reader,
            ..
        } = self;
        // The reading of a lost journal, where the zone has an anchor. A zone with no anchor keeps
        // the rules below. A file that does not read (damaged, or of another zone) is no reading
        // here, and the rules below stop the zone with its own reason. A place that is not read,
        // such as a named pipe or a link, stops the zone here with its words, and is never waited
        // on. So does a link at the folder of the zone or at `zones` where no journal is behind it,
        // which the look by the path reads as a missing journal: the writer follows no such link.
        let bytes = match (missing, self.held_read()) {
            // A read that fails is no reading either, and the rules below give its reason.
            (_, Err(Unread::Io { .. })) => None,
            // The chain is not read yet, and the place stops the zone whatever it says.
            (_, Err(unread)) => return Err(place_stop(&unread, false)),
            (true, Ok(_)) => None,
            (false, Ok(bytes)) => bytes,
        };
        let header = bytes
            .as_deref()
            .and_then(|bytes| zone::journal::outline(bytes).ok())
            .filter(|reading| reading.header.zone == *id)
            .filter(|reading| !matches!(reading.end, zone::journal::End::Damaged { .. }));
        // A thaw that the revision commits and the journal does not hold yet: the flip of the
        // thaw comes before its append. The check of the generation of the
        // thaw reads the zone thawed at its files, before the marks and the lost reading, which
        // would read the mark of the thaw as a transaction that the journal lost. The start
        // appends the thaw before it replays, so a start that still finds it missing could not
        // append it, and stops the zone. A torn frame after the freeze is the torn append of the
        // thaw, which the start cuts before it appends.
        if let (Some(thaw), Some(marks), Some(reading)) = (thaw, marks, header.as_ref())
            && thaw_pending(reading, marks, thaw)
            && !*self
                .manager
                .try_knows_past(reading.header.id.octets(), thaw.sequence.saturating_sub(1))
                .as_ref()
                .unwrap_or(&true)
        {
            return match reader {
                ReadFor::Generation => Ok(Step::Done(OneReplay {
                    repair: Some("appends the thaw that its revision commits"),
                    ..OneReplay::default()
                })),
                ReadFor::Start | ReadFor::Proof | ReadFor::Target => Err(Stop::thaw_not_appended()),
            };
        }
        let short = bytes.as_deref().is_some_and(|bytes| {
            matches!(Header::read(bytes), Err(zone::journal::HeaderError::Short))
        });
        // The octets of this first reading are no longer needed: the replay below reads the file
        // again, so the start holds one copy of it at a time.
        drop(bytes);
        Ok(Step::Next((header, short)))
    }

    /// The chain of the zone from the ledger, and whether the ledger could not give it. A ledger
    /// that cannot be read ends the zone where its file says enough.
    pub(super) fn anchored(
        &self,
        header: Option<&Header>,
        file: Option<FileReading<'_>>,
    ) -> Result<Step<(Anchored, bool)>, Stop> {
        let &Self {
            id,
            directory,
            marks,
            listed,
            revision,
            ..
        } = self;
        let mut chain_unread = false;
        let revision = Revision::new(revision);
        let read = super::super::hooks::updates::chain_read_fails(self.reader).and_then(|()| {
            self.manager
                .chain_of_zone(id, revision, marks, listed, header)
        });
        let anchored = match read {
            Ok(anchored) => anchored,
            // The marks alone do not say whether another journal took the place of this one, and a
            // writer goes by the answer.
            Err(error) if self.reader == ReadFor::Target => {
                return Err(Stop::Failed(format!(
                    "the ledger cannot give the chain of the zone: {error}"
                )));
            }
            Err(error) => {
                // A missing file with no ledger stops a zone that had a journal. Any
                // other zone with a missing file serves its files and takes no update until a
                // start that can read the ledger, so no update makes a journal over one that only
                // the ledger knows.
                let had_one = marks.is_some()
                    || listed
                    || self.manager.head(id).is_some()
                    || std::fs::symlink_metadata(directory).is_ok();
                if let Some(reason) = file.and_then(|file| lost_without_ledger(file, had_one)) {
                    return Err(Stop::Failed(format!("the journal is lost: {reason}")));
                }
                if file == Some(FileReading::Missing) {
                    return Ok(Step::Done(OneReplay::at_files(AtFilesReason::LedgerUnread)));
                }
                // A header cut short is moved aside only where the ledger can say that its journal
                // is not in place.
                if file == Some(FileReading::HeaderCutShort) {
                    return Err(Stop::Failed(format!(
                        "the header of the journal is cut short, and the ledger cannot say \
                         whether the journal is in place: {error}"
                    )));
                }
                tracing::warn!(target: TARGET, zone = %id, %error, "the ledger cannot give the chain of the zone");
                chain_unread = true;
                None
            }
        };
        Ok(Step::Next((anchored, chain_unread)))
    }

    /// With an anchor and a file, the lost reading of the journal, and a header cut short.
    pub(super) fn lost_or_cut_short(
        &self,
        anchored: Option<&(Chain, Vec<state::ZoneJournal>)>,
        file: Option<FileReading<'_>>,
        chain_unread: bool,
    ) -> Result<Option<OneReplay>, Stop> {
        let &Self {
            id,
            marks,
            listed,
            reader,
            ..
        } = self;
        if let (Some((chain, journals)), Some(file)) = (anchored, file) {
            let pairs = self
                .manager
                .known_pairs(id, chain, journals, marks)
                .map_err(|error| {
                    Stop::Failed(format!(
                        "the ledger cannot say where the journal ends: {error}"
                    ))
                })?;
            let current = chain.current();
            let in_place = journals
                .iter()
                .any(|journal| journal.journal == current && journal.row.in_place);
            let waiting = self.manager.try_waiting_names(id);
            if let Err(error) = &waiting {
                tracing::warn!(target: TARGET, zone = %id, %error, "the ledger cannot say which commands wait");
            }
            let known = Known {
                in_place,
                waiting: *waiting.as_ref().unwrap_or(&true),
            };
            if let Some(reason) = lost(chain, file, pairs, known) {
                // A ledger that cannot say whether a command waits reads as one that does.
                let unread = reason == Lost::MissingAndWaitedFor && waiting.is_err();
                let reason = format!("the journal is lost: {reason}");
                return Err(if unread {
                    Stop::Failed(reason)
                } else {
                    journal_stop(chain_unread, reason)
                });
            }
            // A header cut short of the current journal in place does not read. Not in place, it
            // is a create that did not finish, and it is moved aside whatever the marks.
            if file == FileReading::HeaderCutShort {
                if in_place {
                    return Err(journal_stop(
                        chain_unread,
                        "the header of the journal is cut short, and the ledger records the \
                         journal in place"
                            .to_string(),
                    ));
                }
                if reader == ReadFor::Start {
                    move_aside(self.zones_dir, id, Name::Journal, "torn").map_err(|error| {
                        Stop::Failed(format!("a header cut short cannot be moved aside: {error}"))
                    })?;
                }
                // The journal was never in place, so it took no append. A zone that the revision
                // marks or lists now has a missing journal that is not lost, so it serves its files
                // and the next update makes the journal again, as at the next start. Any other
                // zone takes a first journal at the next update, as `bound` reads it.
                if reader == ReadFor::Start {
                    tracing::warn!(
                        target: TARGET,
                        zone = %id,
                        "a header cut short of a journal not in place, moved aside"
                    );
                }
                return Ok(Some(OneReplay {
                    cut: (reader == ReadFor::Start).then_some("a header cut short, moved aside"),
                    repair: (reader != ReadFor::Start)
                        .then_some("moves aside a journal header cut short"),
                    at_files: (marks.is_some() || listed).then_some(AtFilesReason::JournalMissing),
                    gone: marks.is_some() || listed,
                    ..OneReplay::default()
                }));
            }
        }
        Ok(None)
    }

    /// A missing journal that the rules above did not stop the zone for.
    pub(super) fn missing_journal(
        &self,
        chain: Option<&Chain>,
        current_in_place: bool,
    ) -> OneReplay {
        let &Self {
            id, marks, listed, ..
        } = self;
        // A missing journal of a zone with an anchor that is not lost: the files hold every
        // known transaction, and the next update makes the journal again as a remake.
        // A marked zone has an anchor, and the lost reading above found it not
        // lost. A journal never in place took no append, and the next update of a zone that is
        // neither marked nor listed makes a first journal.
        if chain.is_some() && (current_in_place || marks.is_some() || listed) {
            return OneReplay::gone(AtFilesReason::JournalMissing);
        }
        if listed {
            return OneReplay::gone(AtFilesReason::MissingUnmarked);
        }
        // A zone that nothing places against a journal, whose journal the ledger records in
        // place all the same, had one: a zone made again over the journal of its id, which
        // went. A freeze in it can be lost.
        OneReplay {
            gone: self.manager.had_journal(id),
            ..OneReplay::default()
        }
    }

    /// A listed zone with no anchor: its journal read, not opened.
    pub(super) fn listed_unanchored(&self, chain_unread: bool) -> Result<OneReplay, Stop> {
        let &Self { id, .. } = self;
        // A listed zone is read, not opened, so nothing is written or cut. Its journal stops the
        // zone where it does not read, belongs to another zone, is damaged, or where the ledger or
        // a head knows a transaction past its end or the ledger cannot say. Otherwise nothing
        // places the files against the journal, and the zone serves them and takes no update.
        // Review found a listed journal that the ledger knew to be short of answered
        // updates served as the files.
        let bytes = match self.held_read() {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                return Err(journal_stop(
                    chain_unread,
                    "the journal cannot be read: it is not there".to_string(),
                ));
            }
            Err(Unread::Io { source, .. }) => {
                let reason = format!("the journal cannot be read: {source}");
                return Err(unread_stop(chain_unread, reason));
            }
            Err(unread) => return Err(place_stop(&unread, chain_unread)),
        };
        let reading = zone::journal::outline(&bytes).map_err(|error| {
            journal_stop(
                chain_unread,
                format!("the header of the journal does not read: {error}"),
            )
        })?;
        if reading.header.zone != *id {
            return Err(journal_stop(
                chain_unread,
                "the journal belongs to another zone".to_string(),
            ));
        }
        // The base of the file against the base of the ledger, as the recovery reads it.
        // Review found a listed zone served here where the recovery stopped it.
        if let Some(reason) = self.manager.base_without_anchor(&reading.header)? {
            return Err(journal_stop(chain_unread, reason));
        }
        let last = reading.sequence();
        if let zone::journal::End::Damaged { .. } = reading.end {
            return Err(journal_stop(
                chain_unread,
                format!("the journal is damaged after transaction {last}"),
            ));
        }
        let frozen = frozen_of(&reading).map_err(|reason| journal_stop(chain_unread, reason))?;
        let past = self
            .manager
            .try_knows_past(reading.header.id.octets(), last);
        if *past.as_ref().unwrap_or(&true) {
            return Err(Stop::of_reading(
                id,
                chain_unread,
                &past,
                "the revision lists the zone as unmarked, and either its journal ends short of \
                 a transaction that the ledger or this process knows, or the ledger cannot say \
                 where the journal ends",
            ));
        }
        Ok(OneReplay {
            frozen,
            journal: Some(reading.header.id.octets()),
            ..OneReplay::at_files(AtFilesReason::Unmarked)
        })
    }

    /// The journal opened as the start opens it, or read as the check of a generation reads it,
    /// with a damaged tail refused.
    pub(super) fn opened(&self, chain_unread: bool) -> Result<Step<Opened>, Stop> {
        let &Self {
            zones_dir,
            id,
            marks,
            reader,
            ..
        } = self;
        // The start opens the journal for its appends. The check of a generation opens it as the
        // start does, and writes nothing.
        let opened = match (reader, self.octets) {
            (_, Some(octets)) => decoded(octets, self.path, id),
            (ReadFor::Start | ReadFor::Proof, None) => {
                Journal::open_decoded(zones_dir, id).map(|(journal, decoded)| {
                    ((journal.sequence(), journal.tail()), decoded, Some(journal))
                })
            }
            (ReadFor::Generation | ReadFor::Target, None) => read_without_writes(zones_dir, id),
        };
        let ((last, tail), decoded, journal) = match opened {
            Ok(opened) => opened,
            // A header cut short where nothing names the journal is taken as a create that the
            // last run did not finish: the header is synced before any append. Another cause can
            // leave the same file, so its octets are kept.
            Err(zone_store::journal::JournalFileError::Header {
                source: zone::journal::HeaderError::Short,
                ..
            }) if marks.is_none() => {
                // The start moves it aside rather than deleting it, so a journal that something
                // else cut short leaves its octets for a person to read. The check of a
                // generation leaves it for the next start.
                if reader == ReadFor::Start {
                    move_aside(self.zones_dir, id, Name::Journal, "torn").map_err(|error| {
                        Stop::Failed(format!("a header cut short cannot be moved aside: {error}"))
                    })?;
                }
                return Ok(Step::Done(OneReplay {
                    cut: (reader == ReadFor::Start).then_some("a header cut short, moved aside"),
                    repair: (reader != ReadFor::Start)
                        .then_some("moves aside a journal header cut short"),
                    ..OneReplay::default()
                }));
            }
            // A file that cannot be opened for its appends, or a directory that cannot be synced,
            // says nothing of the journal.
            Err(error @ zone_store::journal::JournalFileError::Io { .. }) => {
                return Err(Stop::Failed(error.to_string()));
            }
            Err(zone_store::journal::JournalFileError::Place { unread }) => {
                return Err(place_stop(&unread, chain_unread));
            }
            Err(error) => return Err(journal_stop(chain_unread, error.to_string())),
        };
        // Damage first, before the marks, the ledger and the end, so the reason names it: a damaged
        // frame also cuts the reading short of the marks. Review found damage reported as a journal
        // that does not hold its marks.
        if let Tail::Damaged | Tail::Unknown = tail {
            return Err(journal_stop(
                chain_unread,
                format!("the journal is damaged after transaction {last}: {tail}"),
            ));
        }
        Ok(Step::Next(((last, tail), decoded, journal)))
    }

    /// The freeze that stands, and the base of the file against the chain, the ledger and the
    /// marks. Gives the freeze and the id of the journal.
    pub(super) fn checked(
        &self,
        reading: &Outline,
        chain: Option<&Chain>,
        current_row: Option<(u64, [u8; 32])>,
        chain_unread: bool,
    ) -> Result<(Option<zone::journal::Frozen>, [u8; 16]), Stop> {
        let &Self { marks, .. } = self;
        // The marks in the order that a writer makes them, and the freeze that stands. Every
        // reader holds the same rule, so the check of a generation stops the zone as the start
        // does. The outline came in the same pass as the records that the replay takes.
        let frozen = frozen_of(reading).map_err(|reason| journal_stop(chain_unread, reason))?;
        let journal_id = reading.header.id.octets();
        // With an anchor, a mark whose pair counts must be held, and a mark whose pair does not
        // count is no reason for a stop. The replay starts at the floor.
        if let Some(chain) = chain {
            // The file is the current journal that the chain names, read again here.
            if journal_id != chain.current() {
                return Err(unread_stop(
                    chain_unread,
                    "the file changed while the start read it, and holds another journal"
                        .to_string(),
                ));
            }
            // The base of the file against the base of the ledger, the marks and the floor, by
            // the rule that the recovery reads too.
            if let Some(reason) = unheld_by_file(
                chain,
                current_row,
                &reading.header,
                marks,
                frame_in(&reading.frames),
            ) {
                return Err(journal_stop(chain_unread, reason));
            }
        } else if let Some(reason) = self.manager.base_without_anchor(&reading.header)? {
            return Err(journal_stop(chain_unread, reason));
        }
        Ok((frozen, journal_id))
    }

    /// The sequence that the replay starts after. A journal that nothing places against the files
    /// ends the zone at its files.
    pub(super) fn base(
        &self,
        reading: &Outline,
        chain: Option<&Chain>,
        journal_id: [u8; 16],
        last: u64,
        frozen: Option<zone::journal::Frozen>,
        chain_unread: bool,
    ) -> Result<Step<u64>, Stop> {
        let &Self {
            id,
            marks,
            revision,
            ..
        } = self;
        let header_base = crate::generation::JournalMark {
            journal: journal_id,
            sequence: reading.header.base,
            checksum: reading.header.base_checksum,
        };
        // A mark is in this journal where it is the header's base, or a whole transaction of it
        // with the same checksum.
        let holds = |mark: &crate::generation::JournalMark| {
            mark.journal == journal_id
                && (*mark == header_base
                    || reading.frames.iter().any(|frame| {
                        frame.sequence == mark.sequence && frame.checksum == mark.checksum
                    }))
        };
        let base = match (marks, chain) {
            (_, Some(chain)) => chain.floor().sequence,
            (Some(marks), None) if !(holds(&marks.base) && holds(&marks.head)) => {
                return Err(journal_stop(
                    chain_unread,
                    "the journal does not hold the marks of the revision".to_string(),
                ));
            }
            (Some(marks), None) => marks.base.sequence,
            (None, None) if reading.frames.is_empty() => reading.header.base,
            // History past the header that no revision marked was written onto these files only
            // where the journal was made while this revision was served. Otherwise
            // nothing places the files against the journal, and the zone serves them.
            (None, None) => match self.manager.control.first_revision(journal_id) {
                Ok(Some(first)) if first == revision => reading.header.base,
                // The ledger or a head of this process knows a transaction past the end of the
                // journal, which the files can lack, or the ledger cannot say.
                Ok(_) => {
                    let past = self.manager.try_knows_past(journal_id, last);
                    if *past.as_ref().unwrap_or(&true) {
                        return Err(Stop::of_reading(
                            id,
                            chain_unread,
                            &past,
                            "the ledger cannot say where the journal ends, or the ledger or this \
                             process knows a transaction past its end",
                        ));
                    }
                    return Ok(Step::Done(OneReplay {
                        frozen,
                        journal: Some(journal_id),
                        ..OneReplay::at_files(AtFilesReason::NotMadeWhileServed)
                    }));
                }
                Err(error) => {
                    tracing::warn!(target: TARGET, zone = %id, %error, "the ledger cannot give a first revision");
                    return Err(Stop::Failed(
                        "the ledger cannot say whether the journal was made while this \
                         revision was served"
                            .to_string(),
                    ));
                }
            },
        };
        Ok(Step::Next(base))
    }

    /// Whether the ledger or a head of this process knows a transaction past the end of the
    /// journal, or the ledger cannot say: then the zone stops.
    pub(super) fn not_past(
        &self,
        journal_id: [u8; 16],
        last: u64,
        chain_unread: bool,
    ) -> Result<(), Stop> {
        let past = self.manager.try_knows_past(journal_id, last);
        if *past.as_ref().unwrap_or(&true) {
            return Err(Stop::of_reading(
                self.id,
                chain_unread,
                &past,
                "the ledger cannot say where the journal ends, or the ledger or this process \
                 knows a transaction past its end",
            ));
        }
        Ok(())
    }

    /// The whole run past the base, folded, with the zone built once (`Zone::replay_all`), and
    /// the count of the transactions that it took.
    pub(super) fn replayed(
        &self,
        decoded: &zone::journal::Decoded,
        base: u64,
        last: u64,
        chain_unread: bool,
    ) -> Result<(zone::Zone, usize), Stop> {
        let &Self {
            served, id, reader, ..
        } = self;
        let reading = decoded.outline();
        let past: Vec<&Transaction> = decoded
            .frames()
            .filter(|(frame, _)| frame.sequence > base)
            .map(|(_, transaction)| transaction)
            .collect();
        let count = past.len();
        // A generation takes a new head only where the file holds what the head of this process
        // says: the journal, its end and its history. Otherwise it would serve octets that this
        // process never wrote under a head that names them, and nothing would tell them apart after
        // it. Review found a frame written again with a valid checksum served so after a prune.
        if reader == ReadFor::Generation
            && count > 0
            && let Some(reason) = self.manager.differs_from_head(id, reading, last)
        {
            return Err(Stop::Differs(reason));
        }
        let zone = served
            .replay_all(past.iter().copied())
            .map_err(|error| Stop::of_replay(&error, chain_unread))?;
        Ok((zone, count))
    }

    /// The header of a file that a prune raised above the ledger, at a start.
    pub(super) fn raised(
        &self,
        current_row: Option<(u64, [u8; 32])>,
        reading: &Outline,
    ) -> Option<Header> {
        // A file that a prune raised above the ledger holds its floor and its marks, which the
        // checks above read. The start records its base only once the zone runs, after the checks
        // of the set and across the files and the publish, so a zone that stops keeps the base of
        // the ledger for the cut. Review found the base taken before a check that stopped the zone,
        // twice.
        (self.reader == ReadFor::Start
            && current_row.is_some_and(|row| {
                base_pair(row, (reading.header.base, reading.header.base_checksum))
                    == BasePair::Higher
            }))
        .then(|| reading.header.clone())
    }

    /// The zone replayed and its new head, where the replay took a transaction.
    pub(super) fn with_head(
        &self,
        zone: zone::Zone,
        count: usize,
        reading: &Outline,
        journal_id: [u8; 16],
        last: u64,
    ) -> Option<(zone::Zone, Head)> {
        (count > 0).then(|| {
            let head = Head::At {
                place: JournalPlace {
                    journal: journal_id,
                    sequence: last,
                },
                history: history_of(reading),
                revision: self.revision,
                header_base: reading.header.base,
            };
            (zone, head)
        })
    }
}

impl super::OneReplay {
    /// The zone after the replay with its head, where a transaction past the base was replayed.
    pub(in crate::command) fn into_headed(self) -> Option<(zone::Zone, Head)> {
        self.replayed
    }
}

/// A journal as `replay_one` reads it: the last sequence and what follows it, and the decoded
/// reading, every record with the outline. The journal opened for its appends comes with them
/// where the reader opened one.
pub(super) type Opened = ((u64, Tail), zone::journal::Decoded, Option<Journal>);

/// The journal of zone `id` under `zones_dir` as `Journal::open_decoded` reads it, every record
/// with the outline, for the replay of a generation. It opens the file for
/// writing and each directory that the start syncs, as the start does, through held directories
/// with no link followed and only where it is a regular file. It writes and syncs
/// nothing. So it gives no failed write or sync of the start. Those are the cut of a torn append,
/// a move aside, and the sync of a directory. No journal comes back.
fn read_without_writes(
    zones_dir: &std::path::Path,
    id: &ZoneId,
) -> Result<Opened, zone_store::journal::JournalFileError> {
    let directory = zones_dir.join(id.as_str());
    let path = &directory.join(FILE);
    use zone_store::journal::JournalFileError;
    // Opened for writing, as the start opens it, so a file that the start cannot append to fails
    // here too, and so does a place that the start refuses. Nothing is written, and no directory
    // is synced.
    let (_, bytes) = zone_store::journal::open_held(zones_dir, id)?;
    let state = match zones_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    };
    for opened in [directory.as_path(), zones_dir, state] {
        held::open_directory(opened).map_err(|source| JournalFileError::Io {
            path: opened.to_path_buf(),
            doing: "open the directory",
            source,
        })?;
    }
    decoded(&bytes, path, id)
}

/// The octets `bytes` as the journal of zone `id`, whose place is `path`, every record with the
/// outline.
fn decoded(
    bytes: &[u8],
    path: &Path,
    id: &ZoneId,
) -> Result<Opened, zone_store::journal::JournalFileError> {
    use zone_store::journal::JournalFileError;
    let decoded = zone::journal::decode(bytes).map_err(|source| JournalFileError::Header {
        path: path.to_path_buf(),
        source,
    })?;
    let reading = decoded.outline();
    if reading.header.zone != *id {
        return Err(JournalFileError::OtherZone {
            path: path.to_path_buf(),
            expected: id.clone(),
            found: reading.header.zone.clone(),
        });
    }
    let tail = match reading.end {
        zone::journal::End::Whole => Tail::None,
        zone::journal::End::Short { .. } => Tail::Short,
        zone::journal::End::Damaged { .. } => Tail::Damaged,
    };
    let last = reading.sequence();
    Ok(((last, tail), decoded, None))
}
