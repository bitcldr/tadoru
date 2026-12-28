//! What a start proves of the journal of each zone that it can serve only signed.
//!
//! Such a zone is served from a file that names the frame it was signed for. So the start must know
//! whether that frame is on the disk or is not there. A read alone says what the cache holds. The
//! start takes back what can follow the last whole transaction, on the descriptor that it read, and
//! only then a frame counts, or counts as absent.

use std::collections::{BTreeMap, HashSet};

use state::JournalPlace;
use zone::journal::Outline;
use zone::signed_file::Change;
use zone::{ContentDigest, ZoneId};
use zone_store::journal::{Journal, JournalFileError, Tail};

use super::{AtFilesReason, OneReplay, Replayed, Scan, Stop};
use crate::command::ConfigManager;
use crate::command::signing::guard::StartBars;

/// The last whole transaction of a journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct Frame {
    pub sequence: u64,
    pub checksum: [u8; 32],
    /// The digest of the command, 16 octets.
    pub command: [u8; 16],
}

/// Where the whole transactions of a journal end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct JournalEnd {
    /// The sequence of the last one, or the base of the header where there is none.
    pub sequence: u64,
    /// The last one. `None` where there is none, or where it is not known.
    pub last: Option<Frame>,
}

impl JournalEnd {
    pub(super) fn of(reading: &Outline) -> Self {
        Self {
            sequence: reading.sequence(),
            last: reading.frames.last().map(|frame| Frame {
                sequence: frame.sequence,
                checksum: frame.checksum,
                command: frame.command,
            }),
        }
    }
}

impl Frame {
    /// The frame that `change` names, with the id of its journal, where a frame made the version.
    pub(in crate::command) fn of(change: &Change) -> Option<([u8; 16], Self)> {
        match change {
            Change::Journal {
                journal,
                sequence,
                checksum,
                command,
            } => Some((
                journal.octets(),
                Self {
                    sequence: *sequence,
                    checksum: *checksum,
                    command: *command,
                },
            )),
            _ => None,
        }
    }
}

/// The source of a zone that a start can serve only signed, by the zone of the set as the replay
/// left it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum Source {
    /// The journal was read to its end, and nothing after `end` is on the disk. The zone holds every
    /// transaction up to it. An earlier transaction whose own sync failed can be in the cache alone.
    Accepted {
        journal: [u8; 16],
        end: JournalEnd,
        source: ContentDigest,
    },
    /// The zone has no journal: neither the ledger nor the generation knows one, or it is gone and
    /// nothing knows a transaction that the files lack.
    NoJournal { source: ContentDigest },
    /// Nothing is proven: the zone is stopped, or it serves its files beside a journal.
    Unknown,
}

impl Source {
    /// Whether the journal of `place` ends for certain right before `place`, so no frame is there.
    pub(in crate::command) fn ends_before(&self, place: JournalPlace) -> bool {
        matches!(self, Self::Accepted { journal, end, .. }
            if *journal == place.journal && end.sequence.checked_add(1) == Some(place.sequence))
    }
}

/// What the reading of one journal proves, before the set of the zones is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Proof {
    Journal([u8; 16], JournalEnd),
    NoJournal,
    Unknown,
}

/// Take back what can follow the last whole transaction of `journal`.
fn retract(journal: &mut Journal) -> Result<(), JournalFileError> {
    let before = journal.before();
    journal.retract(&before)
}

impl OneReplay {
    /// Prove what the start read of the journal of the zone, on the descriptor that it read.
    ///
    /// # Errors
    ///
    /// [`Stop::Failed`] where the disk does not take it. Only another start reads the journal again,
    /// so the zone stops.
    pub(super) fn proven(&mut self, manager: &ConfigManager, zone: &ZoneId) -> Result<Proof, Stop> {
        // The files of the zone have each transaction that something knows, so they are the source.
        // The next update makes the journal again.
        if matches!(self.at_files, Some(AtFilesReason::JournalMissing))
            && !manager.waiting_names(zone)
        {
            return Ok(Proof::NoJournal);
        }
        // A reading that leaves the zone at its files places nothing against the journal.
        if self.at_files.is_some() || self.gone || self.repair.is_some() {
            return Ok(Proof::Unknown);
        }
        match (self.held.take(), self.journal) {
            (Some((mut journal, end)), Some(id)) => {
                retract(&mut journal).map_err(|error| {
                    Stop::Failed(format!(
                        "the server could not confirm at the start what the disk keeps of the \
                         journal of this zone: {error}. The zone is stopped. Make sure that the \
                         disk is healthy, then restart the server."
                    ))
                })?;
                Ok(Proof::Journal(id, end))
            }
            // The ledger can know a journal that did not take its place yet.
            (None, None) if !manager.ledger_knows(zone) => Ok(Proof::NoJournal),
            _ => Ok(Proof::Unknown),
        }
    }
}

/// The source of each zone of `proofs`, from `zones`, the set that the replay gives. A zone that is
/// stopped there proves nothing. One that only waits for its signature is no such zone.
pub(super) fn sources(
    proofs: Vec<(ZoneId, Proof)>,
    zones: &zone::Zones,
) -> BTreeMap<ZoneId, Source> {
    let known = |id: &ZoneId, proof| {
        let zone = zones
            .iter()
            .find(|zone| zone.id() == id && zone.explicit_stop().is_none())?;
        match proof {
            Proof::Journal(journal, end) => Some(Source::Accepted {
                journal,
                end,
                source: zone.source_digest(),
            }),
            Proof::NoJournal => Some(Source::NoJournal {
                source: zone.source_digest(),
            }),
            Proof::Unknown => None,
        }
    };
    proofs
        .into_iter()
        .map(|(id, proof)| {
            let source = known(&id, proof).unwrap_or(Source::Unknown);
            (id, source)
        })
        .collect()
}

/// The proof that no journal of a barred zone holds a command that waits. The start ends no such
/// command without it: a frame whose sync failed can be on the disk and not in the cache, and a
/// power cut then brings it back after the answer that nothing was written. Each journal is taken
/// back once.
pub(in crate::command) struct Absence<'a> {
    manager: &'a ConfigManager,
    bars: &'a StartBars<'a>,
    /// The digests of the commands that wait.
    wanted: &'a HashSet<[u8; 16]>,
    /// The commands of `wanted` that each journal holds, or why its disk does not say it.
    tried: BTreeMap<String, Result<HashSet<[u8; 16]>, String>>,
}

impl<'a> Absence<'a> {
    pub(in crate::command) fn new(
        manager: &'a ConfigManager,
        bars: &'a StartBars<'a>,
        wanted: &'a HashSet<[u8; 16]>,
    ) -> Self {
        Self {
            manager,
            bars,
            wanted,
            tried: BTreeMap::new(),
        }
    }

    /// Prove that the journal of no barred zone of `zones`, or of no barred zone where `zones` is
    /// empty, holds the command with `digest`. `scan` found no place of the command. A zone counts
    /// where the scan read its journal, or where the ledger knows a journal of it and the zone can
    /// come back ([`ConfigManager::can_come_back`]).
    ///
    /// # Errors
    ///
    /// The zone and why nothing is proven of it. The command then stays as it is.
    pub(in crate::command) fn of(
        &mut self,
        digest: &[u8; 16],
        zones: &[String],
        scan: &Scan,
    ) -> Result<(), String> {
        let named = match zones {
            [] => {
                let known = self.manager.control.zones_with_journals();
                let mut names = known.map_err(|error| {
                    format!("the ledger cannot list the zones of its journals: {error}")
                })?;
                names.extend(scan.journals.keys().cloned());
                names
            }
            zones => zones.to_vec(),
        };
        for name in named {
            let Ok(id) = ZoneId::new(&name) else {
                continue;
            };
            let Some(bar) = self.bars.bar(&id) else {
                continue;
            };
            let read = scan.journals.get(&name).copied();
            let tried =
                self.tried
                    .entry(name.clone())
                    .or_insert_with(|| match (read, bar.proves) {
                        (Some(_), false) => Err(String::from(
                            "the facts of the signing are lost, so its journal takes no write",
                        )),
                        (Some(read), true) => held_after(self.manager, &id, read, self.wanted),
                        (None, _) if !self.manager.ledger_knows(&id) => Ok(HashSet::new()),
                        // No start replays the journal of a zone that cannot come back, so its frame
                        // is never served, also where the file is there again.
                        (None, _) => match self.manager.can_come_back(&id) {
                            Ok(false) => Ok(HashSet::new()),
                            Ok(true) => Err(String::from(
                                "the ledger knows a journal of it, and none is in place",
                            )),
                            Err(error) => Err(format!(
                                "the ledger knows a journal of it, none is in place, and nothing \
                                 says whether the zone can come back: {error}"
                            )),
                        },
                    });
            match tried {
                Ok(held) if held.contains(digest) => {
                    return Err(format!("zone {name}: the journal changed after the scan"));
                }
                Ok(_) => {}
                Err(why) => return Err(format!("zone {name}: {why}")),
            }
        }
        Ok(())
    }
}

/// The commands of `wanted` that the journal of zone `id` holds, once nothing after its last whole
/// transaction is on the disk. `read` is the journal that the scan judged, with its last sequence.
/// Another journal, or another end, changes nothing and proves nothing, as a damaged frame.
fn held_after(
    manager: &ConfigManager,
    id: &ZoneId,
    read: JournalPlace,
    wanted: &HashSet<[u8; 16]>,
) -> Result<HashSet<[u8; 16]>, String> {
    let zones = manager.roots.state.path.join(crate::ZONES_DIR);
    let (mut journal, reading) = Journal::open(&zones, id).map_err(|error| error.to_string())?;
    if (reading.header.id.octets(), reading.sequence()) != (read.journal, read.sequence) {
        return Err(String::from("the journal changed after the scan"));
    }
    if !matches!(journal.tail(), Tail::None | Tail::Short) {
        return Err(journal.tail().to_string());
    }
    retract(&mut journal).map_err(|error| error.to_string())?;
    Ok(reading
        .frames
        .iter()
        .map(|frame| frame.command)
        .filter(|command| wanted.contains(command))
        .collect())
}

impl ConfigManager {
    /// Whether the ledger knows a journal of the zone `id`, in place or not. Where it does not read,
    /// it does.
    fn ledger_knows(&self, id: &ZoneId) -> bool {
        let journals = self.control.journals_of(id.as_str(), &[]);
        journals.map_or(true, |journals| {
            let own =
                |journal: &state::ZoneJournal| journal.row.zone.as_deref() == Some(id.as_str());
            journals.iter().any(own)
        })
    }
}

impl Replayed {
    /// Take `zones` as the sources that serve now, where the journal of the zone was proven. A zone
    /// that the start proved nothing of stays so.
    pub(in crate::command) fn serves_from(&mut self, zones: &[(ZoneId, ContentDigest)]) {
        for (id, now) in zones {
            if let Some(Source::Accepted { source, .. } | Source::NoJournal { source }) =
                self.sources.get_mut(id)
            {
                *source = *now;
            }
        }
    }

    /// Take `end` as the end of the journal of the zone `id`, which serves `source` with all of it.
    pub(in crate::command) fn ends_at(
        &mut self,
        id: &ZoneId,
        journal: [u8; 16],
        end: JournalEnd,
        source: ContentDigest,
    ) {
        let accepted = Source::Accepted {
            journal,
            end,
            source,
        };
        self.sources.insert(id.clone(), accepted);
    }

    /// What the end of a command or of a change of records reads of the zones that a start can serve
    /// only signed, or `None` where there is none.
    pub(super) fn of_signed(&self) -> Option<Self> {
        if self.sources.is_empty() {
            return None;
        }
        let is = |id: &ZoneId| self.sources.contains_key(id);
        let named = |zones: &[(ZoneId, String)]| {
            let zones = zones.iter().filter(|(id, _)| is(id));
            zones.cloned().collect()
        };
        Some(Self {
            torn: (self.torn.iter().filter(|(id, ..)| is(id)).cloned()).collect(),
            stopped: named(&self.stopped),
            by_signing: (self.by_signing.iter().filter(|id| is(id)).cloned()).collect(),
            at_files: named(&self.at_files),
            heads: (self.heads.iter().filter(|(id, _)| is(id)).cloned()).collect(),
            sources: self.sources.clone(),
            ..Self::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A proven journal says that no frame is at a place only where it ends right before that place.
    /// Breaks: a place further on, or one that the journal has, counts too. The journal is not
    /// compared.
    #[test]
    fn a_journal_ends_right_before_one_place() {
        let source = ContentDigest::new([3; 32]);
        let end = JournalEnd {
            sequence: 4,
            last: None,
        };
        let journal = [1; 16];
        let accepted = Source::Accepted {
            journal,
            end,
            source,
        };
        let at = |journal, sequence| JournalPlace { journal, sequence };
        for sequence in 3..=6 {
            let is_next = sequence == 5;
            assert_eq!(accepted.ends_before(at(journal, sequence)), is_next);
        }
        assert!(!accepted.ends_before(at([2; 16], 5)));
        for unproven in [Source::NoJournal { source }, Source::Unknown] {
            assert!(!unproven.ends_before(at(journal, 5)));
        }
    }
}
