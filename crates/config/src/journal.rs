//! The file of the journal of a zone, `STATE_ROOT/zones/<zone-id>/updates.jnl`
//! (`docs/09-authoritative-zones/05-dynamic-updates.md`, ADR-070).
//!
//! `zone::journal` writes and reads the bytes. This module owns the file for the command applier:
//! it creates it with its header, appends one transaction at a time and syncs it before it
//! returns, so an update is on the disk before the server answers it. It decides nothing about a
//! short or damaged tail. The start reads the ledger and the generations for that, and then cuts a
//! short tail or stops the zone.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use zone::ZoneId;
use zone::journal::{
    Decoded, End, Extent, Header, HeaderError, JournalError, JournalId, Outline, Transaction,
};

pub mod chain;
mod copy;
pub mod lost;
pub mod prune;
pub mod rewrite;

/// The name of the journal in the directory of its zone.
pub const FILE: &str = "updates.jnl";

/// How the header base of the file of a journal stands to the base that the ledger records for
/// that journal (ADR-151, point 5). A prune writes the file first and the ledger after it, so a
/// crash between the two leaves the file above the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BasePair {
    /// The same sequence with the same checksum.
    Same,
    /// The file is above the ledger: a prune raised it, and the ledger did not take it yet. It
    /// holds only where the file holds the floor and the marks that count, which the caller
    /// checks.
    Higher,
    /// The file is below the ledger, or holds the same sequence with another checksum. Neither
    /// base moves back, and one sequence has one checksum, so this is damage.
    Broken,
}

/// The one rule of point 5 of ADR-151 for the base `file` of the header of a journal against the
/// base `ledger` that the ledger records for it, each a sequence and its checksum. The start, the
/// recovery, the cut and the prune all read the two through it.
pub fn base_pair(ledger: (u64, [u8; 32]), file: (u64, [u8; 32])) -> BasePair {
    match file.0.cmp(&ledger.0) {
        std::cmp::Ordering::Less => BasePair::Broken,
        std::cmp::Ordering::Equal if file.1 == ledger.1 => BasePair::Same,
        std::cmp::Ordering::Equal => BasePair::Broken,
        std::cmp::Ordering::Greater => BasePair::Higher,
    }
}

/// A journal of the state root whose whole frames end in a freeze that stands ([`frozen_zones`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrozenJournal {
    /// Every frame reads.
    Whole(zone::journal::Frozen),
    /// A damaged frame follows the freeze, so the start stops the zone rather than serve it
    /// frozen.
    Damaged(zone::journal::Frozen),
}

/// How a restore takes a frozen journal of the state root
/// (`ConfigManager::frozen_at_restore`, `09-authoritative-zones/06-freeze-thaw.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrozenAtRestore {
    /// The running revision holds the zone and the journal reads frozen: the restore is refused
    /// until the zone is thawed.
    Held(zone::journal::Frozen),
    /// The running revision holds the zone as a stub, which no thaw takes, over a journal that
    /// reads frozen. A restore that changes the stub is refused for its trace of a journal
    /// ([`crate::command::StubAtRestore`]), and one that drops it or leaves it goes on, because
    /// the adoption of the restored revision holds no file of a stub for a freeze (ADR-332
    /// point 6).
    HeldStub(zone::journal::Frozen),
    /// The running revision holds no such zone, so no thaw takes it.
    Orphan(zone::journal::Frozen),
    /// A damaged frame follows the freeze, so the start stops the zone.
    Damaged(zone::journal::Frozen),
    /// A thaw of the running generation waits for the start to append it.
    Waiting(zone::journal::Frozen),
}

/// The zones under `zones/` of the state root `state_root` whose journal holds the zone and whose
/// whole frames end in a freeze that stands, sorted by zone. A journal that does not read, holds
/// another zone or holds its marks out of order says nothing. For a command that runs before a
/// manager can be trusted, such as a restore.
pub fn frozen_zones(state_root: &Path) -> Vec<(ZoneId, FrozenJournal)> {
    let Ok(entries) = std::fs::read_dir(state_root.join(crate::zones::DIR)) else {
        return Vec::new();
    };
    let mut frozen: Vec<(ZoneId, FrozenJournal)> = entries
        .flatten()
        .filter_map(|entry| {
            let id = ZoneId::new(entry.file_name().to_str()?).ok()?;
            let bytes = std::fs::read(entry.path().join(FILE)).ok()?;
            let reading = zone::journal::outline(&bytes).ok()?;
            if reading.header.zone != id {
                return None;
            }
            let Ok(zone::journal::Freezing::Frozen(freeze)) = reading.state() else {
                return None;
            };
            Some(match reading.end {
                End::Damaged { .. } => (id, FrozenJournal::Damaged(freeze)),
                _ => (id, FrozenJournal::Whole(freeze)),
            })
        })
        .collect();
    frozen.sort_by(|left, right| left.0.cmp(&right.0));
    frozen
}

/// A new random journal id, of 128 random bits, for the caller to put in a new header
/// (ADR-037). Two ids of one zone meet with a chance of one in 2^64 after 2^32 journals.
pub fn new_id() -> JournalId {
    JournalId::new(rand::random())
}

/// Where the files of a new generation come from, which decides what its marks can follow.
pub enum Lineage<'a> {
    /// No record of the generation before: where no generation is running, or a rollback whose
    /// running generation has a record that cannot be read. A journal that the new generation finds
    /// is left from a state it knows nothing about, and none is marked.
    Unknown,
    /// The files follow the running generation, `parent`, with the edits of one command.
    /// `unchanged` says whether the records of a zone and its apex match the parent's, so a
    /// journal made since the parent applies to them.
    /// `first_revision` gives the revision that was served when the applier made a journal, by its
    /// id, from the ledger, or `None` where the ledger does not hold it or cannot be read.
    /// `chain_of` gives what the ledger says of the journal of a zone under the parent: from the
    /// parent's marks of the zone, whether the parent lists it, and the header of its file. It
    /// gives `None` where the zone has no anchor, and the reason where the ledger cannot answer.
    Follow {
        parent: &'a crate::generation::ConfigGeneration,
        unchanged: &'a dyn Fn(&ZoneId) -> bool,
        first_revision: &'a dyn Fn([u8; 16]) -> Option<u64>,
        chain_of: &'a ChainOf<'a>,
    },
    /// The files of another generation, put back by a rollback or a restore. The marks of the
    /// running generation, `parent`, say nothing about them, and its lists still name the zones
    /// it knew. `chain_of` is that of `Lineage::Follow`, for a zone whose journal is lost under
    /// the parent.
    PutBack {
        parent: &'a crate::generation::ConfigGeneration,
        chain_of: &'a ChainOf<'a>,
    },
}

/// The reader of the chain of a zone under the parent, for `Lineage::Follow`.
pub type ChainOf<'a> = dyn Fn(
        &ZoneId,
        Option<&crate::generation::ZoneMarks>,
        bool,
        Option<&Header>,
    ) -> Result<Option<ChainReading>, String>
    + 'a;

/// What the ledger says of the journal of a zone under the parent: the chain (ADR-079), the pairs
/// that the ledger and this process know, and whether the current journal is in place and a
/// waiting command names the zone.
pub struct ChainReading {
    pub chain: chain::Chain,
    pub pairs: Vec<([u8; 16], u64)>,
    pub known: lost::Known,
}

/// The file of a zone as the chain reads it: the outline of the journal it holds, whole up to a
/// short last frame, of this zone and with no damage, or whether it is missing or its header is
/// cut short.
struct ChainFile {
    reading: Option<Outline>,
    missing: bool,
    short: bool,
}

impl ChainFile {
    fn read(zone: &ZoneId, path: &Path) -> Self {
        let read = std::fs::read(path);
        // A link to nothing in place of the journal, of the directory of the zone or of `zones/`
        // makes a file that does not read, not a missing one (ADR-079): the target can come back
        // with the journal.
        let dangling = |at: Option<&Path>| {
            at.is_some_and(|at| {
                std::fs::symlink_metadata(at).is_ok() && std::fs::metadata(at).is_err()
            })
        };
        let directory = path.parent();
        let missing = matches!(&read, Err(error) if error.kind() == std::io::ErrorKind::NotFound)
            && !dangling(Some(path))
            && !dangling(directory)
            && !dangling(directory.and_then(Path::parent));
        let bytes = read.ok();
        let reading = bytes
            .as_deref()
            .and_then(|bytes| zone::journal::outline(bytes).ok())
            .filter(|reading| reading.header.zone == *zone)
            .filter(|reading| !matches!(reading.end, End::Damaged { .. }));
        let short = bytes
            .as_deref()
            .is_some_and(|bytes| matches!(Header::read(bytes), Err(HeaderError::Short)));
        Self {
            reading,
            missing,
            short,
        }
    }

    /// The reading of the lost rule, or `None` for a file that does not read.
    fn file(&self) -> Option<lost::FileReading<'_>> {
        match (&self.reading, self.missing, self.short) {
            (Some(reading), _, _) => Some(lost::FileReading::Holds {
                header: &reading.header,
                end: reading.sequence(),
            }),
            (None, true, _) => Some(lost::FileReading::Missing),
            (None, false, true) => Some(lost::FileReading::HeaderCutShort),
            (None, false, false) => None,
        }
    }
}

/// Why the current journal of zone `zone`, at `path`, is lost under the parent, for a rollback
/// that lists such a zone (ADR-079). A ledger that cannot answer over a missing journal of a zone
/// whose directory is there counts as lost. `None` where it is not lost, where the zone has no
/// anchor, and where the ledger cannot answer otherwise, which the rollback reads as the rules
/// of today.
fn lost_under(zone: &ZoneId, path: &Path, chain_of: &ChainOf<'_>) -> Option<String> {
    let file = ChainFile::read(zone, path);
    let header = file.reading.as_ref().map(|reading| &reading.header);
    let found = match chain_of(zone, None, false, header) {
        Ok(found) => found?,
        // A missing journal of a zone whose directory is there can be one that the ledger knows
        // in place, so it counts as lost, as for a generation that follows the parent (ADR-080).
        Err(why)
            if file.missing
                && path
                    .parent()
                    .is_some_and(|at| std::fs::symlink_metadata(at).is_ok()) =>
        {
            return Some(format!(
                "the ledger cannot say whether the journal is lost: {why}"
            ));
        }
        Err(_) => return None,
    };
    let reason = lost::lost(&found.chain, file.file()?, found.pairs, found.known)?;
    Some(reason.to_string())
}

/// What the chain decides for a zone that the parent holds and does not mark (ADR-079).
enum ByChain {
    Mark(crate::generation::ZoneMarks),
    List,
    Nothing,
}

/// What the chain decides for zone `zone`, whose journal is at `path`, where the parent holds the
/// zone and does not mark it (ADR-079). `None` where the zone has no anchor under the parent, or
/// the ledger cannot answer: the zone then keeps the rules of ADR-074, ADR-076 and ADR-077.
///
/// A journal that is lost or does not read keeps the anchor as base and head, where the records
/// and the apex match the parent's (`unchanged`), and lists the zone otherwise. A missing journal
/// that is not lost, and a header cut short that the ledger does not record in place, record
/// nothing, listed or not, because the files hold every known transaction. A ledger that cannot
/// answer lists a zone whose journal is missing and whose directory is there. Any other journal
/// takes the first marking from its
/// floor, which it must hold, onto records that match the parent's. A journal with nothing past
/// its floor is marked whatever the records hold, because it replays nothing (ADR-077).
fn unmarked_by_chain(
    zone: &ZoneId,
    path: &Path,
    listed: bool,
    unchanged: &dyn Fn(&ZoneId) -> bool,
    chain_of: &ChainOf<'_>,
) -> Option<ByChain> {
    use crate::generation::ZoneMarks;
    let chain_file = ChainFile::read(zone, path);
    let reading = &chain_file.reading;
    let missing = chain_file.missing;
    let directory = path.parent();
    let found = match chain_of(
        zone,
        None,
        listed,
        reading.as_ref().map(|reading| &reading.header),
    ) {
        Ok(found) => found?,
        // A missing journal of a zone whose directory is there can be one that the ledger knows
        // in place, and the old rules record nothing for it. So the zone is listed, and takes no
        // update over that journal until a generation reads the ledger. A zone with no directory
        // never had a journal (ADR-080).
        Err(why)
            if missing && directory.is_some_and(|at| std::fs::symlink_metadata(at).is_ok()) =>
        {
            tracing::warn!(
                path = %path.display(),
                why,
                "the ledger cannot give the chain of the zone, and its journal is missing, so the \
                 new generation lists the zone"
            );
            return Some(ByChain::List);
        }
        Err(why) => {
            tracing::warn!(
                path = %path.display(),
                why,
                "the ledger cannot give the chain of the zone, so its journal keeps the rules of \
                 a zone with no anchor"
            );
            return None;
        }
    };
    let chain = &found.chain;
    let anchor = chain.anchor();
    let list = |why: &str| {
        tracing::warn!(path = %path.display(), why, "the new generation lists the zone");
        Some(ByChain::List)
    };
    let keep_anchor = |why: &str| {
        tracing::warn!(path = %path.display(), why, "the journal of a zone with an anchor");
        Some(match unchanged(zone) {
            true => ByChain::Mark(ZoneMarks {
                zone: zone.as_str().to_string(),
                base: anchor,
                head: anchor,
            }),
            false => ByChain::List,
        })
    };
    let Some(file) = chain_file.file() else {
        return keep_anchor("the journal does not read");
    };
    if let Some(reason) = lost::lost(chain, file, found.pairs.iter().copied(), found.known) {
        return keep_anchor(&format!("the journal is lost: {reason}"));
    }
    let Some(reading) = &reading else {
        if file == lost::FileReading::HeaderCutShort && found.known.in_place {
            return keep_anchor("the header of the journal is cut short, and it is in place");
        }
        // The files hold every known transaction, and a remake made under a listing parent bound
        // the zone again (ADR-079), so the generation records nothing for it, listed or not.
        if file == lost::FileReading::HeaderCutShort {
            tracing::warn!(
                path = %path.display(),
                "the header of the journal is cut short and not in place, so the new generation \
                 records nothing for the zone"
            );
        }
        return Some(ByChain::Nothing);
    };
    let base = (reading.header.base, reading.header.base_checksum);
    let frame = |sequence: u64| {
        reading
            .frames
            .iter()
            .find(|frame| frame.sequence == sequence)
            .map(|frame| frame.checksum)
    };
    let floor = chain.floor();
    if !chain.holds(&floor, base, frame) {
        return keep_anchor("the journal does not hold the point that its files start from");
    }
    // A journal with nothing past its floor replays nothing, so it is marked onto whatever files
    // the generation holds (ADR-077). The lost reading above already refused a pair past its end.
    let past_floor = reading
        .frames
        .iter()
        .any(|frame| frame.sequence > floor.sequence);
    if past_floor && !unchanged(zone) {
        return list(
            "the records or the apex changed, and the journal holds a transaction past its floor",
        );
    }
    let journal = reading.header.id.octets();
    let head = reading.frames.last().map_or(
        crate::generation::JournalMark {
            journal,
            sequence: reading.header.base,
            checksum: reading.header.base_checksum,
        },
        |frame| crate::generation::JournalMark {
            journal,
            sequence: frame.sequence,
            checksum: frame.checksum,
        },
    );
    Some(ByChain::Mark(ZoneMarks {
        zone: zone.as_str().to_string(),
        base: floor,
        head,
    }))
}

/// The base that the marks of a marked zone move to (ADR-079): the floor of the current journal.
/// The file must hold the current journal, which is not lost, and hold the floor and each mark of
/// the parent whose pair counts. Otherwise the reason, and the zone keeps the parent's marks.
fn moved_base(
    read: &ChainReading,
    reading: &Outline,
    parent: &crate::generation::ZoneMarks,
) -> Result<crate::generation::JournalMark, String> {
    let chain = &read.chain;
    let file = lost::FileReading::Holds {
        header: &reading.header,
        end: reading.sequence(),
    };
    if let Some(reason) = lost::lost(chain, file, read.pairs.iter().copied(), read.known) {
        return Err(format!("the journal is lost: {reason}"));
    }
    let base = (reading.header.base, reading.header.base_checksum);
    let frame = |sequence: u64| {
        reading
            .frames
            .iter()
            .find(|frame| frame.sequence == sequence)
            .map(|frame| frame.checksum)
    };
    let unheld = [&parent.base, &parent.head]
        .into_iter()
        .find(|mark| chain.counts(mark.journal, mark.sequence) && !chain.holds(mark, base, frame));
    if let Some(mark) = unheld {
        return Err(format!(
            "the journal does not hold sequence {} of the parent's marks",
            mark.sequence
        ));
    }
    let floor = chain.floor();
    if !chain.holds(&floor, base, frame) {
        return Err("the journal does not hold the point that its files start from".to_string());
    }
    Ok(floor)
}

/// The marks of the zones of a new generation (`docs/09-authoritative-zones/05-dynamic-updates.md`,
/// ADR-070), and the zones whose journal it cannot mark (ADR-074).
///
/// Where a rollback or a restore puts back other files, each zone that the parent marked or listed
/// is unmarked, whatever its journal holds, and so is each zone whose current journal under the
/// parent is lost (ADR-079, `lost_under`). A journal with history is never marked, and an empty
/// one is marked at its base. Otherwise a journal that reads whole and belongs to its zone is
/// marked this way:
///
/// - Where the parent does not hold the zone, the journal is unmarked, empty or not. No journal is
///   made for a zone that does not exist, so the journal is left from a state that the parent knows
///   nothing about: a zone made again over a kept journal, or a lineage that is `Unknown`.
/// - Where the parent marked it, the marks move along the chain under the parent's base mark
///   (ADR-079): the base to the floor of the current journal, and the head to its last
///   transaction. The file must hold the current journal, which is not lost, and hold the floor
///   and each mark of the parent whose pair counts, each with its checksum. A journal that is lost
///   or disagrees, and a ledger that cannot answer, keep the parent's marks.
/// - Where the parent listed the zone as unmarked, it stays unmarked, until the task that binds the
///   journal to the files again clears the entry: a checkpoint, a thaw, a lost, cut or remade
///   journal, or a rollback or a restore that records its own marks.
/// - A journal that holds no transaction past the base of its header, as a journal just made, gets
///   that base as base and head. It replays nothing, onto whatever files the generation holds.
///   `behind` says whether the ledger, or a head of this process, knows a sequence of a journal id
///   past a given sequence, and the caller answers yes where the ledger cannot be read. The journal
///   is marked as empty only where `behind` answers no for its base. A journal known past its base
///   can be the old journal cut to its header, whose transactions can come back, so it takes the
///   rules of a journal with history below.
/// - A journal that no parent marked or listed, for a zone whose records and apex match the
///   parent's, gets the base of its header and its last transaction: the journal was made since the
///   parent, onto those records. This is the ordinary first marking, because an update makes no
///   generation. The ledger must also say that the applier made the journal while the parent was
///   served (ADR-076). A journal made before the parent, missing when the parent was made and back
///   since, holds history of other records, and it is unmarked. So is a journal made after the
///   publish of a generation did not return, before the next generation published: the live
///   snapshot still served the revision before the parent, whose records can differ from the
///   parent's. So is a journal whose first revision the ledger does not hold or cannot read, and
///   one whose first revision is past the parent's, which no ordinary path makes.
/// - Any other journal with history is unmarked: under files put back, and for a zone whose
///   records or apex changed.
/// - Where the files follow the parent, the parent holds the zone and does not mark it, and the
///   zone has an anchor under the parent, its chain decides before the rules above (ADR-079,
///   `unmarked_by_chain`). A journal
///   that is lost or does not read keeps the anchor as base and head where the records and the
///   apex match the parent's, and lists the zone otherwise. A missing journal that is not lost
///   records nothing, and a listed zone stays listed. Any other journal takes the first marking
///   from its floor, which it must hold. The rules above hold for a zone with no anchor.
///
/// For a zone with no anchor, a journal that is missing, damaged, of another zone or unreadable
/// keeps the parent's marks or its unmarked entry. With neither, a missing journal and a header
/// cut short record nothing, and the rest are unmarked.
/// Every case that does not mark warns, but a missing journal with nothing to keep. This reads each
/// journal and writes nothing. Review found each of these cases.
pub fn marks(
    zones_dir: &Path,
    zones: &[ZoneId],
    lineage: Lineage<'_>,
    behind: &dyn Fn([u8; 16], u64) -> bool,
) -> crate::generation::Marks {
    use crate::generation::{JournalMark, Marks, ZoneMarks};
    let mut out = Marks::default();
    for zone in zones {
        let path = zones_dir.join(zone.as_str()).join(FILE);
        let parent = match &lineage {
            Lineage::Unknown => None,
            Lineage::Follow { parent, .. } | Lineage::PutBack { parent, .. } => Some(*parent),
        };
        let parent_marks = parent.and_then(|parent| {
            parent
                .journals
                .iter()
                .find(|marks| marks.zone == zone.as_str())
                .cloned()
        });
        let parent_unmarked =
            parent.is_some_and(|parent| parent.unmarked.iter().any(|id| id == zone.as_str()));
        let put_back = matches!(lineage, Lineage::PutBack { .. });
        if put_back && (parent_marks.is_some() || parent_unmarked) {
            tracing::warn!(
                path = %path.display(),
                "the new generation puts back other files, so it cannot mark the journal of this zone"
            );
            out.unmarked.push(zone.as_str().to_string());
            continue;
        }
        let meta = Path::new(crate::zones::DIR)
            .join(zone.as_str())
            .join(crate::zones::META);
        let held =
            parent.is_some_and(|parent| parent.manifest.iter().any(|entry| entry.path == meta));
        // A rollback also lists a zone whose current journal under the parent is lost (ADR-079):
        // its files are put back, and its journal holds updates that they can lack.
        if let Lineage::PutBack { chain_of, .. } = &lineage
            && held
            && let Some(why) = lost_under(zone, &path, chain_of)
        {
            tracing::warn!(
                path = %path.display(),
                why,
                "the new generation puts back other files, and the journal of this zone is lost"
            );
            out.unmarked.push(zone.as_str().to_string());
            continue;
        }
        // A zone that the parent holds and does not mark, with an anchor under the parent, is
        // marked by its chain (ADR-079). With no anchor it keeps the rules below.
        if let Lineage::Follow {
            unchanged,
            chain_of,
            ..
        } = &lineage
            && parent_marks.is_none()
            && held
            && let Some(decided) =
                unmarked_by_chain(zone, &path, parent_unmarked, *unchanged, chain_of)
        {
            match decided {
                ByChain::Mark(marks) => out.zones.push(marks),
                ByChain::List => out.unmarked.push(zone.as_str().to_string()),
                ByChain::Nothing => {}
            }
            continue;
        }
        // What a journal that cannot be read leaves: the parent's marks, its unmarked entry, or
        // an unmarked entry of its own.
        let fail = |out: &mut Marks, why: &str| {
            tracing::warn!(
                path = %path.display(),
                why,
                "the generation records no new marks for the journal of this zone"
            );
            match &parent_marks {
                Some(kept) => out.zones.push(kept.clone()),
                None => out.unmarked.push(zone.as_str().to_string()),
            }
        };
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if parent_marks.is_some() || parent_unmarked {
                    fail(&mut out, "the journal is missing");
                }
                continue;
            }
            Err(_) => {
                fail(&mut out, "the journal cannot be read");
                continue;
            }
        };
        let reading = match zone::journal::outline(&bytes) {
            Ok(reading) => reading,
            // A header cut short that the parent neither marks nor lists is taken as a create that
            // did not finish, because the header is synced before any append: it records nothing,
            // as a missing journal does, and the start moves it aside and keeps its octets. Under
            // `Lineage::Unknown` no parent is read, and the header takes the same rule as a missing
            // journal there. Review found a generation made before the start listing it as
            // unmarked, which kept the start from moving it.
            Err(HeaderError::Short) if parent_marks.is_none() && !parent_unmarked => {
                tracing::warn!(
                    path = %path.display(),
                    "the header of the journal is cut short, so the generation records nothing \
                     for it"
                );
                continue;
            }
            Err(_) => {
                fail(&mut out, "the header of the journal does not read");
                continue;
            }
        };
        if reading.header.zone != *zone {
            fail(&mut out, "the journal belongs to another zone");
            continue;
        }
        if let zone::journal::End::Damaged { .. } = reading.end {
            fail(&mut out, "the journal is damaged");
            continue;
        }
        if !held {
            tracing::warn!(
                path = %path.display(),
                "the parent of the new generation is unknown or does not hold the zone, so its \
                 journal is left from an earlier state and the new generation cannot mark it"
            );
            out.unmarked.push(zone.as_str().to_string());
            continue;
        }
        let journal = reading.header.id.octets();
        let header_base = JournalMark {
            journal,
            sequence: reading.header.base,
            checksum: reading.header.base_checksum,
        };
        let head = reading
            .frames
            .last()
            .map_or(header_base, |frame| JournalMark {
                journal,
                sequence: frame.sequence,
                checksum: frame.checksum,
            });
        let mark = |base: JournalMark| ZoneMarks {
            zone: zone.as_str().to_string(),
            base,
            head,
        };
        if let Some(parent_marks) = &parent_marks {
            // Only a lineage that follows the parent reaches here with the parent's marks.
            let moved = match &lineage {
                Lineage::Follow { chain_of, .. } => {
                    chain_of(zone, Some(parent_marks), false, Some(&reading.header))
                        .and_then(|read| read.ok_or_else(|| "the zone has no chain".to_string()))
                        .and_then(|read| moved_base(&read, &reading, parent_marks))
                }
                // Neither reaches here: no parent, or the files were put back above.
                Lineage::Unknown | Lineage::PutBack { .. } => {
                    Err("the lineage does not follow the parent".into())
                }
            };
            match moved {
                Ok(base) => out.zones.push(mark(base)),
                Err(why) => {
                    tracing::warn!(
                        path = %path.display(),
                        why,
                        "the new generation keeps the marks of the parent"
                    );
                    out.zones.push(parent_marks.clone());
                }
            }
            continue;
        }
        // An empty journal of a listed zone stays listed: it can be the old journal cut short, and
        // the transactions that come back would then pass as made since. Review found it. An empty
        // journal known past its base can be the old journal cut to its header, so it takes the
        // rules of a journal with history: its transactions can come back and move the marks
        // forward onto records that do not hold them.
        if !parent_unmarked && head == header_base {
            if !behind(journal, header_base.sequence) {
                out.zones.push(mark(header_base));
                continue;
            }
            tracing::warn!(
                path = %path.display(),
                base = header_base.sequence,
                "the ledger or this process knows a transaction of this journal past its header, \
                 or the ledger cannot be read, so the journal takes the rules of a journal with \
                 history"
            );
        }
        // The ledger says whether the journal was made while the parent was served. `marks` reads
        // it in this arm alone. Review found a journal, missing at a generation and back since,
        // marked onto the records of that generation.
        let marked = match &lineage {
            Lineage::Follow {
                parent,
                unchanged,
                first_revision,
                ..
            } if !parent_unmarked && unchanged(zone) => {
                let first = first_revision(journal);
                let since = first == Some(parent.revision);
                if !since {
                    tracing::warn!(
                        path = %path.display(),
                        ?first,
                        parent = parent.revision,
                        "the ledger does not say that the journal of this zone was made while the \
                         parent of the new generation was served, so the new generation cannot \
                         mark it"
                    );
                }
                since
            }
            _ => {
                tracing::warn!(
                    path = %path.display(),
                    "the parent listed the zone, its records or apex changed, or the files were \
                     put back, so the new generation cannot mark the journal of this zone"
                );
                false
            }
        };
        if marked {
            out.zones.push(mark(header_base));
        } else {
            out.unmarked.push(zone.as_str().to_string());
        }
    }
    out
}

/// Why the journal could not be created, read or written.
#[derive(Debug, thiserror::Error)]
pub enum JournalFileError {
    /// An operation of the file system failed, with what it was doing.
    #[error("{path}: could not {doing}: {source}")]
    Io {
        path: PathBuf,
        doing: &'static str,
        #[source]
        source: std::io::Error,
    },
    /// The write or the sync of an append failed, at `stage` (ADR-095 Decision 5). The frame can
    /// be whole on the disk, short, or not there, and after a sync that failed a read can find it
    /// in the cache and not on the disk.
    #[error("{path}: could not {}: {source}", .stage.doing())]
    Append {
        path: PathBuf,
        stage: AppendStage,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Header {
        path: PathBuf,
        #[source]
        source: HeaderError,
    },
    /// The header names another zone than the directory the journal is in.
    #[error("{path}: the journal belongs to zone {found}, not to {expected}")]
    OtherZone {
        path: PathBuf,
        expected: ZoneId,
        found: ZoneId,
    },
    #[error("{path}: {source}")]
    Encode {
        path: PathBuf,
        #[source]
        source: JournalError,
    },
    /// The transaction is not the one after the last whole one.
    #[error("{path}: transaction {sequence} does not follow {last}")]
    OutOfOrder {
        path: PathBuf,
        sequence: u64,
        last: u64,
    },
    /// The sequence is past what the ledger can record, `i64::MAX`, so its outcome could not be
    /// written. It is refused before anything is appended. Review found it.
    #[error("{path}: transaction {sequence} is past the highest sequence the ledger records")]
    TooHigh { path: PathBuf, sequence: u64 },
    /// The journal takes no append now: it holds octets after its last whole transaction, or an
    /// append failed and what the disk holds is not known.
    #[error("{path}: the journal takes no append: {tail}")]
    Tail { path: PathBuf, tail: Tail },
    /// A new journal whose header would not read back as written, such as a journal that names
    /// itself as the journal it replaces. Nothing is made.
    #[error("{path}: the header of the new journal would not read back as it is")]
    Unreadable { path: PathBuf },
    /// The journal changed under the copy of a prune, which gives the copy up (ADR-151): another
    /// journal in place, or a file cut below the end of the copy.
    #[error("{path}: the journal {what}, so the prune gives its copy up")]
    Changed { path: PathBuf, what: String },
    /// The copy of a prune found at `offset` what no later tick reads otherwise: a damaged frame,
    /// or a journal of the same id that ends before the end that the zone serves, or holds another
    /// history there.
    #[error("{path}: at octet {offset} the journal {why}, so the prune gives its copy up")]
    Damaged {
        path: PathBuf,
        offset: u64,
        why: Lasting,
    },
    /// The header of a cut does not keep the journal that the cut copies: another base or base
    /// checksum, another journal, no cut, or a point below the base (`Journal::copy_new`). Nothing
    /// is made.
    #[error("{path}: the header of the cut does not keep the journal it copies: {what}")]
    CutHeader { path: PathBuf, what: &'static str },
    /// The journal that a cut copies holds no whole frame up to the point of the cut: at `offset` a
    /// damaged or short frame, or the end, comes first (`Journal::copy_new`). Nothing is made.
    #[error("{path}: at octet {offset} the journal holds no whole frame up to transaction {at}")]
    CutShort { path: PathBuf, at: u64, offset: u64 },
}

/// What lasts in a journal and stops the copy of a prune, as [`JournalFileError::Damaged`] says.
/// The frames at or below the end that a zone serves are synced and only grow, while the journal
/// keeps its id, so none of these passes with time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lasting {
    /// A damaged frame.
    Frame(zone::journal::Damage),
    /// The journal ends before the end that the zone serves.
    EndsEarly,
    /// The journal holds another history at the end that the zone serves.
    OtherHistory,
}

impl core::fmt::Display for Lasting {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Frame(why) => write!(f, "holds a damaged frame ({why:?})"),
            Self::EndsEarly => f.write_str("ends before the end that the zone serves"),
            Self::OtherHistory => {
                f.write_str("holds another history at the end that the zone serves")
            }
        }
    }
}

/// What follows the last whole transaction of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tail {
    /// Nothing: an append can follow.
    None,
    /// A short frame, which the start cuts where the ledger shows that no answer depended on it.
    Short,
    /// A damaged frame, which nobody cuts: the zone stops until `tadoru zone journal cut`.
    Damaged,
    /// An append failed, and the disk holds the frame, part of it, or none. Only a reading of the
    /// file again says which, so the journal takes nothing until it is opened again.
    Unknown,
}

impl core::fmt::Display for Tail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::None => "nothing follows the last transaction",
            Self::Short => "a short frame follows the last transaction",
            Self::Damaged => "a damaged frame follows the last transaction",
            Self::Unknown => "an append failed, and the file must be read again",
        })
    }
}

/// The open journal of one zone.
#[derive(Debug)]
pub struct Journal {
    file: File,
    path: PathBuf,
    /// The sequence number of the last whole transaction, or the base of the header.
    sequence: u64,
    /// The octets of the header and the whole transactions.
    end: u64,
    tail: Tail,
}

impl Journal {
    /// Create the journal of the zone that `header` names in place, for a test. The applier writes
    /// `updates.jnl.new` and moves it into place instead (`Journal::write_new`, `Journal::place`).
    /// The file goes in the directory of the zone under `zones`, which is `STATE_ROOT/zones`. Each
    /// of the two directories, made or found, gets the mode of a directory of this server, and the
    /// directory above it is synced. Something other than a directory in their place is an error,
    /// and keeps its mode. The file, the directory of the zone and `zones` are synced before this
    /// returns, so the first update that the zone answers never sits in a file whose name the disk
    /// did not keep. An existing journal is an error, because only the start makes one again. A
    /// create that fails takes its file away again where it can.
    #[cfg(test)]
    pub(crate) fn create(zones: &Path, header: &Header) -> Result<Self, JournalFileError> {
        Self::create_named(zones, header, FILE)
    }

    /// Write the new journal that `header` names to `updates.jnl.new` in the directory of its
    /// zone, with no frame, as `Journal::create` writes a journal, synced with both directories:
    /// step 1 of the order of ADR-079 for the applier and a remake. A cut copies its frames as the
    /// file holds them with `Journal::copy_new`, so no caller writes the frames of a file again
    /// through the writer and its bound (review JFFP-008, plan pass CBP-004). An existing
    /// `updates.jnl.new` is an error. A write that fails takes the new file away again where it
    /// can.
    pub(crate) fn write_new(zones: &Path, header: &Header) -> Result<(), JournalFileError> {
        Self::create_named(zones, header, &format!("{FILE}.new")).map(drop)
    }

    /// Move `updates.jnl.new` of zone `zone` into place, sync the directory of the zone, and open
    /// the journal: step 4 of the order of ADR-079. A journal in place is an error, because only
    /// step 3 moves it. It reads the extent of the journal, because no caller takes more of it
    /// (plan pass AUP-004).
    pub(crate) fn place(zones: &Path, zone: &ZoneId) -> Result<Self, JournalFileError> {
        let directory = zones.join(zone.as_str());
        let path = directory.join(FILE);
        if std::fs::symlink_metadata(&path).is_ok() {
            return Err(io(
                &path,
                "move the new journal into place",
                std::io::Error::from(std::io::ErrorKind::AlreadyExists),
            ));
        }
        let new = directory.join(format!("{FILE}.new"));
        std::fs::rename(&new, &path)
            .map_err(|source| io(&path, "move the new journal into place", source))?;
        sync_directory(&directory)?;
        fn ends(extent: &Extent) -> (&Header, u64, &End) {
            (&extent.header, extent.sequence, &extent.end)
        }
        Self::opened(zones, zone, zone::journal::extent, ends).map(|(journal, _)| journal)
    }

    /// `Journal::create`, with the file named `name` in the directory of the zone.
    fn create_named(zones: &Path, header: &Header, name: &str) -> Result<Self, JournalFileError> {
        let zone = zones.join(header.zone.as_str());
        // A header that does not read back as it is would stop the zone at the next start, so it
        // is refused before anything is made.
        let mut check = Vec::new();
        header.write(&mut check);
        if Header::read(&check).ok().map(|(read, _)| read).as_ref() != Some(header) {
            return Err(JournalFileError::Unreadable {
                path: zone.join(FILE),
            });
        }
        make_directory(zones)?;
        make_directory(&zone)?;
        let path = zone.join(name);
        // Made with its mode, which the umask can only narrow, and then given it through the
        // handle, which the umask does not touch, as `generation.rs` writes a file.
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(crate::CONFIG_FILE_MODE);
        }
        let mut file = options
            .open(&path)
            .map_err(|source| io(&path, "create the journal", source))?;
        let mut bytes = Vec::new();
        header.write(&mut bytes);
        let written = file_mode(&file, &path)
            .and_then(|()| {
                if new_journal_fails_for_a_test() {
                    return Err(io(
                        &path,
                        "write the header",
                        std::io::Error::other("a write that fails, for a test"),
                    ));
                }
                file.write_all(&bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|source| io(&path, "write the header", source))
            })
            .and_then(|()| sync_directory(&zone))
            .and_then(|()| sync_directory(zones));
        if let Err(error) = written {
            // A journal with half a header would refuse every later create of the zone.
            let _ = std::fs::remove_file(&path);
            let _ = sync_directory(&zone);
            return Err(error);
        }
        Ok(Self {
            file,
            path,
            sequence: header.base,
            end: offset(bytes.len()),
            tail: Tail::None,
        })
    }

    /// Open the journal of `zone` in its directory under `zones`, and read its outline, which
    /// keeps no record. The journal stands after its last whole transaction, and says what follows
    /// it. The directory of the zone, `zones` and the directory above it are synced first. A
    /// create that failed at one of those syncs left a journal whose name is not yet on the disk,
    /// and this puts it there.
    pub fn open(zones: &Path, zone: &ZoneId) -> Result<(Self, Outline), JournalFileError> {
        fn ends(outline: &Outline) -> (&Header, u64, &End) {
            (&outline.header, outline.sequence(), &outline.end)
        }
        Self::opened(zones, zone, zone::journal::outline, ends)
    }

    /// [`Journal::open`], with every record of the journal and the outline in one pass: the
    /// replay of the start.
    pub fn open_decoded(zones: &Path, zone: &ZoneId) -> Result<(Self, Decoded), JournalFileError> {
        fn ends(decoded: &Decoded) -> (&Header, u64, &End) {
            let outline = decoded.outline();
            (&outline.header, outline.sequence(), &outline.end)
        }
        Self::opened(zones, zone, zone::journal::decode, ends)
    }

    /// [`Journal::open`], with the reading that keeps every record, for a test that takes records.
    /// A test that takes the records of a journal reads them here, so a reader of `open` that takes
    /// less does not change it.
    #[cfg(test)]
    pub(crate) fn open_reading(
        zones: &Path,
        zone: &ZoneId,
    ) -> Result<(Self, zone::journal::Reading), JournalFileError> {
        fn ends(reading: &zone::journal::Reading) -> (&Header, u64, &End) {
            let last = reading.transactions.last();
            let sequence =
                last.map_or(reading.header.base, |(transaction, _)| transaction.sequence);
            (&reading.header, sequence, &reading.end)
        }
        Self::opened(zones, zone, zone::journal::read, ends)
    }

    /// [`Journal::open`], where `read` reads the octets of the file, and `ends` gives the header,
    /// the last sequence and the end of what it read.
    fn opened<T>(
        zones: &Path,
        zone: &ZoneId,
        read: impl FnOnce(&[u8]) -> Result<T, HeaderError>,
        ends: impl Fn(&T) -> (&Header, u64, &End),
    ) -> Result<(Self, T), JournalFileError> {
        let directory = zones.join(zone.as_str());
        let path = directory.join(FILE);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|source| io(&path, "open the journal", source))?;
        sync_directory(&directory)?;
        sync_directory(zones)?;
        sync_directory(parent_of(zones))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|source| io(&path, "read the journal", source))?;
        let reading = read(&bytes).map_err(|source| JournalFileError::Header {
            path: path.clone(),
            source,
        })?;
        let (header, sequence, end) = ends(&reading);
        if header.zone != *zone {
            return Err(JournalFileError::OtherZone {
                path,
                expected: zone.clone(),
                found: header.zone.clone(),
            });
        }
        let (end, tail) = match *end {
            End::Whole => (bytes.len(), Tail::None),
            End::Short { offset } => (offset, Tail::Short),
            End::Damaged { offset, .. } => (offset, Tail::Damaged),
        };
        let journal = Self {
            file,
            path,
            sequence,
            end: offset(end),
            tail,
        };
        Ok((journal, reading))
    }

    /// The sequence number of the last whole transaction, or the base where there is none.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// What follows the last whole transaction.
    pub fn tail(&self) -> Tail {
        self.tail
    }

    /// Cut a short frame after the last whole transaction, and sync the file. The start calls this
    /// for a torn append, where the ledger holds no witness that an answer depended on it: no place
    /// and no highest sequence at or past it. A damaged frame and
    /// an append that failed are not cut here: the design never cuts damage, and a failed append is
    /// read again first.
    pub fn cut(&mut self) -> Result<(), JournalFileError> {
        match self.tail {
            Tail::None => return Ok(()),
            Tail::Short => {}
            tail @ (Tail::Damaged | Tail::Unknown) => {
                return Err(JournalFileError::Tail {
                    path: self.path.clone(),
                    tail,
                });
            }
        }
        self.file
            .set_len(self.end)
            .and_then(|()| self.file.sync_all())
            .map_err(|source| io(&self.path, "cut the short frame", source))?;
        self.tail = Tail::None;
        Ok(())
    }

    /// Append `transaction` and sync it, and return its checksum. The update it records can be
    /// answered once this returns.
    ///
    /// A write or a sync that fails is an error, and what the disk holds is not known: the frame,
    /// part of it, or none. This cuts the file back to the last whole transaction and syncs it, as
    /// far as the disk lets it. Where the cut or its sync fails too, the failed frame can be whole
    /// on the disk after a crash. Either way the journal then
    /// takes no append until it is opened again and what is there is read.
    pub fn append(&mut self, transaction: &Transaction) -> Result<[u8; 32], JournalFileError> {
        let group = self.encode(std::slice::from_ref(transaction))?;
        // The encode gives one checksum for each transaction, so one here.
        Ok(self
            .append_encoded(group)?
            .first()
            .copied()
            .unwrap_or_default())
    }

    /// Check and encode `transactions` as the next frames of this journal, in their order, and
    /// write nothing: each sequence the one after the one before, the first the one after the last
    /// whole transaction, each one that the ledger can hold. A `SerialMove` encodes its whole group
    /// before it writes the row of the witness, so a refusal comes before that row (W8-005).
    pub fn encode(&self, transactions: &[Transaction]) -> Result<Encoded, JournalFileError> {
        if self.tail != Tail::None {
            return Err(JournalFileError::Tail {
                path: self.path.clone(),
                tail: self.tail,
            });
        }
        let mut bytes = Vec::new();
        let mut checksums = Vec::with_capacity(transactions.len());
        let mut last = self.sequence;
        for transaction in transactions {
            if Some(transaction.sequence) != last.checked_add(1) {
                return Err(JournalFileError::OutOfOrder {
                    path: self.path.clone(),
                    sequence: transaction.sequence,
                    last,
                });
            }
            if i64::try_from(transaction.sequence).is_err() {
                return Err(JournalFileError::TooHigh {
                    path: self.path.clone(),
                    sequence: transaction.sequence,
                });
            }
            checksums.push(transaction.write(&mut bytes).map_err(|source| {
                JournalFileError::Encode {
                    path: self.path.clone(),
                    source,
                }
            })?);
            last = transaction.sequence;
        }
        Ok(Encoded {
            after: self.sequence,
            last,
            bytes,
            checksums,
        })
    }

    /// Append the frames of `group`, which [`Journal::encode`] made, in one write and one sync, and
    /// give the checksum of each. A group made before another append is refused before anything
    /// is written. A failure is as for [`Journal::append`]: the file goes back to the last whole
    /// transaction where the disk lets it, and a crash can leave any prefix of the group on the
    /// disk, whole frames and a short one after them.
    pub fn append_encoded(&mut self, group: Encoded) -> Result<Vec<[u8; 32]>, JournalFileError> {
        if self.tail != Tail::None {
            return Err(JournalFileError::Tail {
                path: self.path.clone(),
                tail: self.tail,
            });
        }
        if group.after != self.sequence {
            return Err(JournalFileError::OutOfOrder {
                path: self.path.clone(),
                sequence: group.after.saturating_add(1),
                last: self.sequence,
            });
        }
        if group.checksums.is_empty() {
            return Ok(Vec::new());
        }
        // `sync_data` writes the length of the file with its data, because a reader needs the
        // length to find the data (fdatasync(2)). The write and the sync fail apart, and the error
        // names which (ADR-095 Decision 5): a sync that failed can leave a frame that a later
        // read finds in the cache and not on the disk.
        let written = if fail_for_a_test() {
            Err((
                AppendStage::Write,
                std::io::Error::other("a write that fails for a test"),
            ))
        } else if tear_for_a_test() {
            // Half of the group reaches the file, and the write fails, as a full disk can.
            self.file
                .seek(SeekFrom::Start(self.end))
                .and_then(|_| self.file.write_all(&group.bytes[..group.bytes.len() / 2]))
                .and_then(|()| self.file.sync_data())
                .map_err(|source| (AppendStage::Write, source))
                .and_then(|()| {
                    Err((
                        AppendStage::Write,
                        std::io::Error::other("a write that tears for a test"),
                    ))
                })
        } else {
            self.file
                .seek(SeekFrom::Start(self.end))
                .and_then(|_| self.file.write_all(&group.bytes))
                .map_err(|source| (AppendStage::Write, source))
                .and_then(|()| {
                    if sync_fails_for_a_test() {
                        return Err((
                            AppendStage::Sync,
                            std::io::Error::other("a sync that fails for a test"),
                        ));
                    }
                    self.file
                        .sync_data()
                        .map_err(|source| (AppendStage::Sync, source))
                })
        };
        if let Err((stage, source)) = written {
            self.tail = Tail::Unknown;
            // A test keeps the tail as a crash right after the failure keeps it.
            if !keep_tail_for_a_test() {
                let _ = self
                    .file
                    .set_len(self.end)
                    .and_then(|()| self.file.sync_all());
            }
            return Err(JournalFileError::Append {
                path: self.path.clone(),
                stage,
                source,
            });
        }
        self.end += offset(group.bytes.len());
        self.sequence = group.last;
        Ok(group.checksums)
    }
}

/// Frames that [`Journal::encode`] checked and encoded, for one append after the last whole
/// transaction `after`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encoded {
    after: u64,
    last: u64,
    bytes: Vec<u8>,
    checksums: Vec<[u8; 32]>,
}

impl Encoded {
    /// The octets of the frames, in their order.
    pub fn octets(&self) -> &[u8] {
        &self.bytes
    }
}

/// The step of an append that failed ([`JournalFileError::Append`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppendStage {
    /// The write of the frame.
    Write,
    /// The sync after the write.
    Sync,
}

impl AppendStage {
    /// What the append did at this stage, as its error says.
    pub fn doing(self) -> &'static str {
        match self {
            AppendStage::Write => "write a transaction",
            AppendStage::Sync => "sync a transaction",
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Set by a test to make the next append of this thread fail as a write to the disk fails,
    /// which no test can make the disk do.
    pub(crate) static FAIL_NEXT_APPEND: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Set by a test to make the sync of the next append of this thread fail, after its write.
    pub(crate) static FAIL_NEXT_SYNC: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Set by a test to make the next append of this thread write half of its frames, synced,
    /// and then fail as a write to the disk fails.
    pub(crate) static TEAR_NEXT_APPEND: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// Set by a test to make the next failed append of this thread leave what it wrote, as a
    /// crash right after the failure leaves it, with no cut back to the last whole transaction.
    pub(crate) static KEEP_NEXT_TAIL: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Whether a test asked the next append to tear. Never in a build that is not a test.
fn tear_for_a_test() -> bool {
    #[cfg(test)]
    {
        TEAR_NEXT_APPEND.with(|tear| tear.replace(false))
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Whether a test asked the next failed append to keep its tail. Never in a build that is not a
/// test.
fn keep_tail_for_a_test() -> bool {
    #[cfg(test)]
    {
        KEEP_NEXT_TAIL.with(|keep| keep.replace(false))
    }
    #[cfg(not(test))]
    {
        false
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// Set by a test to make the next new journal of this thread fail at the write of its header.
    static FAIL_NEXT_NEW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make the next new journal of this thread fail at the write of its header, as a full disk
/// does, for a test of the binary, which cannot fill a disk: the step 1 of a cut or a remake that
/// records nothing (plan pass CBP-003).
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_next_new_journal_for_tests() {
    FAIL_NEXT_NEW.with(|fail| fail.set(true));
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost (`04-command-write-path.md`).
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn fail_next_new_journal_for_tests() {}

/// Whether a test asked the next new journal to fail. Never in a build without the hook.
fn new_journal_fails_for_a_test() -> bool {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    {
        FAIL_NEXT_NEW.with(|fail| fail.replace(false))
    }
    #[cfg(not(any(test, all(debug_assertions, feature = "test-support"))))]
    {
        false
    }
}

/// Whether a test asked the sync of the next append to fail. Never in a build that is not a test.
fn sync_fails_for_a_test() -> bool {
    #[cfg(test)]
    {
        FAIL_NEXT_SYNC.with(|fail| fail.replace(false))
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Whether a test asked the next append to fail. Never in a build that is not a test.
fn fail_for_a_test() -> bool {
    #[cfg(test)]
    {
        FAIL_NEXT_APPEND.with(|fail| fail.replace(false))
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Make `directory` with the mode of a directory of this server where it is not there, and sync
/// the directory above it so its name is on the disk. The parent is synced where the directory was
/// there already too, because an earlier make whose sync failed left it so. Review found that.
///
/// The directory is made with its mode, which the umask can only narrow, so it is never wider than
/// that mode. `set_mode` runs where the directory was there already too, so a make whose `set_mode`
/// failed is mended by the next one. What is there already must be a directory, and not a link to
/// one: the mode of a file or of the target of a link is not this server's to change. Review found
/// each of these.
fn make_directory(directory: &Path) -> Result<(), JournalFileError> {
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = DirBuilder::new();
        builder.mode(crate::DIRECTORY_MODE);
        builder
    };
    #[cfg(not(unix))]
    let builder = DirBuilder::new();
    match builder.create(directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let found = std::fs::symlink_metadata(directory)
                .map_err(|source| io(directory, "read what is there", source))?;
            if !found.is_dir() {
                return Err(io(
                    directory,
                    "make the directory",
                    std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "something other than a directory is there",
                    ),
                ));
            }
        }
        Err(source) => return Err(io(directory, "make the directory", source)),
    }
    set_mode(directory, crate::DIRECTORY_MODE)?;
    sync_directory(parent_of(directory))
}

/// The directory that holds `path`. A bare relative name is in the current directory, whose name
/// is `.` and not the empty path that `Path::parent` gives.
fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Give the open journal its mode through its handle.
fn file_mode(file: &File, path: &Path) -> Result<(), JournalFileError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(crate::CONFIG_FILE_MODE))
            .map_err(|source| io(path, "set the mode", source))?;
    }
    #[cfg(not(unix))]
    let _ = (file, path);
    Ok(())
}

/// Give `path` its mode. A mode passed where the file or the directory is made goes through the
/// umask, and `set_permissions` does not, as `generation.rs` found. Review found that here too.
fn set_mode(path: &Path, mode: u32) -> Result<(), JournalFileError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|source| io(path, "set the mode", source))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// Flush a directory, so the names in it are on the disk. An error here is an error: a journal
/// whose name the disk can lose is no promise to the client that an update holds.
fn sync_directory(directory: &Path) -> Result<(), JournalFileError> {
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| io(directory, "sync the directory", source))
}

fn io(path: &Path, doing: &'static str, source: std::io::Error) -> JournalFileError {
    JournalFileError::Io {
        path: path.to_path_buf(),
        doing,
        source,
    }
}

/// A count of octets as a file offset. A file is never longer than `u64` counts.
fn offset(octets: usize) -> u64 {
    u64::try_from(octets).unwrap_or(u64::MAX)
}

/// The first step of the digest of a journal, its history: the whole header as it is written,
/// every field and its checksum.
pub(crate) fn history_start(header: &Header) -> [u8; 32] {
    let mut encoded = Vec::new();
    header.write(&mut encoded);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tadoru journal history");
    hasher.update(&encoded);
    *hasher.finalize().as_bytes()
}

/// The step of the history of a journal over the transaction of `sequence` and `checksum`.
pub(crate) fn history_step(history: [u8; 32], sequence: u64, checksum: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&history);
    hasher.update(&sequence.to_le_bytes());
    hasher.update(checksum);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Name, RData, Record, Ttl};
    use zone::journal::{Added, Addition, Kind};

    fn zone() -> ZoneId {
        ZoneId::new("home-arpa").unwrap()
    }

    /// The chain of a zone from an empty ledger: the parent's base mark, or no anchor for a zone
    /// that the parent does not mark, and the header of the file. The current journal counts as in
    /// place, and no command waits.
    fn chain_of(
        zone: &ZoneId,
        marks: Option<&crate::generation::ZoneMarks>,
        listed: bool,
        header: Option<&Header>,
    ) -> Result<Option<ChainReading>, String> {
        let standing = match (marks, listed) {
            (Some(marks), _) => chain::Standing::Marked(marks.base),
            (None, true) => chain::Standing::Listed,
            (None, false) => chain::Standing::Neither,
        };
        let chain = chain::chain(zone.as_str(), 1, &standing, &[], header);
        Ok(chain.map(|chain| ChainReading {
            chain,
            pairs: Vec::new(),
            known: lost::Known {
                in_place: true,
                waiting: false,
            },
        }))
    }

    fn header() -> Header {
        Header {
            zone: zone(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        }
    }

    fn transaction(sequence: u64) -> Transaction {
        let name = Name::from_text("laptop.home.arpa").unwrap();
        let ttl = Ttl::new(300).unwrap();
        let record = Record::new(name, Class::IN, ttl, RData::A([192, 0, 2, 5].into()));
        Transaction {
            kind: Kind::Change,
            sequence,
            serial_before: 1,
            serial_after: 2,
            time: 1_791_374_400,
            command: [5; 16],
            removed: Vec::new(),
            added: vec![Added {
                record,
                refreshed: None,
                how: Addition::New,
            }],
            noted: Vec::new(),
        }
    }

    /// The move of a new journal into place refuses a journal in place, and leaves both files.
    #[test]
    fn a_new_journal_does_not_replace_a_journal_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let old = header();
        drop(Journal::create(&zones, &old).unwrap());
        let new = header();
        Journal::write_new(&zones, &new).unwrap();
        assert!(Journal::place(&zones, &zone()).is_err());
        let directory = zones.join(zone().as_str());
        let held = |name: &str| {
            Header::read(&std::fs::read(directory.join(name)).unwrap())
                .unwrap()
                .0
        };
        assert_eq!(held(FILE).id, old.id);
        assert_eq!(held(&format!("{FILE}.new")).id, new.id);
    }

    /// A journal put in place with frames stands after its last frame, as `Journal::open` would
    /// stand it, and takes the next transaction in order. No caller of the place keeps such a
    /// journal today: a cut copies its frames and drops the journal that the place gives. The
    /// place reads the extent of the new journal, which keeps none of its frames (AUP-004).
    #[test]
    fn a_journal_put_in_place_stands_after_its_last_frame() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut new = Journal::create_named(&zones, &header(), &format!("{FILE}.new")).unwrap();
        for sequence in 1..=2 {
            new.append(&transaction(sequence)).unwrap();
        }
        drop(new);
        let mut placed = Journal::place(&zones, &zone()).unwrap();
        assert_eq!((placed.sequence(), placed.tail()), (2, Tail::None));
        placed.append(&transaction(3)).unwrap();
        let (opened, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((opened.sequence(), reading.frames.len()), (3, 3));
    }

    /// A header that would not read back as it is, such as a cut of the journal itself, is refused
    /// before anything is made.
    #[test]
    fn a_header_that_does_not_read_back_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut itself = header();
        itself.replacement = Some(zone::journal::Replacement::Cut {
            at: 0,
            from: itself.id,
        });
        assert!(matches!(
            Journal::create(&zones, &itself),
            Err(JournalFileError::Unreadable { .. })
        ));
        assert!(!zones.exists(), "nothing was made");
        Journal::create(&zones, &header()).unwrap();
    }

    /// A journal created with its header takes transactions in order, and reads them back whole
    /// when it is opened again. The directories it made and its file have the modes of this
    /// server.
    #[test]
    fn a_journal_keeps_what_it_appended() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut journal = Journal::create(&zones, &header()).unwrap();
        let mut sums = Vec::new();
        for sequence in 1..=3 {
            sums.push(journal.append(&transaction(sequence)).unwrap());
        }
        assert_eq!(journal.sequence(), 3);
        drop(journal);

        let (journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((reading.end, journal.tail()), (End::Whole, Tail::None));
        assert_eq!(journal.sequence(), 3);
        let read: Vec<_> = reading.frames.iter().map(|frame| frame.checksum).collect();
        assert_eq!(read, sums);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            let directory = zones.join("home-arpa");
            assert_eq!(mode(&zones), crate::DIRECTORY_MODE);
            assert_eq!(mode(&directory), crate::DIRECTORY_MODE);
            assert_eq!(mode(&directory.join(FILE)), crate::CONFIG_FILE_MODE);
        }
    }

    /// A directory that is there with another mode gets the mode of this server, so a make whose
    /// mode failed is mended by the next one.
    #[cfg(unix)]
    #[test]
    fn a_directory_with_another_mode_is_mended() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let zone = zones.join("home-arpa");
        std::fs::create_dir_all(&zone).unwrap();
        for path in [&zones, &zone] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        Journal::create(&zones, &header()).unwrap();
        for path in [&zones, &zone] {
            let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, crate::DIRECTORY_MODE, "{}", path.display());
        }
    }

    /// A file or a link where a directory of the journal goes is an error, and keeps its mode.
    #[cfg(unix)]
    #[test]
    fn a_file_in_place_of_a_directory_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        std::fs::create_dir(&zones).unwrap();
        let private = zones.join("home-arpa");
        std::fs::write(&private, b"private").unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Journal::create(&zones, &header()).is_err());
        let mode = std::fs::metadata(&private).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        std::fs::remove_file(&private).unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&target, &private).unwrap();
        assert!(Journal::create(&zones, &header()).is_err());
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "the target of a link keeps its mode");
    }

    /// A journal is made once: a second create of the same zone is an error, and the first one is
    /// left as it was.
    #[test]
    fn a_journal_is_created_once() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut journal = Journal::create(&zones, &header()).unwrap();
        journal.append(&transaction(1)).unwrap();
        assert!(Journal::create(&zones, &header()).is_err());
        let (_, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!(reading.frames.len(), 1);
    }

    /// A transaction that does not follow the last one is refused, and nothing is written.
    #[test]
    fn a_transaction_out_of_order_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut journal = Journal::create(&zones, &header()).unwrap();
        journal.append(&transaction(1)).unwrap();
        for sequence in [1, 3] {
            let refused = journal.append(&transaction(sequence)).unwrap_err();
            assert!(
                matches!(refused, JournalFileError::OutOfOrder { last: 1, .. }),
                "{refused}"
            );
        }
        let (_, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((reading.frames.len(), reading.end), (1, End::Whole));
    }

    /// A group of three transactions appends in one write and reads back as three frames with
    /// their checksums. A group out of order is refused by its encode, before anything is written,
    /// and a group encoded before another append is refused by the append. The control: the same
    /// group encoded again appends.
    #[test]
    fn a_group_appends_whole_or_is_refused_before_it_writes() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut journal = Journal::create(&zones, &header()).unwrap();
        journal.append(&transaction(1)).unwrap();
        let refused = journal
            .encode(&[transaction(2), transaction(4)])
            .unwrap_err();
        assert!(
            matches!(
                refused,
                JournalFileError::OutOfOrder {
                    sequence: 4,
                    last: 2,
                    ..
                }
            ),
            "{refused}"
        );
        let group = [transaction(2), transaction(3), transaction(4)];
        let stale = journal.encode(&group).unwrap();
        journal.append(&transaction(2)).unwrap();
        let refused = journal.append_encoded(stale).unwrap_err();
        assert!(
            matches!(refused, JournalFileError::OutOfOrder { last: 2, .. }),
            "{refused}"
        );
        assert_eq!(journal.sequence(), 2);

        let group = [transaction(3), transaction(4), transaction(5)];
        let encoded = journal.encode(&group).unwrap();
        let sums = journal.append_encoded(encoded).unwrap();
        assert_eq!((sums.len(), journal.sequence()), (3, 5));
        drop(journal);
        let (journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((reading.end, journal.sequence()), (End::Whole, 5));
        let read: Vec<_> = reading.frames[2..]
            .iter()
            .map(|frame| frame.checksum)
            .collect();
        assert_eq!(read, sums);
    }

    /// A crash inside the one write of a group can leave any prefix of its octets. Cut at each
    /// octet, the journal reads as the frames of the group that are whole and a short tail after
    /// them, never as damage: the start cuts the short tail as a torn append, and keeps each whole
    /// frame. The control: the group whole reads as its three frames and no tail.
    #[test]
    fn a_group_cut_at_each_octet_reads_as_its_whole_frames() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let journal = Journal::create(&zones, &header()).unwrap();
        let group = [transaction(1), transaction(2), transaction(3)];
        let encoded = journal.encode(&group).unwrap();
        drop(journal);
        let path = zones.join(zone().as_str()).join(FILE);
        let head = std::fs::read(&path).unwrap();
        let mut ends = Vec::new();
        for transaction in &group {
            let mut one = Vec::new();
            transaction.write(&mut one).unwrap();
            ends.push(ends.last().copied().unwrap_or(0) + one.len());
        }
        let octets = encoded.octets();
        assert_eq!(ends.last().copied(), Some(octets.len()));
        for cut in 0..=octets.len() {
            let mut file = head.clone();
            file.extend_from_slice(&octets[..cut]);
            std::fs::write(&path, &file).unwrap();
            let (journal, reading) = Journal::open(&zones, &zone()).unwrap();
            let whole = ends.iter().filter(|end| **end <= cut).count();
            assert_eq!(reading.frames.len(), whole, "cut at {cut}");
            assert_eq!(
                journal.sequence(),
                u64::try_from(whole).unwrap(),
                "cut at {cut}"
            );
            let tail = if ends.contains(&cut) || cut == 0 {
                Tail::None
            } else {
                Tail::Short
            };
            assert_eq!(journal.tail(), tail, "cut at {cut}");
        }
    }

    /// The journal file of `zones` with `extra` octets written after its one transaction.
    fn with_tail(zones: &Path, extra: &[u8]) {
        let mut journal = Journal::create(zones, &header()).unwrap();
        journal.append(&transaction(1)).unwrap();
        drop(journal);
        let path = zones.join("home-arpa").join(FILE);
        let mut file = OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(extra).unwrap();
    }

    /// A torn append leaves a short tail. The journal refuses to append behind it until the tail
    /// is cut, and then goes on from the last whole transaction.
    #[test]
    fn a_short_tail_is_cut_before_the_next_append() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut torn = Vec::new();
        transaction(2).write(&mut torn).unwrap();
        with_tail(&zones, &torn[..torn.len() / 2]);

        let (mut journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert!(matches!(reading.end, End::Short { .. }));
        assert_eq!((journal.sequence(), journal.tail()), (1, Tail::Short));
        let refused = journal.append(&transaction(2)).unwrap_err();
        assert!(
            matches!(
                refused,
                JournalFileError::Tail {
                    tail: Tail::Short,
                    ..
                }
            ),
            "{refused}"
        );
        journal.cut().unwrap();
        journal.append(&transaction(2)).unwrap();
        let (journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((reading.end, journal.sequence()), (End::Whole, 2));
    }

    /// A damaged frame is never cut here, and the journal takes nothing behind it.
    #[test]
    fn a_damaged_tail_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut whole = Vec::new();
        transaction(2).write(&mut whole).unwrap();
        whole[3] ^= 0x01;
        with_tail(&zones, &whole);
        let (mut journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert!(matches!(reading.end, End::Damaged { .. }));
        assert_eq!(journal.tail(), Tail::Damaged);
        assert!(journal.cut().is_err());
        assert!(journal.append(&transaction(2)).is_err());
        let length = std::fs::metadata(zones.join("home-arpa").join(FILE))
            .unwrap()
            .len();
        assert_eq!(
            length,
            journal.end + u64::try_from(whole.len()).unwrap(),
            "kept"
        );
    }

    /// An append whose write fails leaves the journal taking nothing, until the start reads the
    /// file again.
    #[test]
    fn a_failed_append_takes_nothing_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let journal = Journal::create(&zones, &header()).unwrap();
        // The same journal through a handle that cannot write, as a disk that refuses would.
        let mut refusing = Journal {
            file: File::open(&journal.path).unwrap(),
            ..journal
        };
        assert!(matches!(
            refusing.append(&transaction(1)).unwrap_err(),
            JournalFileError::Append {
                stage: AppendStage::Write,
                ..
            }
        ));
        assert_eq!((refusing.tail(), refusing.sequence()), (Tail::Unknown, 0));
        let refused = refusing.append(&transaction(1)).unwrap_err();
        assert!(
            matches!(
                refused,
                JournalFileError::Tail {
                    tail: Tail::Unknown,
                    ..
                }
            ),
            "{refused}"
        );
        assert!(refusing.cut().is_err());
        let (journal, reading) = Journal::open(&zones, &zone()).unwrap();
        assert_eq!((reading.end, journal.tail()), (End::Whole, Tail::None));
    }

    /// A journal that is not there, whose header does not read, or that names another zone is an
    /// error that names the file.
    #[test]
    fn a_missing_foreign_or_misplaced_journal_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        assert!(matches!(
            Journal::open(&zones, &zone()).unwrap_err(),
            JournalFileError::Io { .. }
        ));
        Journal::create(&zones, &header()).unwrap();
        let other = ZoneId::new("other").unwrap();
        std::fs::create_dir_all(zones.join("other")).unwrap();
        std::fs::copy(
            zones.join("home-arpa").join(FILE),
            zones.join("other").join(FILE),
        )
        .unwrap();
        let refused = Journal::open(&zones, &other).unwrap_err();
        assert!(
            matches!(refused, JournalFileError::OtherZone { .. }),
            "{refused}"
        );
        std::fs::write(zones.join("home-arpa").join(FILE), b"not a journal").unwrap();
        let refused = Journal::open(&zones, &zone()).unwrap_err();
        assert!(refused.to_string().contains(FILE), "{refused}");
        assert!(matches!(refused, JournalFileError::Header { .. }));
    }

    /// A sequence the ledger cannot record is refused before it is written.
    #[test]
    fn a_sequence_past_the_ledger_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let mut high = header();
        high.base = u64::try_from(i64::MAX).unwrap();
        let mut journal = Journal::create(&zones, &high).unwrap();
        let refused = journal.append(&transaction(high.base + 1)).unwrap_err();
        assert!(
            matches!(refused, JournalFileError::TooHigh { .. }),
            "{refused}"
        );
        assert_eq!(journal.tail(), Tail::None);
        let (_, reading) = Journal::open(&zones, &zone()).unwrap();
        assert!(reading.frames.is_empty());
    }

    /// The marks of a generation, each case held so that it fails without its own rule.
    #[test]
    fn a_generation_marks_each_journal() {
        use crate::generation::{ConfigGeneration, JournalMark, ZoneMarks};
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let home = zone();
        let one = std::slice::from_ref(&home);
        let same = |_: &ZoneId| true;
        let changed = |_: &ZoneId| false;
        let generation = |journals: Vec<ZoneMarks>, unmarked: Vec<String>| ConfigGeneration {
            revision: 1,
            parent_revision: None,
            manifest: vec![crate::generation::FileEntry {
                path: PathBuf::from("zones/home-arpa/zone.toml"),
                bytes: 0,
                digest: [0; 32],
                scope: crate::generation::Scope::Shared,
            }],
            deletions: Vec::new(),
            journals,
            unmarked,
            thaws: Vec::new(),
            moves: Vec::new(),
            nonce: None,
        };
        let empty_parent = generation(Vec::new(), Vec::new());
        let listed = generation(Vec::new(), vec!["home-arpa".into()]);
        // The revision the ledger says was served when the applier made the journal.
        let first = std::cell::Cell::new(Some(1));
        let known = |_: [u8; 16]| first.get();
        // The highest sequence the ledger knows of the journal, `None` for none. It ignores the id:
        // the tests in `command::updates` hold that `marks` asks about the journal's own id.
        let highest = std::cell::Cell::new(None::<u64>);
        let ledger = |_: [u8; 16], last: u64| highest.get().is_some_and(|highest| highest > last);
        let of = |generation: &ConfigGeneration, unchanged: &dyn Fn(&ZoneId) -> bool| {
            marks(
                &zones,
                one,
                Lineage::Follow {
                    parent: generation,
                    unchanged,
                    first_revision: &known,
                    chain_of: &chain_of,
                },
                &ledger,
            )
        };
        let put_back = |generation: &ConfigGeneration| {
            marks(
                &zones,
                one,
                Lineage::PutBack {
                    parent: generation,
                    chain_of: &chain_of,
                },
                &ledger,
            )
        };
        let unknown = || marks(&zones, one, Lineage::Unknown, &ledger);
        assert_eq!(unknown(), Default::default());

        let made = header();
        let mut journal = Journal::create(&zones, &made).unwrap();
        let id = made.id.octets();
        let mark = |sequence: u64, checksum: [u8; 32]| JournalMark {
            journal: id,
            sequence,
            checksum,
        };
        let zone_marks = |base: JournalMark, head: JournalMark| ZoneMarks {
            zone: "home-arpa".into(),
            base,
            head,
        };
        let base = mark(0, [0; 32]);
        assert_eq!(
            of(&empty_parent, &changed).zones,
            [zone_marks(base, base)],
            "an empty journal the parent did not know, under records that changed"
        );
        assert_eq!(
            unknown().unmarked,
            ["home-arpa"],
            "an empty journal with no record before"
        );
        assert_eq!(
            of(&listed, &same).unmarked,
            ["home-arpa"],
            "an empty journal of a listed zone"
        );
        assert_eq!(
            put_back(&listed).unmarked,
            ["home-arpa"],
            "an empty journal of a listed zone, under files put back"
        );
        assert_eq!(
            put_back(&empty_parent).zones,
            [zone_marks(base, base)],
            "an empty journal the parent did not know, under files put back"
        );
        // The ledger knows the journal past its base: the old journal cut to its header, which
        // takes the rules of a journal with history. Records that changed, files put back, or a
        // first revision that is not the parent's list it. One made under the parent onto the same
        // records keeps its marks at the base.
        highest.set(Some(1));
        first.set(Some(2));
        for refused in [
            of(&empty_parent, &changed),
            put_back(&empty_parent),
            of(&empty_parent, &same),
        ] {
            assert!(
                refused.zones.is_empty(),
                "an empty journal behind the ledger"
            );
            assert_eq!(refused.unmarked, ["home-arpa"]);
        }
        first.set(Some(1));
        assert_eq!(
            of(&empty_parent, &same).zones,
            [zone_marks(base, base)],
            "made under the parent"
        );
        highest.set(Some(0));
        assert_eq!(
            of(&empty_parent, &changed).zones,
            [zone_marks(base, base)],
            "at the base"
        );
        highest.set(None);
        let stranger = ConfigGeneration {
            manifest: Vec::new(),
            ..empty_parent.clone()
        };
        assert_eq!(
            of(&stranger, &same).unmarked,
            ["home-arpa"],
            "an empty journal of a zone the parent does not hold"
        );
        assert_eq!(
            put_back(&stranger),
            crate::generation::Marks {
                zones: Vec::new(),
                unmarked: vec!["home-arpa".into()],
                thaws: Vec::new(),
                moves: Vec::new(),
            },
            "an empty journal of a zone the parent does not hold, under files put back"
        );

        let sums: Vec<[u8; 32]> = (1..=3)
            .map(|sequence| journal.append(&transaction(sequence)).unwrap())
            .collect();
        drop(journal);
        let head = mark(3, sums[2]);
        // The ordinary first marking: made since the parent, onto its files.
        assert_eq!(of(&empty_parent, &same).zones, [zone_marks(base, head)]);
        // The ledger decides whether it was made since: made under the parent's revision marks;
        // before it, after it, or not known, lists the zone.
        let later_parent = ConfigGeneration {
            revision: 5,
            ..empty_parent.clone()
        };
        for (written, marked) in [
            (Some(4), false),
            (None, false),
            (Some(5), true),
            (Some(6), false),
        ] {
            first.set(written);
            let new = of(&later_parent, &same);
            if marked {
                assert_eq!(
                    new.zones,
                    [zone_marks(base, head)],
                    "made under {written:?}"
                );
            } else {
                assert!(new.zones.is_empty(), "made under {written:?}");
                assert_eq!(new.unmarked, ["home-arpa"], "made under {written:?}");
            }
        }
        first.set(Some(1));
        // History that cannot be marked.
        for unmarked in [
            of(&empty_parent, &changed),
            of(&listed, &same),
            unknown(),
            put_back(&empty_parent),
        ] {
            assert!(unmarked.zones.is_empty());
            assert_eq!(unmarked.unmarked, ["home-arpa"]);
        }

        // Marks move forward where the journal agrees, and stay where it does not.
        let behind = generation(
            vec![zone_marks(mark(1, sums[0]), mark(1, sums[0]))],
            Vec::new(),
        );
        assert_eq!(
            of(&behind, &changed).zones,
            [zone_marks(mark(1, sums[0]), head)]
        );
        assert_eq!(
            put_back(&behind).unmarked,
            ["home-arpa"],
            "marks of the parent, under files put back"
        );
        for kept in [
            zone_marks(mark(1, [7; 32]), mark(1, sums[0])),
            zone_marks(mark(1, sums[0]), mark(2, [7; 32])),
            zone_marks(
                JournalMark {
                    journal: [9; 16],
                    ..mark(1, sums[0])
                },
                mark(1, sums[0]),
            ),
            zone_marks(mark(1, sums[0]), mark(4, sums[2])),
        ] {
            let parent = generation(vec![kept.clone()], Vec::new());
            assert_eq!(of(&parent, &same).zones, [kept]);
        }

        // Damage after a readable prefix ahead of the parent's head.
        let path = zones.join("home-arpa").join(FILE);
        let whole = std::fs::read(&path).unwrap();
        let mut damaged = whole.clone();
        let flip = whole.len() - 40;
        damaged[flip] ^= 0x01;
        std::fs::write(&path, &damaged).unwrap();
        assert_eq!(
            of(&behind, &same).zones,
            behind.journals,
            "a damaged journal"
        );
        assert_eq!(
            of(&empty_parent, &same).unmarked,
            ["home-arpa"],
            "damaged, no marks"
        );

        // A journal of another zone that would otherwise agree and move the head.
        let other = ZoneId::new("other").unwrap();
        std::fs::create_dir_all(zones.join("other")).unwrap();
        std::fs::write(zones.join("other").join(FILE), &whole).unwrap();
        let theirs = ConfigGeneration {
            manifest: vec![crate::generation::FileEntry {
                path: PathBuf::from("zones/other/zone.toml"),
                bytes: 0,
                digest: [0; 32],
                scope: crate::generation::Scope::Shared,
            }],
            ..generation(
                vec![ZoneMarks {
                    zone: "other".into(),
                    ..behind.journals[0].clone()
                }],
                Vec::new(),
            )
        };
        let lineage = Lineage::Follow {
            parent: &theirs,
            unchanged: &same,
            first_revision: &known,
            chain_of: &chain_of,
        };
        let kept = marks(&zones, std::slice::from_ref(&other), lineage, &ledger);
        assert_eq!(kept.zones, theirs.journals, "a journal of another zone");

        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            of(&behind, &same).zones,
            behind.journals,
            "a missing journal"
        );
        assert_eq!(
            of(&listed, &same).unmarked,
            ["home-arpa"],
            "missing, listed"
        );
        for parent in [&behind, &listed] {
            assert_eq!(
                put_back(parent).unmarked,
                ["home-arpa"],
                "missing, known, under files put back"
            );
        }
        assert_eq!(
            unknown(),
            Default::default(),
            "missing, with no record before"
        );
        assert_eq!(
            of(&empty_parent, &same),
            Default::default(),
            "missing, nothing to keep"
        );
        std::fs::write(&path, b"damaged").unwrap();
        assert_eq!(
            of(&behind, &same).zones,
            behind.journals,
            "a header that does not read"
        );
    }

    /// A header cut short records nothing where the parent neither marks nor lists the zone, as
    /// a missing journal does. A listed zone stays listed, so the start does not move its journal
    /// aside and take updates against files that nothing places.
    #[test]
    fn a_header_cut_short_records_nothing_only_where_nothing_names_it() {
        use crate::generation::ConfigGeneration;
        let dir = tempfile::tempdir().unwrap();
        let zones = dir.path().join("zones");
        let home = zone();
        let one = std::slice::from_ref(&home);
        let same = |_: &ZoneId| true;
        let generation = |unmarked: Vec<String>| ConfigGeneration {
            revision: 1,
            parent_revision: None,
            manifest: Vec::new(),
            deletions: Vec::new(),
            journals: Vec::new(),
            unmarked,
            thaws: Vec::new(),
            moves: Vec::new(),
            nonce: None,
        };
        let known = |_: [u8; 16]| None;
        let ledger = |_: [u8; 16], _: u64| false;
        let of = |parent: &ConfigGeneration| {
            marks(
                &zones,
                one,
                Lineage::Follow {
                    parent,
                    unchanged: &same,
                    first_revision: &known,
                    chain_of: &chain_of,
                },
                &ledger,
            )
        };
        std::fs::create_dir_all(zones.join(home.as_str())).unwrap();
        std::fs::write(zones.join(home.as_str()).join(FILE), b"TADORUJ1").unwrap();
        assert_eq!(of(&generation(Vec::new())), Default::default());
        assert_eq!(
            of(&generation(vec!["home-arpa".into()])).unmarked,
            ["home-arpa"],
            "a listed zone stays listed"
        );
    }

    /// Two journals never share an id.
    #[test]
    fn each_journal_has_its_own_id() {
        assert_ne!(new_id(), new_id());
    }
}
