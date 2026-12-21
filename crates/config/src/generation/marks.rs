//! The marks that a new generation records of the journal of each zone:
//! where each journal stood, or that the generation cannot mark it. It is the generation's view of
//! the journals: it reads each journal and the ledger's chain of it, and the files, the marks and
//! the manifest of the parent generation, and writes nothing.

use std::path::Path;

use zone::ZoneId;
use zone::journal::{End, Header, HeaderError, Outline};

use super::{ConfigGeneration, JournalMark, Marks, ZoneMarks};
use zone_store::journal::{FILE, chain, held, lost};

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
        parent: &'a ConfigGeneration,
        unchanged: &'a dyn Fn(&ZoneId) -> bool,
        first_revision: &'a dyn Fn([u8; 16]) -> Option<tadoru_core::Revision>,
        chain_of: &'a ChainOf<'a>,
    },
    /// The files of another generation, put back by a rollback or a restore. The marks of the
    /// running generation, `parent`, say nothing about them, and its lists still name the zones
    /// it knew. `chain_of` is that of `Lineage::Follow`, for a zone whose journal is lost under
    /// the parent.
    PutBack {
        parent: &'a ConfigGeneration,
        chain_of: &'a ChainOf<'a>,
    },
}

/// The reader of the chain of a zone under the parent, for `Lineage::Follow`.
// rustfmt joins this onto one line of 121 columns, which it then leaves as it is.
#[rustfmt::skip]
pub type ChainOf<'a> = dyn Fn(
        &ZoneId,
        Option<&ZoneMarks>,
        bool,
        Option<&Header>,
    ) -> Result<Option<ChainReading>, ChainError>
    + 'a;

/// Why the ledger gives no chain of a zone under the parent. Each reader writes the words to the
/// field `why` of a line of the log, so the words stay those of the ledger.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// No generation runs, so there is no parent to read the chain under.
    #[error("no generation runs")]
    NoGeneration,
    /// The ledger cannot give the chain of the zone.
    #[error("the ledger cannot give the chain: {0}")]
    Chain(#[source] state::StoreError),
    /// The ledger cannot say where the journals of the chain end.
    #[error("the ledger cannot say where the journal ends: {0}")]
    Ends(#[source] state::StoreError),
}

/// What the ledger says of the journal of a zone under the parent: the chain, the pairs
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
    /// The journal of `zone` in `zones_dir`, read through held directories, with no link followed
    /// and only where it is a regular file. A link in place of the journal, of the directory of
    /// the zone or of `zones/`, a link to nothing included, makes a file that does not read, not a
    /// missing one: the target can come back with the journal. So do a named pipe and a socket,
    /// and none of them makes the read wait.
    fn read(zones_dir: &Path, zone: &ZoneId) -> Self {
        let read = held::read_in(zones_dir, zone);
        let missing = matches!(read, Ok(None));
        let bytes = read.ok().flatten();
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

/// Why the current journal of zone `zone` in `zones_dir` is lost under the parent, for a rollback
/// that lists such a zone. A ledger that cannot answer over a missing journal of a zone
/// whose directory is there counts as lost. `None` where it is not lost, where the zone has no
/// anchor, and where the ledger cannot answer otherwise, which the rollback reads as the rules
/// of today.
fn lost_under(zones_dir: &Path, zone: &ZoneId, chain_of: &ChainOf<'_>) -> Option<String> {
    let file = ChainFile::read(zones_dir, zone);
    let directory = zones_dir.join(zone.as_str());
    let header = file.reading.as_ref().map(|reading| &reading.header);
    let found = match chain_of(zone, None, false, header) {
        Ok(found) => found?,
        // A missing journal of a zone whose directory is there can be one that the ledger knows
        // in place, so it counts as lost, as for a generation that follows the parent.
        Err(why) if file.missing && std::fs::symlink_metadata(&directory).is_ok() => {
            return Some(format!(
                "the ledger cannot say whether the journal is lost: {why}"
            ));
        }
        Err(_) => return None,
    };
    let reason = lost::lost(&found.chain, file.file()?, found.pairs, found.known)?;
    Some(reason.to_string())
}

/// What the chain decides for a zone that the parent holds and does not mark.
enum ByChain {
    Mark(ZoneMarks),
    List,
    Nothing,
}

/// What the chain decides for zone `zone`, whose journal is in `zones_dir`, where the parent holds
/// the zone and does not mark it. `None` where the zone has no anchor under the parent, or the ledger
/// cannot answer: the zone then keeps the rules that the doc of [`marks`] gives for a journal with
/// no anchor.
///
/// A journal that is lost or does not read keeps the anchor as base and head, where the records
/// and the apex match the parent's (`unchanged`), and lists the zone otherwise. A missing journal
/// that is not lost, and a header cut short that the ledger does not record in place, record
/// nothing, listed or not, because the files hold every known transaction. A ledger that cannot
/// answer lists a zone whose journal is missing and whose directory is there. Any other journal
/// takes the first marking from its
/// floor, which it must hold, onto records that match the parent's. A journal with nothing past
/// its floor is marked whatever the records hold, because it replays nothing.
fn unmarked_by_chain(
    zones_dir: &Path,
    zone: &ZoneId,
    listed: bool,
    unchanged: &dyn Fn(&ZoneId) -> bool,
    chain_of: &ChainOf<'_>,
) -> Option<ByChain> {
    let chain_file = ChainFile::read(zones_dir, zone);
    let reading = &chain_file.reading;
    let missing = chain_file.missing;
    let directory = zones_dir.join(zone.as_str());
    let path = directory.join(FILE);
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
        // never had a journal.
        Err(why) if missing && std::fs::symlink_metadata(&directory).is_ok() => {
            tracing::warn!(
                path = %path.display(),
                why = why.to_string(),
                "the ledger cannot give the chain of the zone, and its journal is missing, so the \
                 new generation lists the zone"
            );
            return Some(ByChain::List);
        }
        Err(why) => {
            tracing::warn!(
                path = %path.display(),
                why = why.to_string(),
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
        // the zone again, so the generation records nothing for it, listed or not.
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
    // the generation holds. The lost reading above already refused a pair past its end.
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
        JournalMark {
            journal,
            sequence: reading.header.base,
            checksum: reading.header.base_checksum,
        },
        |frame| JournalMark {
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

/// The base that the marks of a marked zone move to: the floor of the current journal.
/// The file must hold the current journal, which is not lost, and hold the floor and each mark of
/// the parent whose pair counts. Otherwise the reason, and the zone keeps the parent's marks.
fn moved_base(
    read: &ChainReading,
    reading: &Outline,
    parent: &ZoneMarks,
) -> Result<JournalMark, String> {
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

/// The marks of the zones of a new generation, and the zones whose journal it cannot mark.
///
/// Where a rollback or a restore puts back other files, each zone that the parent marked or listed
/// is unmarked, whatever its journal holds, and so is each zone whose current journal under the
/// parent is lost (`lost_under`). A journal with history is never marked, and an empty one is
/// marked at its base. Otherwise a journal that reads whole and belongs to its zone is marked this
/// way:
///
/// - Where the parent does not hold the zone, the journal is unmarked, empty or not. No journal is
///   made for a zone that does not exist, so the journal is left from a state that the parent knows
///   nothing about: a zone made again over a kept journal, or a lineage that is `Unknown`.
/// - Where the parent marked it, the marks move along the chain under the parent's base mark:
///   the base to the floor of the current journal, and the head to its last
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
///   served. A journal made before the parent, missing when the parent was made and back
///   since, holds history of other records, and it is unmarked. So is a journal made after the
///   publish of a generation did not return, before the next generation published: the live
///   snapshot still served the revision before the parent, whose records can differ from the
///   parent's. So is a journal whose first revision the ledger does not hold or cannot read, and
///   one whose first revision is past the parent's, which no ordinary path makes.
/// - Any other journal with history is unmarked: under files put back, and for a zone whose
///   records or apex changed.
/// - Where the files follow the parent, the parent holds the zone and does not mark it, and the
///   zone has an anchor under the parent, its chain decides before the rules above
///   (`unmarked_by_chain`). A journal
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
) -> Marks {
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
        let meta = Path::new(crate::ZONES_DIR)
            .join(zone.as_str())
            .join(settings::zones::META);
        let held =
            parent.is_some_and(|parent| parent.manifest.iter().any(|entry| entry.path == meta));
        // A rollback also lists a zone whose current journal under the parent is lost:
        // its files are put back, and its journal holds updates that they can lack.
        if let Lineage::PutBack { chain_of, .. } = &lineage
            && held
            && let Some(why) = lost_under(zones_dir, zone, chain_of)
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
        // marked by its chain. With no anchor it keeps the rules below.
        if let Lineage::Follow {
            unchanged,
            chain_of,
            ..
        } = &lineage
            && parent_marks.is_none()
            && held
            && let Some(decided) =
                unmarked_by_chain(zones_dir, zone, parent_unmarked, *unchanged, chain_of)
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
        // Held, so nothing at the place makes the generation wait. A link there, a link to
        // nothing included, a named pipe and a socket are a journal that cannot be read.
        let bytes = match held::read_in(zones_dir, zone) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                if parent_marks.is_some() || parent_unmarked {
                    fail(&mut out, "the journal is missing");
                }
                continue;
            }
            Err(unread) => {
                fail(&mut out, &format!("the journal cannot be read: {unread}"));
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
                        .map_err(|why| why.to_string())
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
                        parent = parent.revision.value(),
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tadoru_core::Revision;
    // The journal that a test writes by hand needs a hook of a build with debug assertions.
    #[cfg(debug_assertions)]
    use dns_proto::{Class, Name, RData, Record, Ttl};
    use std::path::PathBuf;
    #[cfg(debug_assertions)]
    use zone::journal::{Added, Addition, Kind, Transaction};
    #[cfg(debug_assertions)]
    use zone_store::journal::{Journal, new_id};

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
    ) -> Result<Option<ChainReading>, ChainError> {
        let standing = match (marks, listed) {
            (Some(marks), _) => chain::Standing::Marked(marks.base),
            (None, true) => chain::Standing::Listed,
            (None, false) => chain::Standing::Neither,
        };
        let chain = chain::chain(zone.as_str(), Revision::new(1), &standing, &[], header);
        Ok(chain.map(|chain| ChainReading {
            chain,
            pairs: Vec::new(),
            known: lost::Known {
                in_place: true,
                waiting: false,
            },
        }))
    }

    #[cfg(debug_assertions)]
    fn header() -> Header {
        Header {
            zone: zone(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        }
    }

    #[cfg(debug_assertions)]
    fn transaction(sequence: u64) -> Transaction {
        let name = Name::from_text("laptop.home.arpa").unwrap();
        let ttl = Ttl::new(300).unwrap();
        let record = Record::new(name, Class::IN, ttl, RData::A([192, 0, 2, 5].into()));
        Transaction {
            kind: Kind::Change,
            sequence,
            serial_before: dns_proto::Serial::new(1),
            serial_after: dns_proto::Serial::new(2),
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

    /// Each cause of a chain that does not read gives the words of the ledger, and nothing else.
    /// Break: put the name of the variant in front of the words.
    #[test]
    fn a_chain_that_does_not_read_says_its_cause_in_words() {
        let unopened = || state::StoreError::Unopenable {
            path: PathBuf::from("state.sqlite"),
            problem: String::from("locked"),
        };
        assert_eq!(ChainError::NoGeneration.to_string(), "no generation runs");
        assert_eq!(
            ChainError::Chain(unopened()).to_string(),
            "the ledger cannot give the chain: state.sqlite: locked"
        );
        assert_eq!(
            ChainError::Ends(unopened()).to_string(),
            "the ledger cannot say where the journal ends: state.sqlite: locked"
        );
    }

    /// A rollback counts a missing journal as lost where the ledger cannot answer and the directory
    /// of the zone is there, and says why in the words of the cause. With no directory, the zone
    /// never had a journal, and nothing is lost. Breaks: a prefix in the `Display` of
    /// `ChainError`, or the check of the directory taken out.
    #[test]
    fn a_missing_journal_whose_chain_does_not_read_is_lost_in_the_words_of_its_cause() {
        let dir = tempfile::tempdir().unwrap();
        let unread = |_: &ZoneId, _: Option<&ZoneMarks>, _: bool, _: Option<&Header>| {
            Err(ChainError::NoGeneration)
        };
        let zones = dir.path().join("zones");
        std::fs::create_dir_all(zones.join(zone().as_str())).unwrap();
        assert_eq!(
            lost_under(&zones, &zone(), &unread).as_deref(),
            Some("the ledger cannot say whether the journal is lost: no generation runs")
        );
        let gone = dir.path().join("gone");
        assert_eq!(lost_under(&gone, &zone(), &unread), None);
    }

    /// The marks of a generation, each case held so that it fails without its own rule.
    #[cfg(debug_assertions)]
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
            revision: Revision::new(1),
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
            catalogs: Default::default(),
            nonce: None,
        };
        let empty_parent = generation(Vec::new(), Vec::new());
        let listed = generation(Vec::new(), vec!["home-arpa".into()]);
        // The revision the ledger says was served when the applier made the journal.
        let first = std::cell::Cell::new(Some(Revision::new(1)));
        let known = |_: [u8; 16]| first.get();
        // The highest sequence the ledger knows of the journal, `None` for none. It ignores the id:
        // the tests in `command::journal::updates` hold that `marks` asks about the journal's own id.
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
        first.set(Some(Revision::new(2)));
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
        first.set(Some(Revision::new(1)));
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
                catalogs: Default::default(),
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
            revision: Revision::new(5),
            ..empty_parent.clone()
        };
        for (written, marked) in [
            (Some(4), false),
            (None, false),
            (Some(5), true),
            (Some(6), false),
        ] {
            first.set(written.map(Revision::new));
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
        first.set(Some(Revision::new(1)));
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
            revision: Revision::new(1),
            parent_revision: None,
            manifest: Vec::new(),
            deletions: Vec::new(),
            journals: Vec::new(),
            unmarked,
            thaws: Vec::new(),
            moves: Vec::new(),
            catalogs: Default::default(),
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
}
